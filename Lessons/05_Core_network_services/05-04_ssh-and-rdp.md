# Lesson 5.4: Remote access: SSH and RDP

Module 5: Core network services · about 150 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

Northstar's IT lead doesn't drive to the server room to patch the research portal. She logs in from her desk, or from home. So does every administrator at every organization: remote access is how servers are run.

That makes remote access the front door, and attackers know it. In its #StopRansomware advisory on the BlackSuit (Royal) ransomware group, first published in 2023 and updated in August 2024, the U.S. Cybersecurity and Infrastructure Security Agency (CISA) reported that compromising the Remote Desktop Protocol (RDP) was the group's second most common way in, in about 13.3 percent of incidents. (Ransomware is malicious software that encrypts an organization's files so criminals can demand payment to unlock them.) An attacker who gets through a remote-access service doesn't need an exploit for anything else. They log in like staff, and the logs show a login.

This lesson teaches the two remote-access protocols you'll meet everywhere: SSH for Linux and network devices, and RDP for Windows. You'll learn what each exposes, how SSH proves both the server's and the user's identity, and how to configure and check SSH so that a stolen password isn't enough to get in.

## Before you start

This lesson builds on:

- File permissions: owner, group and others, read and write bits, and `chmod 600`, from [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2). SSH refuses to use key files that anyone else can read or change, so you'll use these skills directly.
- Ports and listening services, and what a reset means, from [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4).
- Reading `sshd` lines in `/var/log/auth.log` ("Accepted password for...", "Failed password for invalid user..."), from [Linux logging and auditing](../03_Linux_fundamentals/03-05_linux-logging.md) (Lesson 3.5).
- Reading payload bytes in a capture with `tcpdump -A`, from [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6).
- A terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. The client tools this lesson runs (`ssh`, `ssh-keygen`, `ssh-agent`, `ssh-add` and `nc`) are already there, and every block works in a lesson folder without `sudo`. WSL2 Ubuntu doesn't include the SSH server, `sshd`, so the server-side outputs come from the Ubuntu 24.04 lab guest, and Try it says how to run them there. Nothing outside the lesson folder changes. The client-side outputs shown here were captured in WSL2 Ubuntu 24.04 in November 2026. The server banner, the capture line and the `sshd` outputs were captured on the Ubuntu 24.04 lab guest with `openssh-server` installed, also in November 2026. One script, `banner.sh`, runs inside a user namespace: on the Ubuntu lab guest, turn off Ubuntu's user namespace restriction for the session before you run it, as [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1) explains; WSL2 doesn't need this.

## What you'll be able to do

- Explain what SSH and RDP are for, which ports they use, and what each reveals to anyone who connects.
- Explain why exposed RDP is a common ransomware entry point and name the defenses that close it.
- Explain host keys, trust on first use and the known_hosts file, and what a changed host key warning means.
- Generate an SSH key pair, protect it with the right permissions and explain why key login beats password login.
- Harden an SSH server configuration and validate it with `sshd -t` and `sshd -T` before you reload anything.

## SSH and RDP

### The problem

A server in a rack has no keyboard anyone uses. Administrators need a way to type commands on it, or see its desktop, from somewhere else. Whatever they use crosses the network, so it must do two jobs at once: keep the session private from anyone on the path, and make sure only the right people get in. Older tools did neither well. Telnet, for example, sent everything, passwords included, across the network as readable text, so anyone capturing packets could read them.

### SSH: an encrypted remote shell

**Secure Shell (SSH)** is a protocol for logging in to a remote computer and running commands over an encrypted connection. It's defined in a set of IETF RFCs; RFC 4253 says SSH normally runs over TCP on **port 22**. The server program on Linux is `sshd` (the SSH daemon), and the client is `ssh`.

Almost all of an SSH session is encrypted, so a capture shows little more than that a session happened, how long it lasted and how much data moved. The start is not encrypted. RFC 4253 says each side starts by sending a **version banner**, a line of the form `SSH-protoversion-softwareversion`, before any encryption is set up. After the software version there may be a space and an optional comment, the line ends with a carriage return and a line feed (CR LF), and the whole line may be at most 255 characters long. Right after the banners, each side also sends, unencrypted, its lists of the methods it supports for agreeing on keys and encrypting, because no keys exist yet. Only once they've agreed on keys is the rest of the session encrypted.

You can see a server's banner by connecting to it with `nc` and sending an empty line. Do it only against a server you run yourself. On a machine with an SSH server, such as the lab guest after the install in Try it, the loopback address `127.0.0.1` reaches that machine's own `sshd` and never leaves it:

**Linux**
```
# Send one empty line to port 22 and print the server's greeting (give up after 3 seconds)
echo "" | nc -w 3 127.0.0.1 22
```

WSL2 Ubuntu has no `sshd`, so this output comes from the Ubuntu 24.04 lab guest after the install in Try it. It names OpenSSH 9.6p1, the same version as the client banner later in this section. The part after the space may differ on yours if your guest has newer updates:

```
SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20
Invalid SSH identification string.
```

- `SSH-2.0` is the protocol version: SSH version 2.
- `OpenSSH_9.6p1` is the software version, and `Ubuntu-3ubuntu13.20`, after the space, is the optional comment, where Ubuntu puts its exact package build. Anyone who can reach port 22 learns both, which tells them roughly how up to date the server is. On Debian and Ubuntu, the `sshd_config` setting `DebianBanner no` drops the build suffix, but the OpenSSH version is still sent.
- `Invalid SSH identification string.` is the server rejecting `nc`, which sent an empty line instead of a banner of its own.

A capture of that same connection on the guest's loopback interface, read back with `tcpdump -nn -r`, shows the banner traveling as plain text before encryption starts. Both addresses are 127.0.0.1 because the client and the server were the same host:

```
19:27:05.543397 IP 127.0.0.1.22 > 127.0.0.1.59930: Flags [P.], seq 4114470973:4114471016, ack 3402504621, win 128, options [nop,nop,TS val 382370644 ecr 4113720022], length 43: SSH: SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20
```

The client sends a banner too, and you can see that one with no SSH server at all. This block makes the lesson folder and writes a short script, `banner.sh`. It starts `nc` as a pretend server on port 2222, points `ssh` at it, gives up after a few seconds (the pretend server never answers), and prints the first line `nc` received:

**Linux**

```bash
# Make this lesson's lab folder (-p: no error if it exists) and move into it
mkdir -p ~/m5lab/ssh-and-rdp && cd ~/m5lab/ssh-and-rdp
# Write banner.sh: listen on 127.0.0.1:2222 with nc, point ssh at it (no config, no prompts, 3 s timeout), then print the first line the client sent, its version banner
cat > banner.sh <<'SH'
ip link set lo up
nc -d -l 127.0.0.1 2222 > client-banner.txt &
NC_PID=$!
sleep 1
timeout 5 ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=3 -p 2222 127.0.0.1 2>/dev/null
{ kill "$NC_PID"; wait "$NC_PID"; } 2>/dev/null
head -1 client-banner.txt | tr -d '\r'
SH
```

Line by line, here is what the block and `banner.sh` do:

- A here-document writes `banner.sh`, as in [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9).
- `ip link set lo up` switches on the loopback interface, which starts switched off in a new network namespace.
- `nc -d -l 127.0.0.1 2222 > client-banner.txt &` starts `nc` listening (`-l`) on port 2222 of the loopback address. `-d` tells it not to read from the keyboard, `>` saves whatever it receives in `client-banner.txt`, and the final `&` runs it in the background so the script can carry on.
- `NC_PID=$!` stores the process ID of that background `nc` in a variable named `NC_PID`, so the script can stop it later. `sleep 1` gives it a second to start listening.
- `timeout 5 ssh ...` stops `ssh` after 5 seconds at most. `-F /dev/null` makes `ssh` ignore your personal config file, `-o BatchMode=yes` turns off every question and password prompt, `-o ConnectTimeout=3` limits the wait for a connection, `-p 2222` picks the port, and `2>/dev/null` hides the error `ssh` prints when it gives up.
- `{ kill "$NC_PID"; wait "$NC_PID"; } 2>/dev/null` stops the pretend server, waits until it has exited, and hides the shell's note that it was stopped.
- `head -1 client-banner.txt | tr -d '\r'` prints the first line `nc` received. The banner ends with CR LF, and `tr -d '\r'` deletes the carriage return so the line prints cleanly.

The next line runs the script in a private network that exists only for that one command. `unshare -r` starts a user namespace where you're "root", but only inside it; outside, the commands still run as you, with no extra rights. `-n` gives it its own network, which has nothing in it but a loopback interface, so `ssh` can't reach any real host even by mistake. When the command ends, the network and the pretend server disappear, so there's nothing to clean up and you can run it again:

**Linux**

```bash
# Run banner.sh in a throwaway user (-r) and network (-n) namespace, so nothing touches your real network
unshare -rn bash banner.sh
```

```text
SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20
```

It has the same form as the server's banner: `SSH-2.0`, then your client's software and Ubuntu build. A server, or anyone capturing the connection, learns that before any encryption starts.

Version banners are one of the main ways defenders and attackers alike identify what's running on a port. You'll go deeper in [Monitoring and service identification](05-07_service-identification.md) (Lesson 5.7).

SSH also carries other traffic inside its encrypted connection. **Port forwarding** means SSH listens on one end and carries connections through the tunnel to a host and port on the other end. The `ssh` manual describes `-L`, which forwards a local port to a host and port reachable from the server, and `-J`, which connects through one or more **jump hosts** first. A jump host (also called a bastion) is a single hardened server that administrators must pass through to reach the others. Forwarding is useful, and it's also a way to carry traffic around network controls, which is why servers can turn it off with `AllowTcpForwarding no`.

### RDP: a remote Windows desktop

The **Remote Desktop Protocol (RDP)** is Microsoft's protocol for using a Windows computer's full desktop from another computer. The IANA port registry lists **port 3389** for it, on both TCP and UDP, under the service name `ms-wbt-server`. On Windows you start a session with the Remote Desktop Connection client, `mstsc`.

RDP has two well-known security problems.

**Exposed RDP is a login page for the whole machine.** If 3389 is reachable from the internet, anyone can try usernames and passwords against it, all day. Stolen or guessed credentials then give an attacker an interactive desktop, which is exactly what ransomware operators want. That's why CISA's BlackSuit advisory lists RDP compromise as a top way in, and why its general advice applies so directly: multifactor authentication (MFA) on remote access, disabling unused ports, and network segmentation. MFA asks for a second proof on top of the password, such as a code from a phone app, so a stolen password alone isn't enough; Module 10 covers it.

**Remote Desktop Services has had critical flaws.** In May 2019 Microsoft patched CVE-2019-0708, known as BlueKeep, in Remote Desktop Services. (A CVE number is the public ID given to one known vulnerability, so everyone can refer to the same flaw.) Microsoft's security response center wrote that the flaw is "pre-authentication and requires no user interaction," and called it wormable: malware could use it to spread from machine to machine on its own. Affected systems included Windows 7, Windows Server 2008 and 2008 R2, plus the out-of-support Windows XP and Server 2003.

Microsoft also noted partial mitigation on systems with **Network Level Authentication (NLA)** turned on. NLA is an RDP setting that, in Microsoft's words, makes users "authenticate themselves before a remote session is established." Without NLA, the server builds a session, login screen and all, for anyone who connects. With NLA, an unauthenticated stranger gets nothing. It's only partial protection against BlueKeep because an attacker with valid credentials can still pass NLA.

The defenses for RDP follow from the problems:

- Never expose 3389 directly to the internet. Put RDP behind a VPN, an encrypted tunnel into the organization's network that staff must log in to first (Module 6 covers VPNs), or behind a remote desktop gateway, a server that checks each user before passing their RDP session through to the machine inside. Either way, attackers on the internet can't reach the Windows login prompt at all.
- Require multifactor authentication for remote access.
- Keep NLA on.
- Lock out accounts after repeated failed logins, and alert on them.
- Patch. BlueKeep had a fix on the day it was announced.

### Worked example: what Northstar's remote access reveals

Northstar's IT lead asks you to review how staff reach the servers. You find two facts: the portal runs SSH on port 22, and one old Windows analysis workstation has RDP on 3389 reachable from the internet through a port forward on the router. Reason through it.

**Step 1: what does each port reveal?** SSH answers anyone who connects with its banner, as you saw above: the protocol version, the OpenSSH version and the Ubuntu build. That reveals the software and build, nothing more, and the rest of the session is encrypted. RDP's port reveals that a Windows machine is listening and offers a login.

**Step 2: what can an attacker do with each?** Against SSH: guess passwords, if the server accepts passwords. Against the exposed RDP: guess passwords for an interactive desktop, and, if the workstation is unpatched and old enough, try BlueKeep with no password at all.

**Step 3: rank them.** The RDP exposure is worse. It's reachable from the whole internet, it's a known top ransomware entry route, and the workstation is old. Likelihood high, impact high.

**Step 4: recommend.** Remove the RDP port forward; staff who need the workstation reach it through the VPN. Confirm NLA is on and the machine is patched. For SSH, the next concept shows how to make passwords irrelevant.

**Step 5: say what you don't know.** You haven't checked the workstation's patch level, or whether anyone has already logged in through that port. The Windows security log is the place to look, and that's a question to raise, not assume away.

### Check your understanding

1. What two things can anyone learn from an SSH server's version banner, and why is the banner readable when the rest of the session isn't?
2. A colleague says "our RDP is safe because the password is strong." Name two other risks of exposing port 3389 to the internet.
3. A colleague says enabling NLA solved BlueKeep. Explain why it only partly protects them and what the real fix is.

## SSH and authentication

### The problem

Encryption keeps a session private, but private with whom? If you connect to an attacker's machine pretending to be the portal, a perfectly encrypted session just delivers your password to the attacker. An attacker who sits between you and the real server, passing traffic along while reading or changing it, is called a man in the middle. So SSH has to answer two identity questions. The client must check that the server really is the portal. The server must check that the user really is who they claim. SSH answers the first with host keys and the second with passwords or, much better, keys.

### Host keys and trust on first use

Every SSH server has a **host key**: a key pair that identifies the server. The server proves it holds the private half during every connection. A **fingerprint** is a short hash of a public key, used so people can compare keys by eye. A hash is a fixed-length value computed from data: the same key always gives the same value, and any change to the key gives a completely different one (Module 9 covers hashing). OpenSSH writes a fingerprint as `SHA256:` followed by the 32-byte SHA-256 hash in Base64, the encoding from [How computers represent data](../02_How_computers_work/02-01_data-representation.md) (Lesson 2.1), without the `=` padding at the end, so 43 characters.

On a real server the host keys are made when the SSH server is installed, and the public half of the Ed25519 one is `/etc/ssh/ssh_host_ed25519_key.pub`. WSL2 has no SSH server, so this block makes a stand-in host key for the lab portal, the same kind of key, in your lesson folder, and prints its fingerprint. `-q` keeps `ssh-keygen` quiet, `-N ""` means no passphrase (a server's host key has none, because `sshd` must read it unattended) and `-C ""` leaves the comment empty:

**Linux**

```bash
# Make a stand-in host key for the portal: Ed25519 type (-t), no passphrase (-N ""), no comment (-C ""), file name (-f), quietly (-q)
ssh-keygen -q -t ed25519 -N "" -C "" -f portal_host_ed25519_key
# Print that public key's fingerprint (-l), from the file named by -f
ssh-keygen -lf portal_host_ed25519_key.pub
```

```text
256 SHA256:PYhmSEYVXKCGSvDAc5NTNIYxz/q2TGFH9lo3rNe/8lk no comment (ED25519)
```

`256` is the key size in bits, `SHA256:...` is the fingerprint, and `ED25519` is the key type. Your fingerprint is different from the one here, because every new key is random. On a real server you'd run `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` to get the same kind of line.

The hard part is the first connection. RFC 4251 describes two ways to know a host key is genuine: a local database of host names and keys, or a certification authority that vouches for them.

Most SSH use relies on the local database and on **trust on first use (TOFU)**: the first time you connect, `ssh` shows you the fingerprint and asks whether to trust it. RFC 4251 is blunt about the cost: skipping the check on first connection leaves you "vulnerable to active man-in-the-middle attacks."

The fix is to **verify the fingerprint out of band**, meaning through a different channel than the connection itself. Ask the server's administrator to read it to you, or check it on the server's console, before typing `yes`.

In practice, the administrator runs `ssh-keygen -lf` on the server's host key files at the server's own console and passes you the result through a channel an attacker on your network path can't alter: RFC 4251 suggests the telephone, and many teams publish fingerprints on an internal page staff already trust. Compare every character, not just the first few, and compare the key type too (`ED25519` against `ED25519`). Since OpenSSH 8.0 you can paste the fingerprint you were given at the first-connection prompt instead of typing `yes`, and `ssh` does the comparison for you.

Once you accept a key, `ssh` saves it in `~/.ssh/known_hosts`, the **known_hosts file**: your local database of servers and their host keys. Each line holds the server's names, the key type and the public key. This block writes the line `ssh` would save for the lab portal into a lab file named `known_hosts` (so your real one isn't touched), then looks the host up in it. In the first line, `cut -d' ' -f1,2` splits the `.pub` file at spaces and keeps fields 1 and 2, the key type and the key itself; `$( )` drops that command's output into the line; `printf` puts it where `%s` stands, after the names, and `\n` ends the line; `>` writes the result to the file. In the second line, `-F` names the host to look up and `-f` tells `ssh-keygen` which file to search:

**Linux**

```bash
# Write a known_hosts line: the portal's names, then the key type and key from the .pub file (cut keeps fields 1 and 2)
printf 'portal.lab.test,10.20.40.10 %s\n' "$(cut -d' ' -f1,2 portal_host_ed25519_key.pub)" > known_hosts
# Find (-F) the portal's entry in that known_hosts file (-f)
ssh-keygen -F portal.lab.test -f known_hosts
```

```text
# Host portal.lab.test found: line 1 
portal.lab.test,10.20.40.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOQr/SGbACPdlEv/lhXFY2gRRT784WD55WzMkYmz5wCk
```

A plain known_hosts file is also a list of every server you connect to, which is useful to an attacker who steals your laptop. `ssh-keygen -H` replaces the names with hashes:

**Linux**

```bash
# Replace the host names in known_hosts with hashes (-H); 2>&1 shows its messages in the output
ssh-keygen -H -f known_hosts 2>&1
# Print the hashed file
cat known_hosts
```

```text
WARNING: known_hosts.old contains unhashed entries
Delete this file to ensure privacy of hostnames
known_hosts updated.
Original contents retained as known_hosts.old
|1|WVn8ZNEFmA7Zevf8/hBtMtlVPCE=|XiPaKhLc2nMIKRW/fAy0MYnQPho= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOQr/SGbACPdlEv/lhXFY2gRRT784WD55WzMkYmz5wCk
|1|yRJJPuc1jdG98UPDCBROjhNak7E=|OpHCxAa2zuF0SrCENgCTEf+sTAg= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOQr/SGbACPdlEv/lhXFY2gRRT784WD55WzMkYmz5wCk
```

The names are gone, and the one line became two: hashing writes a separate entry for each name. Each entry now starts with `|1|`, then a random salt, then a hash of the name, so the values change every time you hash. `ssh` can still check a server against the file, but someone reading it can't list your servers. `ssh-keygen` keeps the unhashed original as `known_hosts.old`, which you'd delete on a real machine.

From then on, every connection is checked against the saved key. If the server presents a different key, `ssh` stops with a large warning that begins `WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!` and refuses to continue. This lesson doesn't print the whole warning, because producing it takes a running SSH server whose key has changed. The `ssh` manual says this check exists to guard against "server spoofing or man-in-the-middle attacks." Treat the warning as a possible attack until you've proven otherwise. Legitimate causes exist, like a reinstalled server, but you confirm the new fingerprint out of band before you delete the old line, never after.

The picture puts the whole host key check on one page: the first connection, the saved key, and the warning.

![How the ssh client checks a server's host key. The server presents its host key. If the host isn't in known_hosts, this is the first connection: ssh shows the fingerprint, you verify it out of band, and on yes the key is saved in known_hosts. If the host is there and the key is the same, ssh connects. If the key is different, ssh prints WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! and refuses; you confirm the new fingerprint out of band before you remove the old line.](assets/05-04-host-key-check.svg)

### Passwords and public-key authentication

Once the client trusts the server, the user must prove who they are. **Password authentication** sends a password (inside the encrypted session) for the server to check. It works, but passwords can be guessed, reused from other breaches or phished, and every internet-facing SSH server sees constant guessing.

**Public-key authentication** uses a key pair instead. The **private key** stays on your computer and is never sent. The **public key** is copied to the server, into the user's `~/.ssh/authorized_keys` file, the **authorized_keys file**. At login, the server challenges the client to prove it holds the matching private key: the client uses the private key to sign data unique to this session, and the server checks that signature with the public key it already has (Module 9 covers digital signatures). There's nothing to guess and nothing reusable to phish from the server.

Generate a key pair with `ssh-keygen`. In this lab the key is throwaway, so `-N ""` sets an empty passphrase; for a real key, leave `-N` off and `ssh-keygen` asks for one:

**Linux**

```bash
# Make your own Ed25519 key pair with a comment (-C) and no passphrase (-N "") into id_ed25519 and id_ed25519.pub
ssh-keygen -t ed25519 -C "analyst@lab-guest" -N "" -f id_ed25519
```

```text
Generating public/private ed25519 key pair.
Your identification has been saved in id_ed25519
Your public key has been saved in id_ed25519.pub
The key fingerprint is:
SHA256:ofTo6BD61MLb5XSjnrftjLkkUlvvRFsG5IKD/pUqb/U analyst@lab-guest
The key's randomart image is:
+--[ED25519 256]--+
|          .      |
|     . . o       |
|    . + o o      |
|   . . = + .     |
|  . . + S . o    |
| o o = =.o +     |
|. = = O.+.+      |
| o * B.*.OE      |
|  o oo*.=+=      |
+----[SHA256]-----+
```

`-t ed25519` picks the Ed25519 key type, a modern kind of key pair with short keys (Module 9 covers how such keys work), and `-C` adds a comment so you can tell keys apart later. The picture after the fingerprint is "randomart", a drawing of the fingerprint that's easier to compare by eye than the text; like the fingerprint, it's different for every key. Two files appear: `id_ed25519`, the private key, and `id_ed25519.pub`, the public key. A **passphrase** encrypts the private key file, so a stolen copy is useless without it.

Here permissions matter, exactly as in [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2). `ssh-keygen` creates the private key readable only by you. `stat` shows each file's permissions, size in bytes and name:

**Linux**

```bash
# Show each key file's permissions, size and name
stat -c '%A %s %n' id_ed25519 id_ed25519.pub
```

```text
-rw------- 411 id_ed25519
-rw-r--r-- 99 id_ed25519.pub
```

If someone loosens that, SSH refuses the key. This block starts an SSH agent (the next section explains it; `eval` sets the two variables that tell `ssh-add` where to find it, and `> /dev/null` hides its process number), loosens the private key to `644`, tries to load it into the agent, and then puts the permissions back to `600`:

**Linux**

```bash
# Start an SSH agent; eval sets the two variables ssh-add needs to find it, > /dev/null hides its process number
eval "$(ssh-agent -s)" > /dev/null
# Loosen the private key so anyone can read it (644)
chmod 644 id_ed25519
# Try to load it into the agent (SSH should refuse); 2>&1 shows the refusal
ssh-add id_ed25519 2>&1
# Put the permissions back: owner read and write only
chmod 600 id_ed25519
```

```text
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
@         WARNING: UNPROTECTED PRIVATE KEY FILE!          @
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
Permissions 0644 for 'id_ed25519' are too open.
It is required that your private key files are NOT accessible by others.
This private key will be ignored.
```

The server applies the same rule to its side. The `sshd_config` setting **StrictModes**, on by default, makes `sshd` "check file modes and ownership of the user's files and home directory before accepting login." If your home folder, `~/.ssh` or `authorized_keys` is writable by others, `sshd` ignores your keys, because anyone who can write that file could add their own key.

### The agent and agent forwarding

Typing a passphrase for every connection gets old, so OpenSSH includes **ssh-agent**, a program that holds your decrypted keys in memory for the session. `ssh-add` loads a key and `ssh-add -l` lists what's loaded. With the permissions back at `600`, the same key now loads into the agent the last block started. The block's last line stops that agent, since nothing else in this lesson needs it:

**Linux**

```bash
# Load the key into the agent again, now that it is 600
ssh-add id_ed25519 2>&1
# List the keys the agent holds
ssh-add -l
# Stop the agent (-k) and clear its variables
eval "$(ssh-agent -k)" > /dev/null
```

```text
Identity added: id_ed25519 (analyst@lab-guest)
256 SHA256:ofTo6BD61MLb5XSjnrftjLkkUlvvRFsG5IKD/pUqb/U analyst@lab-guest (ED25519)
```

**Agent forwarding** (`ssh -A`) lets a server you've logged in to use your agent for onward connections. The `ssh` manual warns it "should be enabled with caution": anyone on that server who can get past its file permissions, such as its root user or an attacker who has taken it over, can reach your agent through the forwarded connection. They can't copy your keys out of the agent, but they can use them to log in elsewhere as you while you're connected. Picture it concretely: you forward your agent to a build server that an attacker already controls. While your session is open, the attacker uses your forwarded agent from that server to log in to the portal, where your key is in `authorized_keys`, and the portal's log shows a normal key login as you. The manual suggests a jump host (`-J`) as the safer alternative: with `-J`, the middle server only passes your encrypted connection along and your keys are used from your own machine, so the middle server never gets a way to use them.

You can keep these choices in `~/.ssh/config`, and `ssh -G` shows the settings `ssh` would actually use for a host, without connecting. This block writes a `Host portal` entry that sets the address, user, key and `ForwardAgent no` into a lab file, `ssh_config`, and `-F` makes `ssh` read that file instead of your real config:

**Linux**

```bash
# Write an SSH client config (up to EOF): the short name portal, its address, user, key, and agent forwarding off
cat > ssh_config <<'EOF'
Host portal
    HostName 10.20.40.10
    User analyst
    IdentityFile ~/m5lab/ssh-and-rdp/id_ed25519
    ForwardAgent no
EOF
# Print the settings ssh would use for portal with that config (-G connects to nothing); keep six of them
ssh -F ssh_config -G portal 2>/dev/null | grep -E "^(hostname|user|port|identityfile|forwardagent|stricthostkeychecking) "
```

```text
user analyst
hostname 10.20.40.10
port 22
stricthostkeychecking ask
identityfile ~/m5lab/ssh-and-rdp/id_ed25519
forwardagent no
```

`grep -E` keeps only the lines that match a pattern: `^` means the start of the line, the names in the parentheses are alternatives separated by `|` (meaning or), and the space after them stops a longer name from matching. `port 22` and `stricthostkeychecking ask` weren't in the file; they're defaults. `stricthostkeychecking ask` is the trust-on-first-use prompt described above.

### Hardening the server

The server's settings live in `/etc/ssh/sshd_config`. These are the ones that matter most, with their defaults from the `sshd_config` manual:

- `PasswordAuthentication no`: refuse passwords entirely, so only keys work. The default is `yes`.
- `KbdInteractiveAuthentication no`: refuse the other password-like method too. The default is `yes`.
- `PermitRootLogin no`: refuse logins as root; administrators log in as themselves and use `sudo`. The default, `prohibit-password`, already blocks root passwords but allows root keys.
- `AllowUsers learner`: only listed accounts may log in at all. By default, every account may.
- `MaxAuthTries 3`: fewer attempts per connection than the default of 6.
- `AllowAgentForwarding no`: the server refuses agent forwarding. The default is `yes`.

Where a setting comes from matters. Unless the manual notes otherwise, `sshd` uses the first value it reads for each keyword and ignores later ones. Ubuntu's `sshd_config` has an `Include` line that reads every `.conf` file in `/etc/ssh/sshd_config.d/`, and those files can override what you write in the main file. On Ubuntu Server 24.04 installed from the ISO, for example, the installer can leave a file named `50-cloud-init.conf` there containing `PasswordAuthentication yes`, which beats a `PasswordAuthentication no` you add to `sshd_config`. That's why the proof below is `sshd -T`, which prints the values `sshd` will really use.

A typo in `sshd_config` can stop `sshd` from starting, which on a remote server can lock you out. So always test before you reload.

`sshd -t` checks the file and prints nothing if it's valid. On a real server you run `sudo sshd -t`, which checks `/etc/ssh/sshd_config`.

Run as root, `sshd` first checks that its privilege separation directory, `/run/sshd`, exists, and on Ubuntu 24.04 that directory can be missing while the SSH service is stopped. Then `sudo sshd -t` prints `Missing privilege separation directory: /run/sshd` and never checks your file at all. Run as an ordinary user, as in Try it, `sshd` skips that directory check, and both `sshd -t` and `sshd -T` work on a lab file given with `-f`, as long as the file names a host key you can read.

These two checks need the `sshd` program, which WSL2 Ubuntu doesn't include, so the outputs below come from the Ubuntu 24.04 lab guest, run as an ordinary user. Try it shows how to install `sshd` on the guest and run the same checks on your own file. That run checked a lab copy named `sshd_config`, given with `-f`, and caught a deliberate mistake on line 2:

**Linux**
```
# Check the configuration file for mistakes without starting the server
/usr/sbin/sshd -t -f sshd_config
```

```
sshd_config line 2: unsupported option "maybe".
```

`sshd -T` goes further and prints the settings `sshd` will really use, defaults included, which proves your change took effect. With the mistake fixed, the same run printed:

**Linux**
```
# Print the settings sshd would really use, and keep only these seven
/usr/sbin/sshd -T -f sshd_config | grep -E "^(permitrootlogin|passwordauthentication|pubkeyauthentication|allowusers|maxauthtries|allowagentforwarding|strictmodes) "
```

```
maxauthtries 3
permitrootlogin no
pubkeyauthentication yes
passwordauthentication no
strictmodes yes
allowagentforwarding no
allowusers learner
```

After a change you reload the service with `sudo systemctl reload ssh` and check the result in `/var/log/auth.log`, where key logins appear as `Accepted publickey for ...` instead of the `Accepted password for ...` lines you read in [Linux logging and auditing](../03_Linux_fundamentals/03-05_linux-logging.md) (Lesson 3.5).

### Worked example: moving the portal to key-only login

Northstar wants the portal to stop accepting SSH passwords. Here is the safe order, with the reason for each step.

**Step 1: create a key on your own machine.** `ssh-keygen -t ed25519`, with a passphrase. Check the permissions: `-rw-------` on the private key.

**Step 2: connect once and verify the host key out of band.** Before typing `yes` at the first-connection prompt, compare the fingerprint `ssh` shows with the one the portal's console prints for `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`. Every character of the `SHA256:...` value must match. If they don't, stop.

**Step 3: install your public key.** `ssh-copy-id portal` appends your `.pub` file to `~/.ssh/authorized_keys` on the portal. Only the public key leaves your machine.

**Step 4: prove key login works before removing passwords.** Log in again. You should get in without a password prompt, and the portal's auth.log should show `Accepted publickey for learner`. If you change the server first and keys don't work, you've locked yourself out.

**Step 5: change the server and test the file.** Set `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PermitRootLogin no` and `AllowUsers` for the real admin accounts. Run `sudo sshd -t`. Fix anything it reports.

**Step 6: reload with a safety net.** Keep your current SSH session open, reload with `sudo systemctl reload ssh`, then open a *second* session. Only if the second one works do you close the first.

**Step 7: prove the change.** `sudo sshd -T` shows `passwordauthentication no`. If it still shows `yes`, look in `/etc/ssh/sshd_config.d/` for a file that sets it first. A password login attempt from another account is refused, and the refusal appears in auth.log.

### Check your understanding

4. You connect to the portal and see `WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!`. What are two possible causes, and what must you do before deleting the old known_hosts line?
5. Why is public-key authentication stronger than password authentication against an attacker on the internet guessing logins?
6. In the worked example, why must key login be proven to work (step 4) before `PasswordAuthentication no` is set (step 5)?

## Common mistakes

**Typing `yes` at the first-connection prompt without checking.** This turns trust on first use into trust anything. The first connection is the one an attacker in the middle needs. Verify the fingerprint out of band for any server that matters.

**Deleting the known_hosts line as soon as the warning appears.** The warning is the one moment SSH tells you something may be wrong. Confirm the new fingerprint through another channel first; delete the old line only after it checks out.

**Loosening key file permissions to "fix" an error.** On a server, running `chmod 777 ~/.ssh` makes `sshd` ignore your `authorized_keys` (StrictModes) and lets other users plant their own keys. On your own machine, `ssh` ignores a private key file that others can access, so loosening the key file itself breaks it, as you saw with `chmod 644`. Private keys belong at `600`, `~/.ssh` at `700`, and `authorized_keys` must not be writable by anyone else.

**Reloading `sshd` without testing.** A broken `sshd_config` on a remote server can lock everyone out. Run `sshd -t`, keep a session open and test with a second session before closing the first.

**Exposing RDP to the internet "just for now."** Temporary port forwards are rarely removed, and 3389 is exactly what ransomware crews look for. Use a VPN or gateway, keep NLA on, and require MFA.

## Try it

This exercise takes about 95 minutes and has ten parts. Parts 1 to 6 and Part 10 need only the SSH client tools, which the WSL2 Ubuntu terminal and the lab guest already have. They don't need `sudo`, and they don't touch any real SSH server. Parts 7 to 9 need the SSH server program, so they're for the Ubuntu lab guest only; Part 7 says what to do if you only have WSL2.

**Part 1: Make a practice key with a passphrase.**

Purpose: create a key pair the way you would for real, protected by a passphrase.

Do: make a working folder and generate the key. When `ssh-keygen` asks, type a passphrase you'll remember for Part 3, then type it again. Nothing appears on screen while you type it.

**Linux**

```bash
# Make a practice folder (-p: no error if it exists) and move into it
mkdir -p ~/m5lab/ssh-practice && cd ~/m5lab/ssh-practice
# Make a practice Ed25519 key pair; this time type a passphrase at both questions
ssh-keygen -t ed25519 -C "practice" -f id_practice
```

Expected: after the two passphrase questions, the same kind of report as the `id_ed25519` run in the lesson: the two file names, a `SHA256:` fingerprint followed by `practice`, and a randomart picture. Write down the fingerprint.

If it differs: if `ssh-keygen` asks whether to overwrite, a key from an earlier attempt is there. Answer `n`, run `rm id_practice id_practice.pub`, and run the `ssh-keygen` line again. If you pressed Enter without a passphrase, Part 3 shows you how to add one.

**Part 2: Check the permissions and the fingerprint.**

Purpose: confirm that `ssh-keygen` protected the private key, and read its fingerprint.

Do: `stat` shows each file's permissions, size and name, as in the lesson, and `ssh-keygen -lf` prints the fingerprint:

**Linux**

```bash
# Show each practice key file's permissions, size and name
stat -c '%A %s %n' id_practice id_practice.pub
# Print the practice key's fingerprint
ssh-keygen -lf id_practice.pub
```

```text
-rw------- 444 id_practice
-rw-r--r-- 90 id_practice.pub
256 SHA256:NK062IXgwAyuPztj8gv7L3kBVoNCehDhf821CiBOkdc practice (ED25519)
```

Expected: `-rw-------` for `id_practice` and `-rw-r--r--` for `id_practice.pub`, then one line with `256`, a `SHA256:` fingerprint, the comment `practice` and `(ED25519)`. The fingerprint is the one you wrote down in Part 1. Your sizes and fingerprint differ from anyone else's.

If it differs: if the private key isn't `-rw-------`, run `chmod 600 id_practice` and check again. If the fingerprint doesn't match Part 1, check that you're in `~/m5lab/ssh-practice` and reading `id_practice.pub`.

**Part 3: Prove the passphrase protects the key.**

Purpose: see that a copy of the private key file is useless without the passphrase.

Do: `-y` makes `ssh-keygen` read the private key and print the matching public key, which it can only do after decrypting the file. `-P` hands it a passphrase on the command line; in the first line it's a deliberately wrong one. Never put a real passphrase after `-P`, because the command line is saved in your shell history. The second line asks for the passphrase instead: type your real one. The third line prints the key type and key from the `.pub` file for comparison:

**Linux**

```bash
# Try to print the public key from the private key (-y) with a wrong passphrase (-P); 2>&1 shows the error
ssh-keygen -y -P "not-my-passphrase" -f id_practice 2>&1
# Same, asking for the passphrase: type the real one
ssh-keygen -y -f id_practice
# Print the key type and key from the .pub file, to compare with the line above
cut -d' ' -f1,2 id_practice.pub
```

```text
Load key "id_practice": incorrect passphrase supplied to decrypt private key
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEhoIY7xJpNr54bZSRpZFMJMHB471TDmwBVlXryjUqLM practice
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEhoIY7xJpNr54bZSRpZFMJMHB471TDmwBVlXryjUqLM
```

Expected: the first line prints an error about an incorrect passphrase and no key. After you type the real passphrase, the second line prints a line starting `ssh-ed25519 AAAA`, and its key matches the one the third line prints from `id_practice.pub`.

If it differs: if the wrong passphrase still prints a key, the file has no passphrase. Add one with `ssh-keygen -p -f id_practice`, which asks for a new passphrase twice, and run this part again.

**Part 4: Spot a changed host key.**

Purpose: practice the comparison behind trust on first use and the changed host key warning, with no server needed.

Do: the first two lines quietly make two stand-in host keys, one for the real practice server and one for an impostor. The third line saves the real one in a lab `known_hosts` file, the same way as in the lesson. The fourth looks the host up and, with `-l`, prints the fingerprint of the saved key instead of the whole key. The fifth prints the impostor key's fingerprint:

**Linux**

```bash
# Make a host key for a practice server (Ed25519, no passphrase, no comment, quietly)
ssh-keygen -q -t ed25519 -N "" -C "" -f practice_host_key
# Make a second host key, the impostor's
ssh-keygen -q -t ed25519 -N "" -C "" -f impostor_host_key
# Write a known_hosts line for practice.lab.test with the real host key
printf 'practice.lab.test %s\n' "$(cut -d' ' -f1,2 practice_host_key.pub)" > known_hosts
# Find that entry and print its fingerprint (-l)
ssh-keygen -F practice.lab.test -l -f known_hosts
# Print the impostor key's fingerprint, to compare
ssh-keygen -lf impostor_host_key.pub
```

```text
# Host practice.lab.test found: line 1 
practice.lab.test ED25519 SHA256:sfQK42TMhvEof0KVGbNesf3BEQzi36YGZkI7sVKw/7I
256 SHA256:ylWDaScuG3vmT3sm3kqgIMckRq6YSTFlsoWGtws6Gww no comment (ED25519)
```

Expected: the lookup reports that it found `practice.lab.test` and shows a `SHA256:` fingerprint for the saved key. The impostor's fingerprint is completely different. Now suppose the administrator read you the saved fingerprint by phone, and a server at that name offered the impostor key. Write down what `ssh` would do and what you'd do next.

If it differs: if the lookup prints nothing, the name in the `printf` line and the name after `-F` don't match exactly. If `ssh-keygen` asks whether to overwrite, the keys exist from an earlier attempt: answer `n` and carry on.

**Part 5: Read your own client's banner.**

Purpose: see exactly what your SSH client tells every server before encryption starts.

Do: run the `banner.sh` script you made in "SSH: an encrypted remote shell". It writes `client-banner.txt` in the folder you're in, so the copy lands here:

**Linux**

```bash
# Run the lesson's banner.sh again in a throwaway user and network namespace
unshare -rn bash ~/m5lab/ssh-and-rdp/banner.sh
```

```text
SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20
```

Expected: one line of the same form as the lesson's, starting `SSH-2.0-OpenSSH_9.6p1 Ubuntu-`. Label its three parts: protocol version, software version and comment.

If it differs: if `bash` says there's no such file, you haven't made `banner.sh` yet; run the block in "SSH: an encrypted remote shell" that creates it, then come back. If `unshare` prints an error, note it and use the lesson's captured client line as your supplied data.

**Part 6: Write a practice server configuration.**

Purpose: build a hardened `sshd_config` file of your own to test in Parts 7 to 9.

Do: this here-document writes five lines into `sshd_practice`, the same way the lesson wrote `ssh_config`. The `HostKey` line points `sshd` at the practice host key from Part 4. Without it, `sshd` would look for the system host keys in `/etc/ssh`, which only root can read. `cat -n` then prints the file with line numbers:

**Linux**

```bash
# Write a practice sshd config (up to EOF): its host key, no passwords, no root login, one allowed user, at most 3 tries
cat > sshd_practice <<'EOF'
HostKey ./practice_host_key
PasswordAuthentication no
PermitRootLogin no
AllowUsers learner
MaxAuthTries 3
EOF
# Print the file with line numbers (-n)
cat -n sshd_practice
```

```text
     1	HostKey ./practice_host_key
     2	PasswordAuthentication no
     3	PermitRootLogin no
     4	AllowUsers learner
     5	MaxAuthTries 3
```

Expected: the five lines, numbered 1 to 5.

If it differs: if a line is missing or extra, or the shell is still waiting for input with a `>` prompt, the closing `EOF` wasn't alone on its line. Press Ctrl+C and run the block again.

**Part 7: Validate the file with `sshd -t` (lab guest only).**

Purpose: check a configuration before it could ever be loaded, the way you would before a reload.

Do: WSL2 Ubuntu doesn't include `/usr/sbin/sshd`, so Parts 7 to 9 run on the Ubuntu lab guest. If you only have WSL2, don't install anything: use the lesson's `sshd` outputs in "Hardening the server" as supplied data, and answer Parts 7 to 9 from them.

On the guest, open a terminal, run Part 1's `mkdir` line, then do Parts 4 and 6 there, so the guest has `~/m5lab/ssh-practice` with `practice_host_key` and `sshd_practice` in it. If `ls /usr/sbin/sshd` finds nothing, install the server. This step is for the lab guest only; it needs `sudo` and adds a package:

**Linux**
```
# Install the OpenSSH server
sudo apt install openssh-server
```

That also starts an SSH service on port 22. If you don't want it running, turn it off with the line below, also for the lab guest only. Parts 7 to 9 still work, because they only read files:

**Linux**
```
# Stop the SSH server now and keep it from starting at boot
sudo systemctl disable --now ssh.socket ssh.service
```

Now run the check as yourself, not with `sudo`. `;` runs the next command whatever happens, and `echo "exit status: $?"` prints the exit status of `sshd`:

**Linux**

```bash
# Go to the practice folder
cd ~/m5lab/ssh-practice
# Test the config file (-t checks it and starts nothing); ; then print sshd's exit status
/usr/sbin/sshd -t -f sshd_practice; echo "exit status: $?"
```

```text
exit status: 0
```

Expected: nothing from `sshd`, then `exit status: 0`. A valid file produces no message.

If it differs: if `sshd` says no host keys are available, the `HostKey` line doesn't point at a key you can read: check that you're in `~/m5lab/ssh-practice` and that `practice_host_key` is there. If it says `Missing privilege separation directory: /run/sshd`, you ran it with `sudo`; run it as yourself.

**Part 8: Catch a bad value (lab guest only).**

Purpose: see the error `sshd -t` exists to catch, and fix it.

Do: `>>` appends a line to the end of the file. Line 3 already sets `PermitRootLogin`, but `sshd` checks every value it reads, so a bad one fails anyway. `sed -i '$d'` then deletes the last line of the file in place (`$` means the last line, `d` means delete), and the final check confirms the file is valid again:

**Linux**

```bash
# Append (>>) a line with a bad value to the end of the config
echo "PermitRootLogin sometimes" >> sshd_practice
# Test the config again and print the exit status
/usr/sbin/sshd -t -f sshd_practice; echo "exit status: $?"
# Delete the last line of the file in place ($ last line, d delete)
sed -i '$d' sshd_practice
# Test once more: valid again
/usr/sbin/sshd -t -f sshd_practice; echo "exit status: $?"
```

```text
sshd_practice line 6: unsupported option "sometimes".
exit status: 255
exit status: 0
```

Expected: the first check prints one error line naming `sshd_practice`, line 6 and the value `sometimes`, then a non-zero exit status. The second check prints nothing, then `exit status: 0`. Record the error exactly.

If it differs: if the second check still fails, the bad line is still there or `sed` removed the wrong one. Run `cat -n sshd_practice` and compare it with Part 6.

**Part 9: Prove the effective settings with `sshd -T` (lab guest only).**

Purpose: see every value `sshd` would use, including the ones you didn't set.

Do:

**Linux**

```bash
# Print every setting sshd would use (-T), including defaults; keep five of them
/usr/sbin/sshd -T -f sshd_practice | grep -E "^(passwordauthentication|permitrootlogin|maxauthtries|strictmodes|allowagentforwarding) "
```

```text
maxauthtries 3
permitrootlogin no
passwordauthentication no
strictmodes yes
allowagentforwarding yes
```

Expected: five lines, one per setting. Record the five values. Which two did you not set yourself, and what does each mean?

If it differs: if nothing prints, `sshd -T` stopped before printing; run Part 7's check again and fix what it reports.

**Part 10: Review two RDP exposures.**

Purpose: practice the RDP risk reasoning from the worked example. There are no commands.

Do: Northstar has two Windows machines with RDP turned on. Machine A runs Windows Server 2008 R2, has port 3389 forwarded from the internet, has NLA off and has had no updates since 2018. Machine B runs Windows 11, is reachable on 3389 only from inside the VPN, has NLA on, and the VPN requires MFA. For each machine, write down the main risks. Then rank the two and list the defenses you'd recommend for the worse one.

Expected: a short written answer you can compare with the answers below.

If it differs: if your answer names only password guessing, reread "RDP: a remote Windows desktop" for the second problem.

When you finish, you have two key files with the right permissions, a wrong-passphrase error, two different host key fingerprints, your client's banner, a config that passes `sshd -t`, the recorded error from Part 8, five values from Part 9 (or the supplied data on WSL2), and a written RDP review.

## Summary

- SSH gives an encrypted remote shell on TCP port 22; RDP gives a remote Windows desktop on port 3389 (TCP and UDP).
- An SSH server's version banner is sent before encryption, so anyone who connects learns its software and build.
- Exposed RDP is a top ransomware entry point; put it behind a VPN or gateway, keep NLA on, require MFA and patch (BlueKeep was pre-authentication and wormable).
- SSH clients identify servers by host keys. Trust on first use is only safe if you verify the fingerprint out of band; a changed host key warning is a possible man-in-the-middle until proven otherwise.
- Public-key authentication keeps the private key on your machine and leaves nothing to guess; protect the key with a passphrase and `600` permissions.
- StrictModes makes `sshd` ignore keys in files others can write, and agent forwarding lets a compromised server use your keys while you're connected.
- Harden `sshd_config` (no passwords, no root, AllowUsers), test with `sshd -t`, prove with `sshd -T`, and keep a session open while you reload.

### Key terms

- **Secure Shell (SSH):** A protocol for logging in to a remote computer and running commands over an encrypted connection.
- **Port 22:** The TCP port SSH normally uses.
- **Version banner:** The `SSH-protoversion-softwareversion` line each side sends before encryption starts.
- **Port forwarding:** Carrying connections through an SSH tunnel to a host and port on the other side.
- **Jump hosts:** Hardened servers that administrators must connect through to reach other servers; also called bastions.
- **Remote Desktop Protocol (RDP):** Microsoft's protocol for using a Windows computer's desktop from another computer.
- **Port 3389:** The TCP and UDP port registered for RDP.
- **Network Level Authentication (NLA):** An RDP setting that makes users authenticate before a remote session is set up.
- **Host key:** The key pair that identifies an SSH server.
- **Fingerprint:** A short hash of a public key, used to compare keys by eye.
- **Trust on first use (TOFU):** Accepting a server's host key the first time you connect and checking it on every later connection.
- **Verify the fingerprint out of band:** Confirm a host key fingerprint through a different channel than the connection itself.
- **Known_hosts file:** The client's file of servers and their accepted host keys, `~/.ssh/known_hosts`.
- **Password authentication:** Logging in by sending a password for the server to check.
- **Public-key authentication:** Logging in by proving you hold the private key matching a public key the server already has.
- **Private key:** The half of a key pair that never leaves your computer.
- **Public key:** The half of a key pair you share; servers store it to recognize you.
- **Authorized_keys file:** The file on a server, `~/.ssh/authorized_keys`, that lists the public keys allowed to log in to that account.
- **Passphrase:** A secret that encrypts a private key file so a stolen copy can't be used.
- **StrictModes:** The `sshd_config` setting that makes `sshd` check the ownership and permissions of a user's files before accepting a login.
- **Ssh-agent:** A program that holds decrypted SSH keys in memory for a session.
- **Agent forwarding:** Letting a remote server use your local SSH agent for onward connections.

## Check your answers

1. **The protocol version and the exact server software and build** (for example `SSH-2.0` and the `OpenSSH_...` version with its Ubuntu build, as in the server banner above). The banner is readable because RFC 4253 has both sides exchange versions before they negotiate encryption; the session can't be encrypted until they've agreed how.
2. **Any two of these:** attackers can guess or reuse stolen passwords all day against it; a pre-authentication flaw like BlueKeep needs no password at all on unpatched systems; a successful login gives an interactive desktop, which is what ransomware operators use; and CISA reports it's a common real-world ransomware entry route. A strong password addresses only the first.
3. **Because NLA only stops people who can't authenticate.** It forces authentication before a session is built, so an anonymous attacker can't reach the vulnerable code. Microsoft notes that an attacker with valid credentials can still pass NLA and exploit the flaw. Patching is the real fix.
4. **The server may have been reinstalled or had its keys regenerated, or someone may be intercepting the connection** (a man in the middle, or a different machine now answering at that address). Before deleting the line, confirm the new fingerprint through another channel, such as the server console or its administrator. If it doesn't match, treat it as an incident.
5. **Because there's nothing to guess.** The private key never leaves your machine and is far too long to guess, so password-guessing attacks fail completely once passwords are turned off. A password can be guessed, reused from another breach or phished.
6. **Because otherwise you can lock yourself out.** If keys don't work for some reason (wrong permissions, wrong file, StrictModes) and passwords are already off, there's no way back in remotely. Proving key login first, and keeping a session open, means a mistake costs nothing.

**Try it answers.**

- **Part 2.** the private key shows `-rw-------` (only you can read or write it) and the public key `-rw-r--r--`. The fingerprint starts with `SHA256:` and matches the one `ssh-keygen` printed when you created the key.
- **Part 3.** with the wrong passphrase, `ssh-keygen` can't decrypt the file, so it prints an error and no key. With the right one it prints the public key, the same type and key as `id_practice.pub`. Someone who steals the file but not the passphrase is stuck at the first result.
- **Part 4.** the two fingerprints share nothing, because they come from different keys. If a server at `practice.lab.test` offered the impostor key, `ssh` would compare it with the saved one, print `WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!` and refuse to continue. The fingerprint the administrator read you matches the saved key, not the offered one, so you don't delete the `known_hosts` line: you treat it as a possible man in the middle and report it.
- **Part 5.** `SSH-2.0` is the protocol version, `OpenSSH_9.6p1` is the software version, and the part after the space, `Ubuntu-...`, is the comment holding your Ubuntu package build. Every server you connect to learns all three before encryption starts.
- **Part 7.** no output and `exit status: 0`, which means the file is valid. On WSL2 only, the supplied data shows the other side: a broken file produces a message naming the file and the line.
- **Part 8.** `sshd` prints `sshd_practice line 6: unsupported option "sometimes".`, the same form as the lesson's `unsupported option "maybe"` line, and exits with a non-zero status. OpenSSH checks the value before it decides whether an earlier line already set the keyword, which is why the duplicate bad line still fails. After `sed` removes it, the check passes again. This is the error `sshd -t` exists to catch before a reload.
- **Part 9.** `passwordauthentication no`, `permitrootlogin no`, `maxauthtries 3`, `strictmodes yes` and `allowagentforwarding yes`. You didn't set StrictModes or AllowAgentForwarding; both come from defaults. StrictModes yes is the safe default. AllowAgentForwarding yes means the server would let clients forward their agents, so a hardened config would add `AllowAgentForwarding no`. On WSL2 only, the lesson's supplied `sshd -T` output shows that hardened version: `allowagentforwarding no` was set, and `strictmodes yes` came from the default.
- **Part 10.** Machine A is far worse. Anyone on the internet can guess or reuse passwords against it; with NLA off and no updates since 2018 it's open to BlueKeep with no password at all; and a successful login gives an interactive desktop, the ransomware route CISA describes. Recommend removing the port forward and reaching it only through the VPN, patching it or replacing it if it can't be patched, turning NLA on, requiring MFA, and locking out and alerting on repeated failed logins. Machine B already follows the defenses; its main remaining risk is a stolen VPN login, which MFA makes much harder.

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- IETF, [RFC 4253: The Secure Shell (SSH) Transport Layer Protocol](https://www.rfc-editor.org/rfc/rfc4253.html) (January 2006): port 22 (section 4.1), the version exchange with its line format and 255-character limit (section 4.2), and the key exchange that follows it (section 7.1).
- IETF, [RFC 4251: The Secure Shell (SSH) Protocol Architecture](https://www.rfc-editor.org/rfc/rfc4251.html) (January 2006): host key trust models, the risk of accepting keys on first connection, and checking fingerprints by telephone or another channel (section 4.1).
- Ubuntu manual pages for Ubuntu 24.04 (noble), OpenSSH 9.6: [ssh(1)](https://manpages.ubuntu.com/manpages/noble/en/man1/ssh.1.html) (agent forwarding warning and the jump host alternative, host key checking, private key permissions, `-L` and `-J`), [ssh_config(5)](https://manpages.ubuntu.com/manpages/noble/en/man5/ssh_config.5.html) (StrictHostKeyChecking, ForwardAgent, BatchMode and their defaults), [sshd_config(5)](https://manpages.ubuntu.com/manpages/noble/en/man5/sshd_config.5.html) (first value wins, Include, StrictModes, PermitRootLogin, PasswordAuthentication, KbdInteractiveAuthentication, AllowUsers, MaxAuthTries, AllowAgentForwarding, DebianBanner and their defaults) and [ssh-keygen(1)](https://manpages.ubuntu.com/manpages/noble/en/man1/ssh-keygen.1.html) (`-l`, `-y`, `-P`, `-F`, `-H`), opened November 12, 2026.
- Ubuntu packages, [openssh-server in Ubuntu 24.04 (noble)](https://packages.ubuntu.com/noble/openssh-server): the server is a separate package from the client tools (read November 8, 2026).
- man7.org, [unshare(1)](https://man7.org/linux/man-pages/man1/unshare.1.html) (opened November 8, 2026): `-r` maps your user to the superuser inside a new user namespace, and `-n` creates a new network namespace. This is the lesson's rootless route for the client banner.
- Output: the `nc` banner, the capture line and the `sshd` outputs were captured on the Ubuntu 24.04 lab guest (OpenSSH 9.6p1, package 1:9.6p1-3ubuntu13.20) on November 12, 2026, because WSL2 Ubuntu has no `sshd`.
- IANA, [Service Name and Transport Protocol Port Number Registry](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml?search=3389): port 3389, `ms-wbt-server`, TCP and UDP.
- Microsoft Security Response Center, [Prevent a worm by updating Remote Desktop Services (CVE-2019-0708)](https://www.microsoft.com/en-us/msrc/blog/2019/05/prevent-a-worm-by-updating-remote-desktop-services-cve-2019-0708) (May 2019): pre-authentication, wormable, affected versions, NLA as partial mitigation.
- Microsoft Learn, [How to enable Remote Desktop](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/clients/remote-desktop-allow-access): Network Level Authentication, accessed October 30, 2026.
- CISA, [#StopRansomware: BlackSuit (Royal) Ransomware, AA23-061A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-061a) (updated August 27, 2024): RDP compromise as the second most common initial access vector, in about 13.3 percent of incidents, and recommended mitigations.
- OpenSSH, [OpenSSH 8.0 release notes](https://www.openssh.org/txt/release-8.0) (April 2019): the first-connection prompt accepts a pasted fingerprint as a synonym for `yes`.
- OpenSSH portable source at tag V_9_6_P1, [sshd.c](https://raw.githubusercontent.com/openssh/openssh-portable/V_9_6_P1/sshd.c) and [servconf.c](https://raw.githubusercontent.com/openssh/openssh-portable/V_9_6_P1/servconf.c) (opened November 12, 2026): the `/run/sshd` check runs only as root, test mode needs no root but a loadable host key, and the `unsupported option` error format.
- Launchpad bug 2107356, [sshd -t check failed when sshd not running](https://lists.snapcraft.io/archives/foundations-bugs/2025-April/536760.html) (April 2025): `Missing privilege separation directory: /run/sshd` on Ubuntu 24.04 with the service stopped.
- Launchpad bug 2088207, [cloud-init enables ssh password auth in an unexpected config file](https://lists.snapcraft.io/archives/foundations-bugs/2024-November/527297.html) (November 2024): a `PasswordAuthentication yes` file in `/etc/ssh/sshd_config.d/` on Ubuntu Server 24.04 overrides the main file.

---

Previous: [HTTP and the web](05-03_http.md) (Lesson 5.3)

[Module 5 overview](00_Module_overview.md)

Next: [File sharing and directory protocols](05-05_smb-and-ldap.md) (Lesson 5.5)

# Lesson 22.10: Finding and removing Linux persistence

Module 22: Authorized security testing · about 100 minutes · status: reviewed · facts checked 2026-12-06

## Why this matters

In [Detecting and removing Meterpreter](22-09_detecting-and-removing-meterpreter.md) (Lesson 22.9) Imani Walker killed a remote-control program on the lab's target and deleted its files. Naledi Dlamini, who owns the machine, then asked the question every owner asks: "If I restart it, is it still gone?" Killing a process answers nothing about the next boot. Someone who had root on a machine for an hour could have told it to start their program again at every restart, to run a command every minute, or to let them log back in with a key of their own. Those arrangements are called persistence, and none of them is a running process you can find and kill.

This lesson is about finding them and removing them. You don't need an attacker to practice it. You need a machine, root on it, and a harmless thing to plant. You'll list the places a Linux system starts things from, record them before anything is changed, plant three markers by hand, find them three different ways, watch them survive a restart, and then remove them and prove the removal with another restart. The proof is the part most cleanups skip.

## Before you start

- Recall written authorization, scope and stop conditions from [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1). Everything here is done to the lab target only, by you, as its administrator.
- Recall finding a process from its connection, recording a file's hash before removing it, and why killing a process is not the end, from [Detecting and removing Meterpreter](22-09_detecting-and-removing-meterpreter.md) (Lesson 22.9).
- Recall units, services, timers and `systemctl` from [Processes and services](../03_Linux_fundamentals/03-04_linux-services.md) (Lesson 3.4).
- Recall crontab lines, the five time fields and why `%` needs a backslash from [Shell environment, scheduling and archives](../03_Linux_fundamentals/03-07_linux-ops.md) (Lesson 3.7).
- Recall `dpkg` and the database of installed packages from [Software and package trust](../03_Linux_fundamentals/03-03_linux-packages.md) (Lesson 3.3).
- Recall SSH key pairs, host keys and trust on first use from [Remote access: SSH and RDP](../05_Core_network_services/05-04_ssh-and-rdp.md) (Lesson 5.4).
- Recall eradication, removing what was added and closing the way in, from [Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5).

This lesson has two parts, and they need different machines.

- **The modern places** (the first section and Try it Parts 1 and 2) need only your WSL2 Ubuntu 24.04 terminal. Nothing in them needs sudo or the network, so everyone does this part.
- **The markers, the hunt and the removal** (the second and third sections and Try it Part 3) need the Kali lab VM and the Metasploitable 2 target, NSLAB-MS2, both running on the VirtualBox internal network `nslab-target` with Kali's other two cables unplugged, and the target restored to its clean snapshot first. No exploit and no Metasploit is used. You log in to the target with the account Rapid7's Metasploitable 2 page gives, over SSH from Kali, so that you can paste. If you haven't built the VMs, read those sections with the course's real output.

The course ran every block on December 6, 2026. The WSL blocks ran in WSL2 Ubuntu 24.04 from a fresh home folder. The Kali blocks ran on Kali 2026.1 with OpenSSH 10.3, and the target blocks ran on the Metasploitable 2 image, an Ubuntu 8.04 system with OpenSSH 4.7, through an SSH login from Kali, with both VMs restored first. One thing was replaced in the printed output: wherever the target printed its login name, the course put `<hidden>`, because the course never prints a lab login. Times and the hashes of files that hold a time or a fresh key differ on every run. The course's target received the address 10.66.6.100 and Kali 10.66.6.101; if yours differ, change the address in the first Kali block.

Only NSLAB-MS2 is changed in this lesson, and it is restored to its snapshot at the end. Never move the target to a NAT, bridged or host-only adapter to "make something work".

## What you'll be able to do

- Name the places a Linux system starts things from, on a 2008 system and on a current one, and the ATT&CK technique each belongs to.
- Record a baseline of those places and use it to find what was added.
- Find an added boot script, cron line and login key without a baseline, by package ownership and by file times, and say what each check misses.
- Remove each one completely, and prove the removal with a restart and a comparison.

## Where a system starts things

### The problem

Imani has a short list from [Detecting and removing Meterpreter](22-09_detecting-and-removing-meterpreter.md) (Lesson 22.9): a process, the file behind it, a connection. All three are things that exist right now. Naledi's question is about later. What on this machine will start something at the next boot, at the next minute, or at the next login, without anyone typing a command? Until Imani can list those places, she can't say that any of them is clean.

### The places

Every operating system has a small number of mechanisms that start programs without a person. An administrator uses them all day, and they are the same ones an intruder uses to stay. MITRE ATT&CK groups that use under the tactic it calls Persistence. This lesson works with four of them.

| Place | What starts things there | ATT&CK technique |
| --- | --- | --- |
| Boot scripts and `rc.local` | The system, at startup | T1037.004, RC Scripts |
| systemd services | The system, at startup or on demand | T1543.002, Systemd Service |
| cron and systemd timers | The scheduler, at set times | T1053.003, Cron, and T1053.006, Systemd Timers |
| `authorized_keys` | The SSH server, when someone logs in with a matching key | T1098.004, SSH Authorized Keys |

The last row is different in kind. Nothing runs from it. Each user's **authorized keys file**, `~/.ssh/authorized_keys` unless the server is set up otherwise, holds one public key on each line, and whoever holds the matching private key can log in as that user, with no password, for as long as the line stays there. ATT&CK files it under changing an account, not under starting a program, and a hunt has to cover both kinds.

[Shell environment, scheduling and archives](../03_Linux_fundamentals/03-07_linux-ops.md) (Lesson 3.7) named one more place, the shell startup files such as `~/.bashrc` (T1546.004). This lesson doesn't plant anything there, but the baseline method in the next section covers any file you add to its list.

The target in the next section is from 2008 and starts things the old way. A current Ubuntu uses systemd. Start with the current one, since it is what you will meet at work.

![Four places a Linux system starts things without a person: boot scripts and rc.local, systemd services, and cron and systemd timers start programs, while an authorized_keys line changes an account so its key can log in with no password. Each row gives its ATT&CK technique.](assets/22-10-persistence-places.svg)

### Worked example: the places on a current system

Everyone can do this part. Open your WSL2 Ubuntu terminal. The block only reads.

**Linux**

```bash
# Make this lesson's folder in your lab guest and stand in it
mkdir -p ~/m22lab/persist && cd ~/m22lab/persist
# Show process 1, the program that starts everything else
ps -p 1 -o pid=,comm=
# Count the units systemd will start at boot
systemctl list-unit-files --state=enabled --no-pager --no-legend | wc -l
# List the first six of them
systemctl list-unit-files --state=enabled --no-pager --no-legend | head -n 6
# List the enabled timers: systemd's own scheduler, beside cron
systemctl list-unit-files --type=timer --state=enabled --no-pager --no-legend
# List the system cron files, then count the lines of your own crontab
ls /etc/cron.d; crontab -l 2> /dev/null | wc -l
# Count the keys allowed to log in as you
cat ~/.ssh/authorized_keys 2> /dev/null | wc -l
# Show where one enabled unit's file lives
systemctl show -p FragmentPath --value cron.service
# Ask the package database which package owns that file
dpkg -S "$(systemctl show -p FragmentPath --value cron.service)"
```

```text
      1 systemd
55
apport-autoreport.path                 enabled enabled
tpm-udev.path                          enabled enabled
apparmor.service                       enabled enabled
apport.service                         enabled enabled
atd.service                            enabled enabled
cloud-config.service                   enabled enabled
apport-autoreport.timer enabled enabled
apt-daily-upgrade.timer enabled enabled
apt-daily.timer         enabled enabled
dpkg-db-backup.timer    enabled enabled
e2scrub_all.timer       enabled enabled
fstrim.timer            enabled enabled
logrotate.timer         enabled enabled
man-db.timer            enabled enabled
motd-news.timer         enabled enabled
phpsessionclean.timer   enabled enabled
snapd.snap-repair.timer enabled enabled
ua-timer.timer          enabled enabled
e2scrub_all
php
0
0
/usr/lib/systemd/system/cron.service
cron: /usr/lib/systemd/system/cron.service
```

Process 1 is `systemd`, as in [Processes and services](../03_Linux_fundamentals/03-04_linux-services.md) (Lesson 3.4). The course's system had 55 enabled unit files, and the list shows what "enabled" covers: not only services but also path units and timers. The timer list is the scheduler most people forget. A cleanup that reads every crontab and never runs `systemctl list-unit-files --type=timer` has checked half of the scheduling on a current system.

The next lines are the older places, which a current system still has. `/etc/cron.d` holds system cron files, here two of them. Your own crontab had 0 lines and your `authorized_keys` had 0 keys on the course's fresh home; yours may differ, and that is the point of looking. Write down what is normal for your machine before you need to know.

The last two lines introduce the idea the rest of the lesson leans on. `systemctl show` printed the file behind one unit, `/usr/lib/systemd/system/cron.service`, and `dpkg -S` printed which installed package that file belongs to: `cron`. A file in a start-up place that belongs to a package arrived with software someone installed. A file there that no package claims was put there some other way. That is not proof of anything bad, since administrators write unit files too, but it is the shortest list worth reading first.

Now run that question against every enabled unit.

**Linux**

```bash
# Stand in the lesson folder
cd ~/m22lab/persist
# owned FILE: does any package claim this file? Some packages record /lib/... for a file that now sits under /usr/lib/..., so try both
owned() { dpkg -S "$1" > /dev/null 2>&1 || dpkg -S "${1#/usr}" > /dev/null 2>&1; }
# For every enabled unit, find its file and print it if no package claims it
systemctl list-unit-files --state=enabled --no-pager --no-legend | awk '{print $1}' | while read -r u; do
  # Ask systemd for the path of this unit's file
  p=$(systemctl show -p FragmentPath --value "$u" 2> /dev/null)
  # If there is a path and no package claims it, print it
  [ -n "$p" ] && { owned "$p" || echo "no package owns $p"; }
done
# The same check for the system cron files
for f in /etc/cron.d/*; do owned "$f" || echo "no package owns $f"; done
# Count the enabled units the loop could not look up (templates such as getty@.service have no single file)
systemctl list-unit-files --state=enabled --no-pager --no-legend | grep -c '@\.'
# Count the files and links under the system unit folder changed in the last 30 days
find /etc/systemd/system -xdev \( -type f -o -type l \) -mtime -30 | wc -l
```

```text
1
10
```

On the course's system the two loops printed nothing: every enabled unit's file and every file in `/etc/cron.d` belonged to a package. The `1` is one enabled unit the loop can't look up, the template `getty@.service`, which has no single file of its own. The `10` counts files and links under `/etc/systemd/system` changed in the last 30 days; on a machine you look after, you should be able to say what each of them was.

The function `owned` tries two paths, and the reason is a trap worth knowing. The course first wrote the loop with a plain `dpkg -S` and it printed nine names, among them `/usr/lib/systemd/system/ssl-cert.service`. None of the nine was a real finding. On this system `/lib` is a link to `usr/lib`, so each of those files has two names, and the package database had recorded the other one: asked for `/lib/systemd/system/ssl-cert.service`, `dpkg -S` answered `ssl-cert` at once. It compares names as text, so it found nothing under the `/usr/lib` name. A check that reports nine innocent files trains you to ignore it. Test a detection on a machine you know is clean before you trust what it says about one that isn't.

### Check your understanding

1. A colleague says they checked a server for scheduled jobs by reading `/etc/crontab` and every user's crontab. On a current Ubuntu system, what did they miss?
2. Why does a line in `authorized_keys` count as persistence although it never starts a program?
3. The first version of the ownership loop printed nine files that no package seemed to own. What was wrong, and what is the general lesson about a new check?

## A baseline, three markers and the hunt

### The problem

On the lab target Imani has what she rarely has at work: the machine in a state she trusts, before anything is added. She can record that state now and compare against it later. She also wants to know how far she would get without that record, because on most real incidents nobody made one. So she does both, on purpose, with three harmless markers of her own standing in for whatever an intruder would have left.

### Worked example: connect and record a baseline

This part needs both lab VMs. Restore NSLAB-MS2 to its clean snapshot, start it, then start Kali, as the setup page shows. Work in a Kali terminal.

**Linux**

```bash
# Make this lesson's folder on Kali and stand in it
mkdir -p ~/m22lab/persist && cd ~/m22lab/persist
# Type the login name from Rapid7's Metasploitable 2 page; U keeps it for the next command
read -r -p "Target login name: " U
# Write ssh-old.conf: the target's address, your login name, the old key type its 2008 SSH server needs, one warning turned off, and a known-hosts file kept in this folder
cat > ssh-old.conf <<EOF
Host target
  HostName 10.66.6.100
  User $U
  HostKeyAlgorithms +ssh-rsa
  PubkeyAcceptedAlgorithms +ssh-rsa
  WarnWeakCrypto no-pq-kex
  StrictHostKeyChecking accept-new
  UserKnownHostsFile ~/m22lab/persist/known_hosts
EOF
# Try a plain ssh without the file (BatchMode: never ask for anything) and read why it is refused
ssh -o BatchMode=yes "$U@10.66.6.100" true
# Use the file: run one command on the target (asks for the password)
ssh -F ssh-old.conf target 'uname -r'
```

```text
Unable to negotiate with 10.66.6.100 port 22: no matching host key type found. Their offer: ssh-rsa,ssh-dss
Warning: Permanently added '10.66.6.100' (RSA) to the list of known hosts.
2.6.24-16-server
```

The plain `ssh` was refused before any password was asked for, and the message says why: the server offered only the host key types `ssh-rsa` and `ssh-dss`, and today's client accepts neither by default. The target runs OpenSSH 4.7 on a system built in 2008. The file `ssh-old.conf` allows `ssh-rsa` again for this one host and for nothing else on your Kali, which is the right size for an exception. Its `WarnWeakCrypto` line turns off one warning: without it, the course's client printed three lines on every connection saying that the key exchange was not a post-quantum one. That is true, and on this target nothing can be done about it. `StrictHostKeyChecking accept-new` is trust on first use from [Remote access: SSH and RDP](../05_Core_network_services/05-04_ssh-and-rdp.md) (Lesson 5.4), written down, with the host key kept in this folder instead of your own `known_hosts`.

With the file, the same client connected, asked for the password and printed the target's kernel release.

Now open a second terminal tab on Kali and log in to the target with `ssh -F ssh-old.conf target`, giving the password from the same Rapid7 page. Keep both tabs open. From here on, the text before each block says which tab it belongs in. The first one goes in the target's tab.

**Linux**

```bash
# Make a work folder in your home folder on the target and stand in it
mkdir -p ~/persist && cd ~/persist
# Show the previous and the current runlevel
runlevel
# Write inv.sh: one sorted line for every link and file in the places this system starts things from
cat > inv.sh <<'EOF'
#!/bin/sh
{
  # Boot links in every runlevel folder: the link and the script it points to
  find /etc/rc?.d -type l -printf 'link %p -> %l\n'
  # Boot scripts, upstart jobs, rc.local, the inetd files, every cron file and every user's crontab: hash and path
  find /etc/init.d /etc/event.d /etc/rc.local /etc/inetd.conf /etc/xinetd.d /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron -type f -print0 | xargs -0 sha256sum
  # Every list of SSH keys allowed to log in: hash and path
  find /root /home -maxdepth 3 -name authorized_keys -print0 | xargs -0 sha256sum
} | sort
EOF
# Run it as root and keep the result as the baseline
sudo sh inv.sh > base.txt
# Count its lines, and the boot links among them
wc -l < base.txt; grep -c '^link' base.txt
# Print the baseline's own hash; write it down somewhere off this machine
sha256sum base.txt
# Show the commands rc.local already holds
grep -v -e '^#' -e '^$' /etc/rc.local
# Show the key lists the baseline already holds
grep authorized_keys base.txt
# Ask the package database who owns each boot script; print the ones no package claims
for f in /etc/init.d/*; do dpkg -S "$f" > /dev/null 2>&1 || echo "no package owns $f"; done
```

```text
N 2
338
210
bac5fa5eb52ba4b498e948eb72d2e6189ca9047379a4934bfa62e8f5df908b32  base.txt
nohup /usr/bin/rmiregistry >/dev/null 2>&1 &
nohup /usr/bin/unrealircd &
rm -f /root/.vnc/*.pid
HOME=/root LOGNAME=root USER=root nohup /usr/bin/vncserver :0 >/root/vnc.log 2>&1 &
nohup /usr/sbin/druby_timeserver.rb &
exit 0
6f336af3c01f6691b857f5c9068cd0be0a01922f10fb8dc9c41636090cb7af0c  /home/<hidden>/.ssh/authorized_keys
7732f84d327b318c463036a4fd027fde63b64893b2ecbf3e947dbe7617206f3d  /root/.ssh/authorized_keys
```

`runlevel` printed `N 2`: no previous runlevel, and 2 now. A **runlevel** is a numbered state of an old-style Linux system, and each one has a folder, `/etc/rc2.d` for runlevel 2, holding links to the scripts to run on entering it. The scripts themselves are in `/etc/init.d`. Each one is a **boot script**: a shell script the system calls with the word `start` or `stop`.

`inv.sh` is the baseline's whole method. It prints one line for every boot link with the script it points to, and one line with a SHA-256 for every file in the places from the table: the boot scripts, the files in `/etc/event.d` (where this release keeps files named `rc2`, `rcS`, `tty1` and the like), `rc.local`, the `inetd` and `xinetd` settings, every cron file, every user's crontab and every `authorized_keys` file under `/root` and `/home`. It is sorted so that two runs can be compared line by line. The course's baseline had 338 lines, 210 of them links, and its own hash began `bac5fa5e`.

That last hash matters more than it looks. A baseline kept on the machine it describes can be edited by anyone who has root there, and then it describes whatever they want. Write the hash down, or better, copy `base.txt` to another machine. You will check it again at the end.

Two things were already in the baseline, and a baseline doesn't judge them. `rc.local` starts five programs at every boot, among them a VNC server and an IRC server, because this image was built to be attacked. And two `authorized_keys` files already exist, one of them root's. A baseline records what is there, not what is good. On a server you look after, every one of those lines needs an owner who can say why it exists, and the time to ask is before an incident.

The last loop is the ownership check from the first section, in its 2008 form. It printed nothing: every script in `/etc/init.d` on the clean target, 74 of them, belongs to an installed package.

### Worked example: plant three markers

Stay in the target's tab.

**Linux**

```bash
# Stand in the work folder
cd ~/persist
# Marker 1: write a boot script that adds one line to a log each time it is started
cat > nslab-marker <<'EOF'
#!/bin/sh
# nslab-marker: a harmless course marker
case "$1" in
  start) echo "boot $(date '+%F %T')" >> /var/log/nslab-marker.log ;;
esac
exit 0
EOF
# Install it among the boot scripts, owned by root and runnable
sudo install -o root -g root -m 755 nslab-marker /etc/init.d/nslab-marker
# Link it into the runlevel folders with the default order
sudo update-rc.d nslab-marker defaults
# Has the boot script written its log yet?
ls -l /var/log/nslab-marker.log
# Marker 2: add a line to your own crontab that writes the time to a file every minute
( crontab -l 2> /dev/null; echo '* * * * * date "+cron \%F \%T" >> $HOME/persist/cron-marker.log' ) | crontab -
# Show your crontab now
crontab -l
# A marker that should not last: a file in /tmp
echo "tmp marker" > /tmp/nslab-marker.txt
```

```text
 Adding system startup for /etc/init.d/nslab-marker ...
   /etc/rc0.d/K20nslab-marker -> ../init.d/nslab-marker
   /etc/rc1.d/K20nslab-marker -> ../init.d/nslab-marker
   /etc/rc6.d/K20nslab-marker -> ../init.d/nslab-marker
   /etc/rc2.d/S20nslab-marker -> ../init.d/nslab-marker
   /etc/rc3.d/S20nslab-marker -> ../init.d/nslab-marker
   /etc/rc4.d/S20nslab-marker -> ../init.d/nslab-marker
   /etc/rc5.d/S20nslab-marker -> ../init.d/nslab-marker
ls: cannot access /var/log/nslab-marker.log: No such file or directory
* * * * * date "+cron \%F \%T" >> $HOME/persist/cron-marker.log
```

Marker 1 is a boot script that does one harmless thing: when it is called with `start`, it adds a line with the time to a log. `update-rc.d` printed the seven links it made. In runlevels 2 to 5 the link's name begins with `S`, for start, and in 0, 1 and 6 it begins with `K`, for stop: the manual page for `update-rc.d` on the target says `defaults` starts a service in runlevels 2345 and stops it in 016. The number 20 is the default place in the order among the other scripts.

Then `ls` could not find the log. Installing a boot script starts nothing. It is an instruction for next time, which is exactly why the process list from [Detecting and removing Meterpreter](22-09_detecting-and-removing-meterpreter.md) (Lesson 22.9) can't show it.

Marker 2 is one line in your own crontab, with each `%` escaped as [Shell environment, scheduling and archives](../03_Linux_fundamentals/03-07_linux-ops.md) (Lesson 3.7) explained. The file in `/tmp` is a fourth marker that is there to be lost; you will see why.

Marker 3 is made from Kali, so switch to the Kali tab.

**Linux**

```bash
# Stand in the lesson folder
cd ~/m22lab/persist
# Marker 3: make a new key pair with no passphrase, labeled nslab-marker
ssh-keygen -q -t rsa -N '' -C nslab-marker -f marker_key
# Add its public half to the list of keys allowed to log in on the target (asks for the password)
ssh -F ssh-old.conf target 'cat >> ~/.ssh/authorized_keys' < marker_key.pub
# Prove it: log in with the key only (BatchMode: no password prompt) and run one command
ssh -F ssh-old.conf -i marker_key -o BatchMode=yes target 'echo "key login worked on $(hostname)"'
```

```text
key login worked on metasploitable
```

The second `ssh` asked for the password one last time and appended the new public key to your `authorized_keys` on the target. The third was told never to ask for a password, and it ran its command anyway. From now on the private key `marker_key` is a way in that no password change will close.

### Worked example: the hunt

Wait until a minute has passed, so that the cron marker has run at least once. Then go back to the target's tab.

**Linux**

```bash
# Stand in the work folder
cd ~/persist
# Take the inventory again
sudo sh inv.sh > now.txt
# Compare it with the baseline: lines starting > are new, lines starting < are gone
diff base.txt now.txt
# Without a baseline, check 1: boot scripts no package owns
for f in /etc/init.d/*; do dpkg -S "$f" > /dev/null 2>&1 || echo "no package owns $f"; done
# Check 2: files and links under /etc, the cron spool and the home folders changed after the baseline file was written
sudo find /etc /var/spool/cron /root /home -xdev \( -type f -o -type l \) -newer base.txt | sort
# Check 3: when the marker and a stock boot script were last modified and last had their status changed
stat -c '%n: modified %y, status changed %z' /etc/init.d/nslab-marker /etc/init.d/cron
# What the cron marker has written so far
tail -n 2 cron-marker.log
```

```text
26a27
> 38463b602ca3ce3c4a7842ee5efc2b9f684f73fbac6a2fb793ecefe20a988e20  /var/spool/cron/crontabs/<hidden>
62d62
< 6f336af3c01f6691b857f5c9068cd0be0a01922f10fb8dc9c41636090cb7af0c  /home/<hidden>/.ssh/authorized_keys
94a95
> a2fcdbe504d66d78b8851632edaec248ef1c90bd7a1ddf924f01822de0a93069  /etc/init.d/nslab-marker
105a107
> c6766342c0231223291b8a21aef1f1dcf36e875e1e1ff1ca189be2b9ed1e9700  /home/<hidden>/.ssh/authorized_keys
133a136
> link /etc/rc0.d/K20nslab-marker -> ../init.d/nslab-marker
161a165
> link /etc/rc1.d/K20nslab-marker -> ../init.d/nslab-marker
192a197
> link /etc/rc2.d/S20nslab-marker -> ../init.d/nslab-marker
217a223
> link /etc/rc3.d/S20nslab-marker -> ../init.d/nslab-marker
242a249
> link /etc/rc4.d/S20nslab-marker -> ../init.d/nslab-marker
267a275
> link /etc/rc5.d/S20nslab-marker -> ../init.d/nslab-marker
284a293
> link /etc/rc6.d/K20nslab-marker -> ../init.d/nslab-marker
no package owns /etc/init.d/nslab-marker
/etc/init.d/nslab-marker
/etc/rc0.d/K20nslab-marker
/etc/rc1.d/K20nslab-marker
/etc/rc2.d/S20nslab-marker
/etc/rc3.d/S20nslab-marker
/etc/rc4.d/S20nslab-marker
/etc/rc5.d/S20nslab-marker
/etc/rc6.d/K20nslab-marker
/home/<hidden>/persist/cron-marker.log
/home/<hidden>/persist/now.txt
/home/<hidden>/persist/nslab-marker
/home/<hidden>/.ssh/authorized_keys
/var/spool/cron/crontabs/<hidden>
/etc/init.d/nslab-marker: modified 2026-12-06 18:12:22.000000000 -0500, status changed 2026-12-06 18:12:22.000000000 -0500
/etc/init.d/cron: modified 2008-04-08 14:02:28.000000000 -0400, status changed 2010-04-28 16:28:05.000000000 -0400
cron 2026-12-06 18:13:01
```

Read the comparison first. `diff` marks a line only in the baseline with `<` and a line only in the new inventory with `>`.

- The key list appears twice, once with its old hash and once with a new one. That pair is how a changed file looks.
- The crontab file and `/etc/init.d/nslab-marker` appear once each, with `>`: new files.
- Seven `link` lines are new, one for each runlevel folder.

Nothing else differs. With a baseline, all three markers were found in one command, including the one that starts nothing.

Now pretend the baseline doesn't exist.

**Check 1, ownership**, printed one line: no package owns `/etc/init.d/nslab-marker`. It found the boot script and nothing else. A crontab and a key list are user data that no package ever owns, so this check can't see them.

**Check 2, file times**, listed everything changed after `base.txt` was written: the script, its seven links, the crontab file, the key list, and the three files your own work made in `~/persist`. It found all three markers. But it only works if you know roughly when to look from, and it reads the modified time, which the next check shows is the weaker of two.

**Check 3, two times for one file.** The marker was modified in December 2026. The stock `cron` script beside it was modified in April 2008 and last had its status changed in April 2010. A file from this year among files from 2008 stands out. Someone who wanted it not to stand out could set its modified time back, because `touch` sets that time to any value the file's owner asks for. The status-changed time is different: the system sets it whenever the file's content, owner, permissions or times are changed, and `touch` has no option that sets it. A file whose modified time says 2008 and whose status-changed time says last Tuesday has told you when it was really touched.

The last line is the cron marker's own output, proof that it has been running while you looked.

### Check your understanding

4. The comparison showed `authorized_keys` on two lines and the boot script on one. What does each pattern mean?
5. The ownership check found one of the three markers. Why can it never find the other two?
6. A boot script shows a modified time of 2008 and a status-changed time of yesterday. What do you conclude, and why can't `touch` hide it?

## Removing it and proving it

### The problem

Imani knows where the three markers are. Naledi's question was about the next restart, and there are two versions of it. Would these have survived a restart if nobody had looked? And after the cleanup, how does anyone know they are gone, other than Imani saying so?

### Worked example: do they survive a restart?

In the target's tab, restart the machine.

**Linux**

```bash
# Restart the target; your SSH session closes
sudo reboot
```

Your SSH session ends. Wait until the target has been up for a minute, log in again with `ssh -F ssh-old.conf target`, and paste the next block.

**Linux**

```bash
# Stand in the work folder
cd ~/persist
# How long the system has been up
uptime
# The boot marker's log: written by the boot script, not by you
cat /var/log/nslab-marker.log
# The cron marker's last two lines: still being written
tail -n 2 cron-marker.log
# The /tmp marker
ls /tmp/nslab-marker.txt
# Count the lines the inventory has now that the baseline did not
sudo sh inv.sh > now.txt; diff base.txt now.txt | grep -c '^>'
```

```text
 18:15:31 up 1 min,  1 user,  load average: 0.12, 0.04, 0.01
boot 2026-12-06 18:14:13
cron 2026-12-06 18:13:01
cron 2026-12-06 18:15:01
ls: cannot access /tmp/nslab-marker.txt: No such file or directory
10
```

The machine had been up for one minute. The boot marker's log now exists and holds one line, written during startup by a script nobody ran by hand. The cron marker has a line from before the machine went down and one from after it came back. The inventory still has ten lines the baseline lacks.

The `/tmp` marker is gone. This system empties `/tmp` at every boot: its settings file `/etc/default/rcS` has `TMPTIME=0`, and its manual page says that value means files in `/tmp` are always removed at startup. So `/tmp` is a good place to look for what ran, and a poor place to look for what will run again.

Check the third marker from the Kali tab.

**Linux**

```bash
# Stand in the lesson folder
cd ~/m22lab/persist
# The key still opens the target after the restart
ssh -F ssh-old.conf -i marker_key -o BatchMode=yes target 'echo "key login worked on $(hostname)"; uptime'
```

```text
key login worked on metasploitable
 18:15:31 up 1 min,  1 user,  load average: 0.12, 0.04, 0.01
```

The key opened a freshly restarted machine. All three markers survived, and so would an intruder's.

### Worked example: remove them, and find what the first try leaves

Back in the target's tab, start with the removal most people would do first.

**Linux**

```bash
# Stand in the work folder
cd ~/persist
# The removal most people do first: delete the boot script
sudo rm /etc/init.d/nslab-marker
# Look for boot links that now point at nothing
find /etc/rc?.d -xtype l
# Count what else is still there: the log's lines, the crontab's marker lines, the key list's marker lines
wc -l < /var/log/nslab-marker.log; crontab -l | grep -c cron-marker; grep -c ' nslab-marker$' ~/.ssh/authorized_keys
```

```text
/etc/rc0.d/K20nslab-marker
/etc/rc1.d/K20nslab-marker
/etc/rc2.d/S20nslab-marker
/etc/rc3.d/S20nslab-marker
/etc/rc4.d/S20nslab-marker
/etc/rc5.d/S20nslab-marker
/etc/rc6.d/K20nslab-marker
1
1
1
```

The script is deleted, and `find` lists seven links that now point at nothing. Each is a **dangling link**: a link whose target doesn't exist. They do nothing today. But they are a standing instruction to run whatever file appears at `/etc/init.d/nslab-marker`, at every boot, as root, and the next person to write a file there need not be you. The three counts say the rest: the log, the crontab line and the key are all still present. Deleting the program was the smallest part of the job.

Now finish it.

**Linux**

```bash
# Stand in the work folder
cd ~/persist
# Remove the boot links (the script is already gone)
sudo update-rc.d nslab-marker remove
# Remove the log the script wrote
sudo rm /var/log/nslab-marker.log
# Take the marker's line out of your crontab, keeping any other lines
crontab -l | grep -v cron-marker | crontab -
# Delete only the marker's line from the key list
sed -i '/ nslab-marker$/d' ~/.ssh/authorized_keys
# Compare the inventory with the baseline
sudo sh inv.sh > now.txt; diff base.txt now.txt
# Remove the crontab itself, since the baseline shows you had none
crontab -r
# Compare again; no output from diff means no difference
sudo sh inv.sh > now.txt; diff base.txt now.txt && echo "inventory equals baseline"
```

```text
 Removing any system startup links for /etc/init.d/nslab-marker ...
   /etc/rc0.d/K20nslab-marker
   /etc/rc1.d/K20nslab-marker
   /etc/rc2.d/S20nslab-marker
   /etc/rc3.d/S20nslab-marker
   /etc/rc4.d/S20nslab-marker
   /etc/rc5.d/S20nslab-marker
   /etc/rc6.d/K20nslab-marker
15a16
> 199f25e684becf388bb5797ee6146110ecb13d6927f40c3895a185a304a488f5  /var/spool/cron/crontabs/<hidden>
inventory equals baseline
```

`update-rc.d` removed the seven links. Its manual page on the target says that `remove` expects the script to be deleted already, which is why the order above worked. Then the log, the crontab line and the key's line were removed, and the inventory was compared with the baseline.

One line was still new. The crontab had no lines left, but the crontab file itself still existed, and the baseline had none for this user. Removing the last line of a file is not the same as removing the file. `crontab -r` deleted it, and the second comparison printed nothing: the inventory equals the baseline.

That small surprise is the lesson of this section. The course wrote the removal steps carefully, and the first comparison still found something they had left. Any list of removal steps, yours or a tool's own uninstall list, is a claim about what was added. The comparison is what tests the claim.

### Worked example: prove it

Restart once more from the target's tab.

**Linux**

```bash
# Restart the target once more
sudo reboot
```

Wait a minute, log in again, and paste the proof.

**Linux**

```bash
# Stand in the work folder
cd ~/persist
# How long the system has been up
uptime
# The boot log must not have come back
ls /var/log/nslab-marker.log
# The cron marker's file must have stopped growing: compare its last line with the time now
tail -n 1 cron-marker.log; date '+now  %F %T'
# The inventory must equal the baseline
sudo sh inv.sh > now.txt; diff base.txt now.txt && echo "inventory equals baseline"
# The baseline must still have the hash you wrote down
sha256sum base.txt
```

```text
 18:17:24 up 1 min,  1 user,  load average: 0.05, 0.02, 0.00
ls: cannot access /var/log/nslab-marker.log: No such file or directory
cron 2026-12-06 18:15:01
now  2026-12-06 18:17:24
inventory equals baseline
bac5fa5eb52ba4b498e948eb72d2e6189ca9047379a4934bfa62e8f5df908b32  base.txt
```

After a restart the boot log has not come back, the cron marker's last line is older than the restart, the inventory equals the baseline, and the baseline still has the hash you wrote down. Then the door, from the Kali tab.

**Linux**

```bash
# Stand in the lesson folder
cd ~/m22lab/persist
# The key must be refused now; print ssh's exit code
ssh -F ssh-old.conf -i marker_key -o BatchMode=yes target 'echo "key login worked"'; echo "ssh exit code $?"
# Delete the key pair; it has no further use
rm marker_key marker_key.pub
```

```text
<hidden>@10.66.6.100: Permission denied (publickey,password).
ssh exit code 255
```

`Permission denied`, and exit code 255: the key is refused. Those five results are what you hand to Naledi, not the sentence "I removed it".

Two limits belong in the same report. The comparison covers the places in `inv.sh` and no others; a change somewhere it doesn't read, such as a shell startup file, would pass unnoticed until you add that file to the list. And this was a machine whose clean state you had recorded. Without that, [Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5)'s trusted restoration, rebuilding from a known-good image, is usually the safer answer than removal by hand. Here that image is one command away: type `exit` in the target's tab, power the target off and restore its clean snapshot from PowerShell on your PC, as the setup page shows, unless you are going on to Try it Part 3. Then shut Kali down normally.

### Check your understanding

7. After the boot script was deleted, seven links still pointed at its old path. Why is that worth fixing although they do nothing today?
8. The crontab's marker line was removed and the comparison still showed a difference. What was it, and what does it say about a list of removal steps?
9. Name three of the five results that prove the removal, and one thing the proof does not cover.

## Common mistakes

**Checking only what is running.** A boot script, a cron line and a key are not processes. The process list in [Detecting and removing Meterpreter](22-09_detecting-and-removing-meterpreter.md) (Lesson 22.9) was clean while all three markers were in place.

**Reading the crontabs and forgetting the timers.** A current system has two schedulers. List the enabled timers as well as every crontab, and on an old system read `/etc/cron.d` and each user's crontab, not only `/etc/crontab`.

**Deleting the program and stopping there.** The script was gone and seven links, a log, a crontab line and a key were not. Remove what was installed around a file, not only the file.

**Trusting a removal list without comparing.** The course's own steps left an empty crontab file behind. Compare with a baseline, or rebuild from a known-good image, before you say a machine is clean.

**Keeping the only baseline on the machine it describes.** Anyone with root there can edit it. Keep a copy, or at least its hash, somewhere else.

## Try it

This exercise takes about 30 minutes. Parts 1 and 2 run in WSL2 Ubuntu in `~/m22lab/persist`; nothing in them needs sudo or the network. Part 3 is optional and needs the two lab VMs, with the target in the state the last worked example left it or restored to its clean snapshot with the first two target blocks run again.

**Part 1: A marker in your own crontab**

Purpose: see where a user's crontab lives, and practice putting things back exactly as they were.

Do: save your crontab, add one marker line, look, and restore what you saved.

**Linux**

```bash
# Stand in the lesson folder
cd ~/m22lab/persist
# Save your crontab as it is now (an empty file if you have none)
crontab -l > cron.before 2> /dev/null
# Add a marker line that would write the time to a file every minute
( cat cron.before; echo '* * * * * date "+cron \%F \%T" >> $HOME/m22lab/persist/cron-marker.log' ) | crontab -
# Show the last line of your crontab
crontab -l | tail -n 1
# Show the folder where the system keeps one crontab file per user
ls -ld /var/spool/cron/crontabs
# Put the saved crontab back; if it was empty, remove the crontab instead
if [ -s cron.before ]; then crontab cron.before; else crontab -r; fi
# Show the last line of your crontab again, or the message that you have none
crontab -l 2>&1 | tail -n 1
```

```text
* * * * * date "+cron \%F \%T" >> $HOME/m22lab/persist/cron-marker.log
drwx-wx--T 2 root crontab 4096 Dec  6 16:21 /var/spool/cron/crontabs
no crontab for learner
```

Expected: the marker line, the folder's permissions, and at the end either your crontab's old last line or the message that you have none. Look at the permissions of `/var/spool/cron/crontabs`. As an ordinary user, could you list the other users' crontabs in that folder? What does that mean for the account a hunt has to run as? And why does the block save the crontab first and choose between `crontab cron.before` and `crontab -r` at the end?

**Part 2: Read what a unit starts**

Purpose: go from an enabled unit to the command it runs, the way you went from a link to a boot script.

Do: print the unit file behind `cron` and find what makes it start at boot.

**Linux**

```bash
# Print the unit file behind cron, without comment lines
systemctl cat cron.service --no-pager | grep -v '^#'
# Is it enabled?
systemctl is-enabled cron.service
# Show the link that makes it start at boot
ls -l /etc/systemd/system/multi-user.target.wants/cron.service
```

```text
[Unit]
Description=Regular background program processing daemon
Documentation=man:cron(8)
After=remote-fs.target nss-user-lookup.target

[Service]
EnvironmentFile=-/etc/default/cron
ExecStart=/usr/sbin/cron -f -P $EXTRA_OPTS
IgnoreSIGPIPE=false
KillMode=process
Restart=on-failure
SyslogFacility=cron

[Install]
WantedBy=multi-user.target
enabled
lrwxrwxrwx 1 root root 36 Sep  7 17:13 /etc/systemd/system/multi-user.target.wants/cron.service -> /usr/lib/systemd/system/cron.service
```

Expected: the unit file without its comment lines, the word `enabled`, and one link. Which line names the program that runs? Which line names the target the unit asked to be started with, and how does the link in the last line of output carry out that request? If you found a link like this one pointing at a unit file that no package owned, what would you read next?

**Part 3: A line added to an existing file (optional, lab VMs)**

Purpose: plant a marker that adds no file and no link, and see which of the three checks still finds it.

Do: in the target's tab, add one line to `rc.local`, compare, and restart.

**Linux**

```bash
# Stand in the work folder
cd ~/persist
# Keep a copy of rc.local
cp /etc/rc.local rc.local.orig
# Add one line before its "exit 0"
sudo sed -i 's|^exit 0$|echo "rc.local $(date +%F_%T)" >> /var/log/nslab-marker.log\nexit 0|' /etc/rc.local
# What the inventory says now
sudo sh inv.sh > now.txt; diff base.txt now.txt
# Count new links and new unowned boot scripts
diff base.txt now.txt | grep -c '^> link'; for f in /etc/init.d/*; do dpkg -S "$f" > /dev/null 2>&1 || echo "$f"; done | grep -c marker
# Restart the target
sudo reboot
```

```text
27a28
> 3bc49ce6da6a803463eb88922eb70ad89cc816f2aacef955b6249a90735c5acc  /etc/rc.local
31d31
< 4270bf92d16d0b8e5077b3f81598d51c2e7f3564a744705b2003592767c33aa2  /etc/rc.local
0
0
```

After the restart, wait a quarter of a minute, log in again and finish.

**Linux**

```bash
# Stand in the work folder
cd ~/persist
# The log the added line wrote at boot
cat /var/log/nslab-marker.log
# Who owns rc.local, according to the package database
dpkg -S /etc/rc.local
# Put the saved copy back and remove the log
sudo cp rc.local.orig /etc/rc.local; sudo rm /var/log/nslab-marker.log
# Compare with the baseline
sudo sh inv.sh > now.txt; diff base.txt now.txt && echo "inventory equals baseline"
```

```text
rc.local 2026-12-06_18:18:07
dpkg: /etc/rc.local not found.
inventory equals baseline
```

Expected: the comparison shows `rc.local` twice, the two counts are `0`, and after the restart the log holds one line that `rc.local` wrote. Which of the lesson's three checks found this marker, and why were the other two blind to it? What did `dpkg -S` say about `rc.local`, and what does that mean for the ownership check on this file? When you are done, type `exit`, power the target off and restore its clean snapshot, then shut Kali down.

## Summary

- Persistence is an arrangement for later, not a running process: a boot script or unit, a scheduled job, or a key that keeps a login open.
- A current system has services, timers, cron and key lists to read; a 2008 system has boot scripts, runlevel links, `rc.local`, cron and key lists.
- A baseline of those places, hashed and kept off the machine, found all three markers in one comparison.
- Without a baseline, package ownership found the boot script only, and file times found everything but depend on knowing when to look from; the status-changed time is harder to falsify than the modified time.
- All three markers survived a restart, and the file in `/tmp` did not.
- Removal is finished when a restart and a comparison say so: here that took the links, the log, the crontab file and the key's line, not only the script.

### Key terms

- **Authorized keys file:** A user's list of public keys allowed to log in as that user over SSH, by default `~/.ssh/authorized_keys`.
- **Runlevel:** A numbered state of an old-style Linux system, with a folder of links to the scripts run on entering it.
- **Boot script:** A script in `/etc/init.d` that the system calls with `start` or `stop`.
- **Dangling link:** A symbolic link whose target does not exist.

## Check your answers

1. **The systemd timers.** A current system has two schedulers, and `systemctl list-unit-files --type=timer` lists the second one. The course's system had twelve enabled timers and an empty user crontab.
2. **It keeps a way in open without anyone acting.** Whoever holds the matching private key can log in as that user, with no password, for as long as the line stays, and a password change doesn't close it.
3. **The loop asked `dpkg -S` for the `/usr/lib` name, and the package database had recorded the same files under `/lib`.** The names are compared as text. Test a new check on a machine you know is clean, so that its false alarms are found before they teach you to ignore it.
4. **Two lines, one `<` and one `>`, mean a file that changed: same path, new hash. One `>` line means a new file.** The key list existed before and gained a line; the boot script did not exist before.
5. **A crontab and a key list are user data that no package owns.** Ownership can only separate packaged files from unpackaged ones in places where packages put files, such as `/etc/init.d`.
6. **The file was changed yesterday and its modified time was set back.** `touch` sets the access and modified times only; the system sets the status-changed time itself whenever the file's content or its owner, permissions or times change.
7. **They are an instruction to run whatever appears at that path, as root, at every boot.** The next file written there starts automatically, and it need not be written by you.
8. **An empty crontab file remained where the baseline had none.** A list of removal steps is a claim about what was added; the comparison found what the list missed.
9. **Any three of: the boot log did not come back, the cron marker's last line is older than the restart, the inventory equals the baseline, the baseline's hash is unchanged, the key is refused.** Not covered: any place `inv.sh` does not read, such as a shell startup file.

**Try it answers.**

1. The real run printed the marker line, `drwx-wx--T 2 root crontab` for the folder, and `no crontab for learner`. **No: others have no permission on the folder, so an ordinary user can't list it. A hunt for every user's crontab has to run as root, which is why the lesson ran `inv.sh` with sudo. The block saves first because `crontab -r` removes the whole crontab: it is right only when there was none before, and otherwise the saved file is put back.**
2. The real run printed the unit file, `enabled`, and a link from `/etc/systemd/system/multi-user.target.wants/cron.service` to `/usr/lib/systemd/system/cron.service`. **`ExecStart=` names the program, `/usr/sbin/cron`. `WantedBy=multi-user.target` is the request, and enabling the unit made the link in that target's `wants` folder, which is what starts it at boot. For an unowned unit, read its `ExecStart=` line next and then the program it names.**
3. The real run printed `/etc/rc.local` on two lines with two hashes, then `0` and `0`, and after the restart `rc.local 2026-12-06_18:18:07` in the log. **Only the comparison found it, as a changed file. No file or link was added, so the ownership loop had nothing new to report, and `dpkg -S` said `/etc/rc.local` is not found in any package, before the change and after: an unowned file can't become more unowned. A file-times check would have shown `rc.local` as changed, if you knew when to look from. A line added to a file that already exists is found by comparing content.**

## Sources and further reading

Sources and facts checked as of December 6, 2026. The MITRE pages were read again on December 21, 2026; every tool fact was read from the tool or its manual page on the course's machines.

- MITRE ATT&CK: [T1037.004 RC Scripts](https://attack.mitre.org/techniques/T1037/004/), [T1543.002 Systemd Service](https://attack.mitre.org/techniques/T1543/002/), [T1053.003 Cron](https://attack.mitre.org/techniques/T1053/003/), [T1053.006 Systemd Timers](https://attack.mitre.org/techniques/T1053/006/) and [T1098.004 SSH Authorized Keys](https://attack.mitre.org/techniques/T1098/004/): the technique names, and Persistence among the tactics of each.
- The Metasploitable 2 target (Ubuntu 8.04), read on December 6, 2026: the manual pages `update-rc.d(8)` (what `defaults` and `remove` do, and that `remove` expects the script to be deleted already), `rcS(5)` (`TMPTIME`), `runlevel(8)`, `sshd(8)` (the `authorized_keys` file) and `crontab(1)` (`-r`); the files `/etc/default/rcS` and `/etc/rc2.d/README`.
- Kali 2026.1 with OpenSSH 10.3, read on December 6, 2026: `ssh_config(5)` for `WarnWeakCrypto` and its `no-pq-kex` value, and the client's own refusal and warning messages.
- WSL2 Ubuntu 24.04, read on December 6, 2026: `inode(7)` (the status-changed time), `touch(1)` (the times it can set), `crontab(1)`, and the output of `systemctl` and `dpkg -S` shown in the lesson.

---

Previous: [Detecting and removing Meterpreter](22-09_detecting-and-removing-meterpreter.md) (Lesson 22.9)

[Module 22 overview](00_Module_overview.md)

Next: [Running an authorized test end to end](22-11_running-an-authorized-test-end-to-end.md) (Lesson 22.11)

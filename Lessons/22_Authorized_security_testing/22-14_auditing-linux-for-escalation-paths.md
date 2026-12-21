# Lesson 22.14: Auditing Linux for escalation paths

Module 22: Authorized security testing · about 90 minutes · status: reviewed · facts checked 2026-12-06

## Why this matters

Most ways an ordinary account becomes root on a Linux server aren't clever. Someone gave a program the setuid bit, wrote a sudo rule for a script anyone could edit, or pointed a root cron job at a file in a folder another account owns. [Exploitation fundamentals](22-04_exploitation.md) (Lesson 22.4) named the pattern, misconfiguration-based escalation, and reviewed one modeled helper on paper. A tester lists these settings in the first minutes on a host, and so does an attacker. A defender should get there first, with the same list, and fix what it shows.

In this lesson you write a small audit script and run it as root in WSL2 to record what your system looks like now. Then you plant five weak settings by hand for a lab account that can't log in, find all five with the same script, fix them, and prove each fix by running the script again. A first fix that looks complete leaves three findings, and you find out why. Nothing in this lesson runs a planted program or acts as the lab account: the risk of each setting is explained in words. At the end everything you planted is removed, and the last audit matches the first byte for byte.

## Before you start

- Recall the setuid and setgid bits, `chmod`, `chown` and what sudo is, from [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2).
- Recall `dpkg` and the database of installed packages from [Software and package trust](../03_Linux_fundamentals/03-03_linux-packages.md) (Lesson 3.3).
- Recall units, `ExecStart=` and `User=` from [Processes and services](../03_Linux_fundamentals/03-04_linux-services.md) (Lesson 3.4).
- Recall file capabilities from [Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6).
- Recall crontab lines and their five time fields from [Shell environment, scheduling and archives](../03_Linux_fundamentals/03-07_linux-ops.md) (Lesson 3.7).
- Recall misconfiguration-based escalation and its links (a lower identity, a writable dependency, a higher-privilege consumer) from [Exploitation fundamentals](22-04_exploitation.md) (Lesson 22.4).
- Recall a baseline recorded before a change and compared after it, from [Finding and removing Linux persistence](22-10_finding-and-removing-linux-persistence.md) (Lesson 22.10), and why every test needs written permission, from [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1).

Everything runs in your WSL2 Ubuntu 24.04 terminal. Unlike the last few lessons, most blocks use sudo: an audit has to read what only root can read, and planting and fixing the settings changes system files. sudo may ask for your password. Nothing needs the lab VMs, the network or a new package: `find`, `getcap`, `setcap`, `visudo`, `namei` and the rest were already installed on the course's system, and this lesson installs nothing.

**Work only on a system you administer, and in one sitting.** These blocks change `/etc/sudoers.d`, `/etc/cron.d`, `/etc/systemd/system` and `/opt`. Run them in your own WSL2, never on a work or school machine. The weak settings exist from the third block until the cleanup block, the last one in the third section; if you have to stop in between, run the cleanup block first.

The course ran every block on December 6, 2026, in WSL2 Ubuntu 24.04 from a fresh home folder, with sudo 1.9.15p5, findutils 4.9.0, libcap2-bin 2.66, util-linux 2.39.3, passwd 4.13 and cron 3.0pl1. Your baseline will differ from the course's: it lists what your system has installed, and earlier lessons may have installed different things on yours. The lines this lesson plants, finds and fixes should match exactly.

## What you'll be able to do

- Name the five kinds of setting that let another account decide what root runs, and say what each one hands over.
- Write and run an audit that marks each setting FINDING or OK, against a baseline of your own system.
- Fix a setuid file, a file capability, a sudo rule, a cron job and a service unit, including the folders above them.
- Prove each fix with the same finder, and prove the cleanup by comparing with the baseline.

## Where escalation paths come from

### The problem

Root's power reaches other accounts only through things root runs or trusts: a program that runs as its owner, a rule that lets someone run a command as root, a job root starts on a schedule, a service root starts. Most of these are meant to be there. `sudo` itself is a setuid root program, and has to be. An audit that only lists them tells you nothing. It has to say which ones another account can change.

### Five kinds, one question

The audit in this lesson looks at five kinds of setting:

1. **Setuid and setgid files.** [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2)'s bits: the program runs with its file owner's user ID, or its group, whoever starts it.
2. **File capabilities.** [Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6)'s slices of root's power, stored on a program file and granted when it runs. The `capabilities(7)` manual describes `CAP_DAC_READ_SEARCH` as bypassing file read permission checks and directory read and execute permission checks.
3. **sudo rules.** A rule names who may run what, as whom. Ubuntu's `/etc/sudoers` ends with `@includedir /etc/sudoers.d`, and the `sudoers(5)` manual says sudo then reads each file in that folder, skipping names that end in `~` or contain a dot. A file there is a **sudoers drop-in**: a file that sudo reads as part of its policy, so a package or an administrator can add a rule without editing the main file. The manual adds a `NOPASSWD` tag that drops the password prompt for the commands after it.
4. **System cron jobs.** `/etc/crontab` and the files in `/etc/cron.d` name the account each job runs as. The `cron(8)` manual says Debian's cron reads the files in `/etc/cron.d` in the same format as `/etc/crontab`, user field included, and watches them for changes.
5. **Service units.** A unit in `/etc/systemd/system` names a program in `ExecStart=`. The `systemd.exec(5)` manual says a system service runs as root unless `User=` names another account.

For the last three the question is the same: can an account other than root change the program, the rule, the job or the file it points at? The `sudoers(5)` manual says why that matters: once sudo starts a program, the program can do whatever it likes, including start others. Whoever can rewrite a script that root runs decides what root does next.

The answer has to cover more than the file. You can change what a path means by editing the file, or by replacing it, and replacing it needs write access to the folder that holds it. The **write chain** of a path is the file and every folder above it, up to `/`. If any part of it can be changed by another account, so can whatever root finds at that path. `audit.sh`'s `chain` function walks it from the file up to `/` and stops at the first part that isn't owned by root, or that has a group or other write bit (octal 022, the same test as 22.4's model).

For setuid files and capabilities the question is different. No ordinary account can make a root-owned setuid file, so the audit asks where the file came from. A **package-owned file** is one the package database lists as installed by a package; `dpkg-query -S` names the package. A setuid file or a capability that no package owns was added by a person, and the audit marks it FINDING until someone can say why it's there.

![The Linux audit's two questions: for sudo rules, system cron jobs and service units, can another account change the file or anything in its write chain up to /; for setuid files and file capabilities, did a package put it there, or is it a finding until explained.](assets/22-14-two-questions.svg)

### Worked example: a baseline of your own system

The first block writes `audit.sh` and runs it once, before you change anything. Read the script before you run it: it only reads. `find -xdev` keeps it on the root filesystem, so it doesn't walk your Windows drive under `/mnt/c`. `getcap` prints each program's capabilities. Three loops print every active line of the sudo policy, of the system cron files and of the units in `/etc/systemd/system`, each with its verdict. The output is sorted, so two runs can be compared line by line.

**Linux**

```bash
# Make this lesson's folder in your lab terminal and stand in it
mkdir -p ~/m22lab/audit && cd ~/m22lab/audit
# Write audit.sh: it lists five kinds of setting that can let another account act as root, each marked FINDING or OK
cat > audit.sh <<'EOF'
# audit.sh: run it as root (sudo bash audit.sh); an ordinary user can't read the sudo policy or every folder
export LC_ALL=C
# chain PATH: print the first part of PATH, or a folder above it, that an account other than root could change
chain() {
  p=$1
  while :; do
    if [ -e "$p" ]; then
      set -- $(stat -L -c '%U %a' "$p")
      if [ "$1" != root ] || [ $(( 8#$2 & 8#022 )) -ne 0 ]; then echo "$p ($1 $2)"; return; fi
    fi
    [ "$p" = / ] && return
    p=$(dirname "$p")
  done
}
# pkg FILE: the package that installed FILE, or none (Ubuntu 24.04 lists some files under /bin, not /usr/bin)
pkg() {
  o=$(dpkg-query -S "$1" 2>/dev/null | head -n 1 | cut -d: -f1)
  [ -z "$o" ] && [ "${1#/usr}" != "$1" ] && o=$(dpkg-query -S "${1#/usr}" 2>/dev/null | head -n 1 | cut -d: -f1)
  echo "${o:-none}"
}
# verdict TEXT: FINDING and the first writable part of any absolute path in TEXT, else OK
verdict() {
  w=$(for x in $(printf '%s\n' "$1" | grep -o -E '(^|[ =;(])/[A-Za-z0-9_./-]+' | sed -E 's/^[ =;(]//'); do chain "$x"; done | head -n 1)
  if [ -n "$w" ]; then echo "FINDING writable: $w"; else echo OK; fi
}
{
# 1. setuid and setgid files on the root filesystem, and the package that installed each
find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -printf '%p %u %m\n' | while read -r f u m; do
  k=$(pkg "$f"); s=OK; [ "$k" = none ] && s=FINDING
  echo "SETID $s $f owner=$u mode=$m package=$k"
done
# 2. programs with file capabilities on the root filesystem, and the package that installed each
find / -xdev -type f -perm /111 -print0 | xargs -0 getcap 2>/dev/null | while read -r f c; do
  k=$(pkg "$f"); s=OK; [ "$k" = none ] && s=FINDING
  echo "CAP $s $f $c package=$k"
done
# 3. sudo rules in /etc/sudoers and the files sudo reads from /etc/sudoers.d (names with no dot and no final ~)
for f in /etc/sudoers $(ls /etc/sudoers.d | grep -v -E '[.~]' | sed 's|^|/etc/sudoers.d/|'); do
  grep -v -E '^[[:space:]]*(#|@|Defaults|$)' "$f" | tr -s ' \t' '  ' | while read -r l; do echo "SUDO $(verdict "$l") | $f: $l"; done
  w=$(chain "$f"); [ -n "$w" ] && echo "SUDO FINDING writable: $w | $f"
done
# 4. system cron jobs in /etc/crontab and /etc/cron.d, and the files themselves
for f in /etc/crontab /etc/cron.d/*; do
  grep -v -E '^[[:space:]]*(#|$|[A-Za-z_]+=)' "$f" | tr -s ' \t' '  ' | while read -r l; do echo "CRON $(verdict "$l") | $f: $l"; done
  w=$(chain "$f"); [ -n "$w" ] && echo "CRON FINDING writable: $w | $f"
done
# 5. service units in /etc/systemd/system: the unit file, the account it runs as and the programs it starts
find /etc/systemd/system -type f -name '*.service' | while read -r f; do
  u=$(grep -E '^User=' "$f" | tail -n 1 | cut -d= -f2)
  e=$(grep -E '^Exec[A-Za-z]*=' "$f" | cut -d= -f2- | sed -E 's/^[-@+!:]+//' | tr '\n' ' ' | sed 's/ $//')
  echo "UNIT $(verdict "$f $e") | $f user=${u:-root} exec=$e"
done
} | sort
EOF
# Run it as root and keep what it prints as the baseline: this system before you change anything
sudo bash audit.sh > baseline.txt
# Count the lines by kind and verdict
cut -d' ' -f1,2 baseline.txt | uniq -c
# Show every line except the long setuid and setgid list (that list is in baseline.txt)
grep -v '^SETID ' baseline.txt
```

```text
      3 CAP OK
      7 CRON OK
     26 SETID OK
      3 SUDO OK
CAP OK /usr/bin/ping cap_net_raw=ep package=iputils-ping
CAP OK /usr/lib/snapd/snap-confine cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_setgid,cap_setuid,cap_sys_chroot,cap_sys_ptrace,cap_sys_admin,cap_sys_resource=p package=snapd
CAP OK /usr/lib/x86_64-linux-gnu/gstreamer1.0/gstreamer-1.0/gst-ptp-helper cap_net_bind_service,cap_net_admin,cap_sys_nice=ep package=libgstreamer1.0-0
CRON OK | /etc/cron.d/e2scrub_all: 10 3 * * * root test -e /run/systemd/system || SERVICE_MODE=1 /sbin/e2scrub_all -A -r
CRON OK | /etc/cron.d/e2scrub_all: 30 3 * * 0 root test -e /run/systemd/system || SERVICE_MODE=1 /usr/lib/x86_64-linux-gnu/e2fsprogs/e2scrub_all_cron
CRON OK | /etc/cron.d/php: 09,39 * * * * root [ -x /usr/lib/php/sessionclean ] && if [ ! -d /run/systemd/system ]; then /usr/lib/php/sessionclean; fi
CRON OK | /etc/crontab: 17 * * * * root cd / && run-parts --report /etc/cron.hourly
CRON OK | /etc/crontab: 25 6 * * * root test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }
CRON OK | /etc/crontab: 47 6 * * 7 root test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.weekly; }
CRON OK | /etc/crontab: 52 6 1 * * root test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.monthly; }
SUDO OK | /etc/sudoers: %admin ALL=(ALL) ALL
SUDO OK | /etc/sudoers: %sudo ALL=(ALL:ALL) ALL
SUDO OK | /etc/sudoers: root ALL=(ALL:ALL) ALL
```

On the course's machine every line is OK: 26 setuid or setgid files and 3 programs with capabilities, all installed by packages, 3 sudo rules and 7 cron lines, and no service files in `/etc/systemd/system` (on Ubuntu that folder holds links to units, and `find -type f` skips links). The cron lines name only root-owned paths, and the sudo rules name no path at all, so there was nothing to check in them. One line shows why the package check is there: `snap-confine` carries ten capabilities, `cap_dac_read_search` and `cap_setuid` among them, and it's OK because the `snapd` package installed it that way. Your counts will differ. What matters is that `baseline.txt` now describes your system, and every later run is compared with it.

### Worked example: a listing is not a finding

A list of setuid files looks alarming until you ask where each came from. The next block takes three lines from the baseline and checks one of them by hand. It ends with `visudo -c`, sudo's own check: with no file named, the `visudo(8)` manual says it checks the syntax of the policy and every file it includes, and their ownership and permissions too.

**Linux**

```bash
# Stand in this lesson's folder
cd ~/m22lab/audit
# Show three of the setuid lines: the file, its owner and mode, and the package that put it there
grep -E '^SETID OK /usr/bin/(passwd|su|sudo) ' baseline.txt
# Ask dpkg which package owns passwd, the way audit.sh does
dpkg-query -S /usr/bin/passwd
# Show the mode of passwd: the s in the owner's execute place is the setuid bit
stat -c '%A %U %n' /usr/bin/passwd
# Check the whole sudo policy, with its files' owners and modes, the way sudo will read it
sudo visudo -c
```

```text
SETID OK /usr/bin/passwd owner=root mode=4755 package=passwd
SETID OK /usr/bin/su owner=root mode=4755 package=util-linux
SETID OK /usr/bin/sudo owner=root mode=4755 package=sudo
passwd: /usr/bin/passwd
-rwsr-xr-x root /usr/bin/passwd
/etc/sudoers: parsed OK
/etc/sudoers.d/README: parsed OK
```

The package database says `passwd` installed `/usr/bin/passwd`, and `stat` shows the `s` where the owner's `x` would be. `passwd`, `su` and `sudo` are setuid root because their job is to act for you as root, and each comes from a package Ubuntu maintains. Whether a package's own setuid program is safe isn't something this audit can judge; that's the maintainers' job and your update process's. The audit flags what nobody installed through a package, which is where a hand-made mistake shows up.

### Check your understanding

1. Why does `audit.sh` check every folder above a script, not only the script?
2. The baseline marks `/usr/bin/sudo` OK. What exactly has the audit checked about it, and what hasn't it?
3. A classmate removed `-xdev` from the `find` in `audit.sh` and it now crawls. Explain why the option matters in WSL2.

## Five weak settings, planted and found

### The problem

A clean baseline says nothing about the audit itself. Until you've seen it catch each kind of mistake, you don't know whether it would. So you make the mistakes on purpose, in a form that can't hurt anything, and check that every one of them shows up.

### A lab account that can't log in

All five settings give power to one account, `m22user`, made for this lesson. It has no home folder (`useradd -M`), its shell is `/usr/sbin/nologin`, and it has no password: `useradd` leaves the password field locked, and `passwd -S` prints `L` for that. A **locked account** is one whose stored password can match nothing, so nobody can log in to it with a password. The `passwd(1)` manual warns that a lock alone doesn't disable an account, because another way in, such as an SSH key, still works; `m22user` has no home folder for a key to live in either. So each setting below is a real misconfiguration on your system, and no person can use it. That's the shape every planted test should have: real enough for the finder, useless to anyone else, and gone at the end.

### Worked example: plant five weak settings

The comment above each line says which weak setting it makes. Three of them, the sudo rule, the cron job and the unit, point at copies of one do-nothing script, `job.sh`, which holds only `exit 0`. All of them live in `/opt/m22audit`, a folder owned by `m22user`. That's a sixth mistake, and you'll meet it in the third section. Two habits from real administration are in the block too. `install` copies a file and sets its owner and mode in the same command. And the sudo rule is checked with `visudo -cf` before it goes where sudo reads it: sudo reads every file in `/etc/sudoers.d`, so a mistake in one is a mistake in the whole policy.

**Linux**

```bash
# Stand in this lesson's folder
cd ~/m22lab/audit
# Make the lab account: no home folder (-M) and no login shell; useradd gives it no password, so its password is locked
sudo useradd -M -s /usr/sbin/nologin m22user
# Show the account's name and password state (L means locked)
sudo passwd -S m22user | cut -d' ' -f1,2
# Make the folder for the lab's programs, owned by the lab account
sudo install -d -o m22user -g m22user -m 0755 /opt/m22audit
# Weak setting 1: a copy of id, owned by root, with the setuid bit (mode 4755); no package installed it
sudo install -o root -g root -m 4755 /usr/bin/id /opt/m22audit/m22-id
# Write job.sh, the do-nothing script the next three settings point at
printf '#!/bin/sh\nexit 0\n' > job.sh
# Weak setting 2, part 1: install job.sh as the backup script, owned by the lab account
sudo install -o m22user -g m22user -m 0755 job.sh /opt/m22audit/m22-backup.sh
# Weak setting 2, part 2: write a sudo rule that lets the lab account run that script as root with no password
printf 'm22user ALL=(root) NOPASSWD: /opt/m22audit/m22-backup.sh\n' > m22audit.sudoers
# Check the rule's syntax before sudo reads it: a broken file in /etc/sudoers.d can stop sudo working for everyone
sudo visudo -cf m22audit.sudoers
# Install the rule where sudo reads it, owned by root and read-only (0440)
sudo install -o root -g root -m 0440 m22audit.sudoers /etc/sudoers.d/m22audit
# Weak setting 3, part 1: a copy of cat, owned by root
sudo install -o root -g root -m 0755 /usr/bin/cat /opt/m22audit/m22-cat
# Weak setting 3, part 2: give it the capability to read any file, whatever the file's permissions say
sudo setcap cap_dac_read_search+ep /opt/m22audit/m22-cat
# Weak setting 4, part 1: install job.sh as the cleanup script, owned by root but writable by every account (0777)
sudo install -o root -g root -m 0777 job.sh /opt/m22audit/m22-cleanup.sh
# Weak setting 4, part 2: write a system cron line that runs it as root at 03:17 every day
printf '17 3 * * * root /opt/m22audit/m22-cleanup.sh\n' > m22audit.cron
# Install the cron line where cron reads it
sudo install -o root -g root -m 0644 m22audit.cron /etc/cron.d/m22audit
# Weak setting 5, part 1: install job.sh as the service's program, owned by root
sudo install -o root -g root -m 0755 job.sh /opt/m22audit/m22-svc.sh
# Weak setting 5, part 2: write a service unit that starts it (this lesson never starts the unit)
printf '[Unit]\nDescription=Course lab unit, never started\n\n[Service]\nType=oneshot\nExecStart=/opt/m22audit/m22-svc.sh\n' > m22audit.service
# Install the unit writable by every account (0666)
sudo install -o root -g root -m 0666 m22audit.service /etc/systemd/system/m22audit.service
# Check the whole sudo policy again, now with the new file
sudo visudo -c
```

```text
m22user L
m22audit.sudoers: parsed OK
/etc/sudoers: parsed OK
/etc/sudoers.d/README: parsed OK
/etc/sudoers.d/m22audit: parsed OK
```

`passwd -S` shows the account locked. `visudo` parsed the new rule on its own, then the whole policy with it in place. Nothing else printed: `install`, `setcap` and `useradd` say nothing when they work.

### Worked example: find them

**Linux**

```bash
# Stand in this lesson's folder
cd ~/m22lab/audit
# Run the same audit again
sudo bash audit.sh > planted.txt
# Show the lines that are in planted.txt and not in the baseline (comm needs both files sorted the same way)
LC_ALL=C comm -13 baseline.txt planted.txt
# Count the baseline lines that are missing now: none should be
LC_ALL=C comm -23 baseline.txt planted.txt | wc -l
```

```text
CAP FINDING /opt/m22audit/m22-cat cap_dac_read_search=ep package=none
CRON FINDING writable: /opt/m22audit/m22-cleanup.sh (root 777) | /etc/cron.d/m22audit: 17 3 * * * root /opt/m22audit/m22-cleanup.sh
SETID FINDING /opt/m22audit/m22-id owner=root mode=4755 package=none
SUDO FINDING writable: /opt/m22audit/m22-backup.sh (m22user 755) | /etc/sudoers.d/m22audit: m22user ALL=(root) NOPASSWD: /opt/m22audit/m22-backup.sh
UNIT FINDING writable: /etc/systemd/system/m22audit.service (root 666) | /etc/systemd/system/m22audit.service user=root exec=/opt/m22audit/m22-svc.sh
0
```

Five new lines, all FINDING, and the count after them says no baseline line went missing: the audit saw exactly what you changed. Read each as a report would, in words:

- **SETID** `/opt/m22audit/m22-id`: a root-owned setuid program that no package installed. A copy of `id` does nothing harmful, but whoever made it could as easily have copied a program that does. The finding is that nobody can account for it.
- **CAP** `/opt/m22audit/m22-cat`: every account can run this copy of `cat`, and with `cap_dac_read_search` it reads any file, the password hashes in `/etc/shadow` included, the file [Password strength on your own hashes](22-13_password-strength-on-your-own-hashes.md) (Lesson 22.13) never touched. Nobody needs to become root to copy them.
- **SUDO** `/etc/sudoers.d/m22audit`: `m22user` may run the backup script as root with no password, and `m22user` owns the script. Whatever that account writes into it, root runs.
- **CRON** `/etc/cron.d/m22audit`: root runs the cleanup script at 03:17 every day, and every account may write the script (mode 777). Anyone on the system chooses what root does at 03:17.
- **UNIT** `/etc/systemd/system/m22audit.service`: every account may edit the unit (mode 666), so anyone can change the program it starts, which runs as root because the unit names no `User=`.

None of this was tried. The lesson doesn't need to run anything as `m22user` to know these are paths: each FINDING line names the part another account controls, and the manuals say what root does with it. That's also how to write such a finding in a real test: the evidence is the setting and who can change it, and running a payload adds risk without adding proof.

### Check your understanding

4. Why does the lab account have no password, no home folder and no login shell?
5. The CAP finding doesn't make anyone root. Why is it still a finding?
6. A colleague wants to copy the sudo rule straight into place. Explain why it's checked with `visudo -cf` first.

## The fix and the proof

### The problem

A fix nobody has tested is a guess. The obvious fixes for these five settings are small: clear a bit, remove a capability, change an owner or a mode. The test is the finder that found them, run again: if it still prints FINDING, the fix didn't work, whatever it looked like. Proving a fix by running the check that found the problem again, unchanged, is a **same-finder proof**. It proves exactly what the finder checks, no more, so it's only as good as the finder.

### Worked example: the obvious fix

**Linux**

```bash
# Stand in this lesson's folder
cd ~/m22lab/audit
# Fix 1: take the setuid bit off the copy of id
sudo chmod u-s /opt/m22audit/m22-id
# Fix 2 and fix 4: make root the owner of both scripts
sudo chown root:root /opt/m22audit/m22-backup.sh /opt/m22audit/m22-cleanup.sh
# Fix 2 and fix 4: let only the owner write them
sudo chmod 0755 /opt/m22audit/m22-backup.sh /opt/m22audit/m22-cleanup.sh
# Fix 3: remove the capability from the copy of cat
sudo setcap -r /opt/m22audit/m22-cat
# Fix 5: let only root write the unit
sudo chmod 0644 /etc/systemd/system/m22audit.service
# Prove it with the same finder: run the audit again
sudo bash audit.sh > fix1.txt
# Show what is still new since the baseline
LC_ALL=C comm -13 baseline.txt fix1.txt
```

```text
CRON FINDING writable: /opt/m22audit (m22user 755) | /etc/cron.d/m22audit: 17 3 * * * root /opt/m22audit/m22-cleanup.sh
SUDO FINDING writable: /opt/m22audit (m22user 755) | /etc/sudoers.d/m22audit: m22user ALL=(root) NOPASSWD: /opt/m22audit/m22-backup.sh
UNIT FINDING writable: /opt/m22audit (m22user 755) | /etc/systemd/system/m22audit.service user=root exec=/opt/m22audit/m22-svc.sh
```

The setuid bit and the capability are gone, and so are their lines. The sudo, cron and unit lines are still FINDING, but each now names a different part: `/opt/m22audit (m22user 755)`. The scripts and the unit belong to root now, mode 755 and 644, but they sit in a folder `m22user` owns.

### Worked example: the folder

**Linux**

```bash
# Stand in this lesson's folder
cd ~/m22lab/audit
# Show every part of the backup script's path with its mode, owner and group
namei -l /opt/m22audit/m22-backup.sh
# Fix the folder: make root its owner, so only root can add, rename or replace the files in it
sudo chown root:root /opt/m22audit
# Run the audit again
sudo bash audit.sh > fix2.txt
# Show what is still new since the baseline
LC_ALL=C comm -13 baseline.txt fix2.txt
# Count the FINDING lines in the whole audit
awk '$2 == "FINDING"' fix2.txt | wc -l
```

```text
f: /opt/m22audit/m22-backup.sh
drwxr-xr-x root    root    /
drwxr-xr-x root    root    opt
drwxr-xr-x m22user m22user m22audit
-rwxr-xr-x root    root    m22-backup.sh
CRON OK | /etc/cron.d/m22audit: 17 3 * * * root /opt/m22audit/m22-cleanup.sh
SUDO OK | /etc/sudoers.d/m22audit: m22user ALL=(root) NOPASSWD: /opt/m22audit/m22-backup.sh
UNIT OK | /etc/systemd/system/m22audit.service user=root exec=/opt/m22audit/m22-svc.sh
0
```

`namei -l` shows the chain the finder walked: `/` and `opt` are root's, `m22audit` is `m22user`'s, the script is root's. Write permission on a folder is what lets an account rename or delete the names in it and create new ones (it's why [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2) needed the sticky bit to stop that in shared folders), so `m22user` could still have moved the root-owned script aside and put its own file under the same name. After `chown root:root /opt/m22audit` the audit has no FINDING line at all. Three lines are still new since the baseline, now OK: the sudo rule, the cron job and the unit. That's the right result. A sudo rule that lets one account run one root-owned script, in a root-owned folder, is a sound way to hand out one admin task. The problem was never the rule; it was who could change what the rule runs.

### Worked example: remove it all and compare

The cleanup removes everything the plant block made, in the order that closes the doors first: the sudo rule, the cron line and the unit, then the folder and the programs in it, then the account.

**Linux**

```bash
# Stand in this lesson's folder
cd ~/m22lab/audit
# Remove the lab's sudo rule, cron line and unit
sudo rm /etc/sudoers.d/m22audit /etc/cron.d/m22audit /etc/systemd/system/m22audit.service
# Remove the lab folder and the four programs in it
sudo rm -r /opt/m22audit
# Remove the lab account and its group
sudo userdel m22user
# Check the sudo policy once more
sudo visudo -c
# Run the audit one last time
sudo bash audit.sh > after.txt
# Compare with the baseline byte for byte: identical means this audit sees the system as it was
cmp baseline.txt after.txt && echo "after.txt and baseline.txt are identical"
# Check that the account and its group are gone
getent passwd m22user || getent group m22user || echo "no m22user account or group"
```

```text
/etc/sudoers: parsed OK
/etc/sudoers.d/README: parsed OK
after.txt and baseline.txt are identical
no m22user account or group
```

`cmp` compares two files byte by byte and exits 0 only when they're the same, so the message printed: as far as this audit can see, the system is as it was before the lesson. `getent` found neither the account nor its group, because `userdel` removes the group of the same name when `USERGROUPS_ENAB` is `yes` in `/etc/login.defs`, as it is on Ubuntu. And sudo's own check is back to the two files it started with.

### What this audit doesn't see

A same-finder proof covers what the finder looks at, so say what that is. `audit.sh` doesn't read the units Ubuntu's packages put in `/lib/systemd/system`, or timers. It doesn't read users' own crontabs in `/var/spool/cron/crontabs`, and root's crontab is one of them. It checks who can change the program a rule or job names, not what that program does: a root-owned script that runs another file from a writable folder, or reads its settings from one, passes. It can't tell whether a package-owned setuid program has a bug, which is patching's job, or whether a sudo rule names a program that can start others, such as an editor or a pager. Each of these is a line you could add, and Try it starts on one.

### Check your understanding

7. After the first fix, why were the sudo, cron and unit lines still FINDING?
8. The last audit before the cleanup still lists the sudo rule as new, and OK. Why is that rule acceptable now?
9. `cmp` said `after.txt` and `baseline.txt` are identical. What does that prove, and what doesn't it?

## Common mistakes

**Planting test settings on a system you don't administer.** A sudo rule or a world-writable root job is a real hole for as long as it exists. Plant only on your own lab system, for a locked account, and remove everything in the same sitting. In a real test, the rules of engagement decide whether you may change the target at all.

**Fixing the file and forgetting the folder.** The first fix in this lesson looked complete and left three findings. Check the whole write chain, with `namei -l` or the finder, every time you change an owner or a mode.

**Treating every setuid file as a finding.** Ubuntu ships setuid programs on purpose. Ask which package installed each one, flag what no package owns, and leave the packaged ones to updates.

**Reading OK as safe.** OK means no other account can change the file. A root-owned rule that lets someone run an editor, a pager or a shell as root still hands over root: the `sudoers(5)` manual names shells, editors, paginators, mail and terminal programs as common programs that allow shell escapes. Read what each rule actually runs.

**Proving a fix by saying you did it.** Run the finder again and keep its output; a report's evidence is the line that changed from FINDING to OK, or disappeared.

## Try it

**Part 1: Read a write chain yourself**

Purpose: see the check `audit.sh` makes, on two paths, by eye.

Do: before you run the block, write down which part of each path, if any, the finder would flag if a root cron job ran a program there. Then run it.

**Linux**

```bash
# Show every part of two paths with its mode, owner and group: a program root runs, and a folder every account shares
namei -l /usr/bin/sudo /var/tmp
```

```text
f: /usr/bin/sudo
drwxr-xr-x root root /
drwxr-xr-x root root usr
drwxr-xr-x root root bin
-rwsr-xr-x root root sudo
f: /var/tmp
drwxr-xr-x root root /
drwxr-xr-x root root var
drwxrwxrwt root root tmp
```

Expected: every part of `/usr/bin/sudo` belongs to root with no group or other write bit, so nothing is flagged. `/var/tmp` is `drwxrwxrwt`: every account may create files in it. Why does the sticky bit (the final `t`) not make a root job that runs `/var/tmp/report.sh` safe?

**Part 2: Close one gap**

Purpose: extend the finder to one place it doesn't read.

Do: without a block, write the lines you'd add to `audit.sh` so it also checks root's own crontab, `/var/spool/cron/crontabs/root`. Say how its lines differ from those in `/etc/cron.d`, and what verdict each line should get.

Expected: a loop like section 4 of `audit.sh`, reading that one file if it exists, with no user field to skip. Compare with the course's answer under Check your answers.

**Part 3: Write the finding**

Purpose: turn the lesson into what a test report says.

Do: write the CRON finding in the fields of [Proving impact and reporting](22-05_pentest-reporting.md) (Lesson 22.5)'s report: a title, the evidence, the impact, and the fix with how you proved it.

Expected: one finding whose evidence is the FINDING line and the write chain, whose impact says what another account could make root do, and whose proof is the same finder after the fix.

## Summary

- Five kinds of setting decide what root runs or allows: setuid and setgid files, file capabilities, sudo rules, system cron jobs and service units.
- For a setuid file or a capability, ask which package installed it; flag what no package owns.
- For a sudo rule, a cron job or a unit, ask who can change what it points at, through the whole write chain up to `/`.
- Plant test mistakes only for a locked account on your own system, find each with the finder, and explain the risk in words; nothing needs to run.
- Prove each fix with the same finder; the first fix here missed the folder, and only the rerun showed it.
- Prove the cleanup by comparing the last audit with the baseline, and say what the finder doesn't look at.

### Key terms

- **Sudoers drop-in:** A file in `/etc/sudoers.d` that sudo reads as part of its policy, so a rule can be added without editing the main file.
- **Write chain:** A path's file and every folder above it up to `/`; if another account can change any part, it can change what the path means.
- **Package-owned file:** A file the package database lists as installed by a package, as `dpkg-query -S` shows.
- **Locked account:** An account whose stored password can match nothing, so nobody can log in to it with a password.
- **Same-finder proof:** Proving a fix by running the check that found the problem again, unchanged, and getting a clean result.

## Check your answers

1. **Whoever can write a folder can replace the names in it.** A root-owned script in a folder another account owns can be moved aside and swapped for that account's file, so root would run something root never wrote.
2. **It checked that the file is setuid and that a package, `sudo`, installed it.** It didn't check whether that program has a bug or whether the file still matches what the package shipped.
3. **`-xdev` keeps `find` on the root filesystem.** Without it, `find` would also walk your Windows drive under `/mnt/c`, which is slow and not part of the Linux system you're auditing.
4. **So that each planted setting is real but nobody can use it.** With no password, no home folder for a key and no login shell, the account can't be logged into, and the settings exist only for the finder.
5. **It lets every account read every file, whatever the file's permissions say.** Password hashes, keys and other accounts' data are exposed without anyone becoming root.
6. **sudo reads every file in `/etc/sudoers.d` as one policy.** A mistake there is a mistake in the whole policy, so the rule is checked on its own first, where it can't do any harm.
7. **The folder that holds the scripts and that the unit names still belonged to `m22user`.** The finder walked the write chain and stopped at `/opt/m22audit (m22user 755)`.
8. **Only root can now change the script it runs, or the folder above it.** The rule hands out one fixed task; another account can run it but can't change what it does.
9. **That every line this finder prints is the same as before the lesson.** It doesn't prove anything about what the finder doesn't read, such as package units, users' crontabs or what a root-owned program does.

**Try it answers.**

1. The course's run printed `-rwsr-xr-x root root sudo` with every folder above it `drwxr-xr-x root root`, and `drwxrwxrwt root root tmp` for `/var/tmp`. **The sticky bit stops accounts deleting or renaming files they don't own, but any account may still create `/var/tmp/report.sh` before root's job runs it, or keep its own file there. `audit.sh` flags `/var/tmp` because mode 1777 has the group and other write bits.**
2. **For example: `f=/var/spool/cron/crontabs/root; [ -f "$f" ] && grep -v -E '^[[:space:]]*(#|$|[A-Za-z_]+=)' "$f" | while read -r l; do echo "CRON $(verdict "$l") | $f: $l"; done`, plus the same `chain` check on the file. Its lines have the five time fields and then the command, with no user field, because the `crontab(5)` manual gives the user field only to the system crontab; every line runs as root, so each gets the same FINDING or OK verdict as a root line in `/etc/cron.d`.**
3. **For example: title "Root cron job runs a script any account can change"; evidence: the line `CRON FINDING writable: /opt/m22audit/m22-cleanup.sh (root 777)` and its cron line, then, after the first fix, the same line naming `/opt/m22audit (m22user 755)`; impact: any account on the system decides what root runs at 03:17 every day; fix: root owns the script (mode 755) and the folder above it, proved by the same audit printing the line as OK.**

## Sources and further reading

Sources and facts checked as of December 6, 2026.

- WSL2 Ubuntu 24.04, read on December 6, 2026: the manual pages of `find` (`-xdev`, `-type`, `-perm`, `-printf`, `-print0`), `xargs` (`-0`), `getcap`, `setcap` (`-r`), `capabilities(7)`, `sudo`, `sudoers(5)` (`@includedir`, `NOPASSWD`, shell escapes), `visudo` (`-c`, `-f`), `cron(8)`, `crontab(1)` and `crontab(5)`, `systemd.exec(5)` (`User=`), `systemd.service(5)` (`ExecStart=`), `useradd` (`-M`, `-s`), `passwd` (`-S`, `-l`), `userdel` (`USERGROUPS_ENAB`), `namei` (`-l`), `dpkg-query` (`-S`), `stat` (`-L`, `-c`), `install` (`-d`, `-o`, `-g`, `-m`), `comm` (`-1`, `-2`, `-3`), `cmp`, `getent`, `chmod`, `uniq` (`-c`), `tr` (`-s`), `cut`, `grep` (`-E`, `-o`, `-v`), `sed` (`-E`), `dirname` and `awk`.
- The Linux man-pages project, [capabilities(7)](https://www.man7.org/linux/man-pages/man7/capabilities.7.html) (man-pages 6.20, read December 21, 2026): `CAP_DAC_READ_SEARCH` and the `security.capability` extended attribute, in the same words as the page installed in WSL2.
- Ubuntu's `/etc/sudoers` on the course's system (its `@includedir /etc/sudoers.d` line) and `/etc/login.defs` (`USERGROUPS_ENAB yes`), read as root.
- [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2), [Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6) and [Exploitation fundamentals](22-04_exploitation.md) (Lesson 22.4) of this course.

---

Previous: [Password strength on your own hashes](22-13_password-strength-on-your-own-hashes.md) (Lesson 22.13)

[Module 22 overview](00_Module_overview.md)

Next: [SSH forwarding and what a defender sees](22-15_ssh-forwarding-and-what-a-defender-sees.md) (Lesson 22.15)

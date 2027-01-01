# Lesson 3.5: Linux logging and auditing

Module 3: Linux fundamentals · about 130 minutes · status: reviewed · facts checked 2026-10-29

## Why this matters

At 08:15 on a Tuesday, Northstar's IT lead sends the security team a short message: "Someone was on the research portal server overnight. Was it one of ours?" Every investigation, and every answer to a manager, starts with the same question: **who logged in, and when?**

On a Linux server, the answer lives in the logs. If you can read them, you can say which accounts logged in, from which addresses, by which method, and what they did with administrator rights. If you can't, or if nobody turned the right logging on, the honest answer is "we don't know," which is the worst answer in security.

Logs are also how attackers get caught after the fact. The U.S. National Institute of Standards and Technology's guide to log management, NIST SP 800-92, exists because organizations need records like these to find and investigate security problems. This lesson teaches you to read Linux's authentication logs, query the system journal, and set up the audit system that records actions ordinary logs miss.

## Before you start

This lesson uses skills from earlier lessons:

- Searching text with `grep` and connecting commands with pipes, from [The shell and the filesystem](03-01_linux-shell.md) (Lesson 3.1).
- Users, groups and why some files are readable only by administrators, from [Users, groups and permissions](03-02_linux-permissions.md) (Lesson 3.2).
- Services and what `systemd` does, from [Processes and services](03-04_linux-services.md) (Lesson 3.4).
- Writing times with a time zone and separating what you saw from what it means, from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6).
- A Linux terminal: your WSL2 Ubuntu terminal from Module 1 or your lab guest. The sample-file commands run anywhere and were captured in WSL2 Ubuntu 24.04; the journal and audit sections say what depends on the machine. The two audit events shown were captured on November 12, 2026 on an Ubuntu 24.04 Desktop lab guest in VirtualBox (auditd 3.1.2), where the test account was made with `adduser`'s non-interactive options.

**If you have not read one of these, this is enough to start:**

- [Users, groups and permissions](03-02_linux-permissions.md) (Lesson 3.2): Linux knows each account by a number, its user ID (UID). The administrator account, root, is UID 0. `sudo` runs one command as root. A group is a named set of users that can share access to files.
- [Processes and services](03-04_linux-services.md) (Lesson 3.4): A service is a program that runs in the background. systemd starts and supervises services and calls each thing it manages a unit, such as `rsyslog.service`. Every running program (a process) has a number, its process ID (PID).

**You already search Linux logs at work?** Answer the Check your understanding questions in "Linux logs and the journal" first. If they're easy, read "When the journal itself is the target", then start at "Auditing with auditd". Try it uses `sample-auth.log` from the first part, so still create that file.

## What you'll be able to do

- Name the main Linux log locations and explain what the authentication log records.
- Answer "who logged in, and when?" from an authentication log using `grep` and `awk`.
- Query the systemd journal by service, time and priority with `journalctl`, and spot signs that it was cut short.
- Explain what the Linux audit system records that ordinary logs don't, and write a simple watch rule.
- Find audit events by search key with `ausearch`, including the records left when someone changes or stops auditing.

## Linux logs and the journal

### The problem

A busy Linux server produces thousands of messages a day: services starting, disks filling, users logging in, scheduled jobs running. Most of it is noise. To answer a security question quickly, you need to know which file or tool holds the answer and how to cut it down to the few lines that matter.

### Where Linux keeps its logs

A **log** is a time-stamped record of events written by the system or a program. On Linux, logs come from two main places.

**Text log files in /var/log.** Many distributions, including Ubuntu, run a logging service that writes plain text files under `/var/log`. Ubuntu's documentation describes the important ones:

- `/var/log/syslog`: the general system log, usually the most complete. Check it when you can't find something elsewhere.
- `/var/log/auth.log`: the **authentication log**. It records activity from login and privilege mechanisms, including SSH logins, `sudo` use and the PAM authentication system. This is the first place to look when someone asks who logged in. SSH (Secure Shell) is the standard way to log in to a Linux server over the network and get a shell on it; the program on the server that accepts those logins is called `sshd`. PAM (Pluggable Authentication Modules) is the part of Linux that programs such as `sshd` and `sudo` hand a login to, so it can check the password and open the session. Modules 5 and 10 cover both.

Other distributions use different names. Red Hat family systems, for example, write authentication messages to `/var/log/secure`.

**The systemd journal.** Modern Linux systems also run `systemd-journald`, which collects messages from services, the kernel and programs into the **systemd journal**: a structured, indexed store rather than a plain text file. You read it with **journalctl**, the command-line tool for querying the journal.

The two overlap. On Ubuntu, many messages reach both the journal and the text files. Learn both, because the server you're investigating may have only one. Debian is an example: since Debian 12, the text-file logging service isn't installed by default, so a fresh Debian server has no `/var/log/auth.log` and the journal is the only place its login messages go.

**Log rotation.** Logs grow forever unless something trims them. **Log rotation** is the routine renaming, compressing and eventually deleting of old log files, done by the `logrotate` tool. According to Ubuntu's documentation, `logrotate` is normally started once a day, and each log has its own schedule in a file under `/etc/logrotate.d/`, so one file may be rotated daily and another weekly. Part 5 of Try it reads the schedule for `auth.log` on your machine. That's why you'll see files like `auth.log.1` and `auth.log.2.gz`. When you investigate something from last week, the evidence may be in a rotated file, and when rotation deletes the oldest file, that evidence is gone for good.

**Login records beside the text log.** Linux also keeps login records in small binary files, which you read with their own commands, not with `grep`. According to the `last` manual, `last` searches back through `/var/log/wtmp` and lists the logins recorded there, newest first, and `lastb` does the same for `/var/log/btmp`, the record of failed logins. A third file, `/var/log/lastlog`, holds each account's most recent login and is read with the `lastlog` command. On a real server these are a second witness: compare `last` with `auth.log`, because someone who edits one may forget the other. These files are being replaced. Debian now records logins in a database, `/var/log/wtmp.db`, written by a tool called wtmpdb, and its `last` command can't read the old `wtmp` file. Ubuntu made the same change after 24.04: Ubuntu 24.10 dropped the old `last` and `lastb` commands, and Ubuntu 26.04 ships none of `last`, `lastb` and `lastlog`. On a newer server, check which of these files and commands exist before you rely on one.

The picture shows where a log line travels on Ubuntu and which tool reads it at each stop. The audit path along the bottom is the second half of this lesson.

![Sources such as sshd, sudo, services and the kernel send messages to systemd-journald. It keeps the journal on disk in /var/log/journal or only in memory in /run/log/journal, read with journalctl. It also passes messages to rsyslog, which writes text files such as /var/log/auth.log and /var/log/syslog, read with grep and awk; logrotate turns auth.log into auth.log.1 and then auth.log.2.gz before deleting it. Separately, kernel audit rules feed auditd, which writes /var/log/audit/audit.log, searched with ausearch.](assets/03-05-log-flow.svg)

### Reading an authentication log line

Here is one line from an authentication log in the **classic syslog format**, which older systems, many network appliances and plenty of log exports still use:

```text
Oct 28 02:33:52 ns-portal sshd[2291]: Accepted password for jlee from 198.51.100.23 port 40118 ssh2
```

Read it left to right:

- `Oct 28 02:33:52`: the date and time. Notice what's missing: the year and the time zone. This classic format records the server's local time with neither. Before you write it in an evidence note, find out the server's time zone, or your timeline can be off by hours.
- `ns-portal`: the host name of the server that wrote the line.
- `sshd[2291]`: the program (`sshd`, the SSH server) and its process ID, 2291. The process ID ties together every line from the same login session. OpenSSH 9.8 and later tag some of these messages `sshd-session[PID]` instead of `sshd[PID]`, and Ubuntu 26.04 ships OpenSSH 10.2, so on newer servers search for both names.
- `Accepted password for jlee`: the event. The account `jlee` logged in successfully using a password.
- `from 198.51.100.23 port 40118`: where the connection came from. The first number is the address of the computer that connected. The port is a number that computer picked for this one connection; it changes every time, so it tells you little by itself. Module 4 covers addresses and ports.
- `ssh2`: version 2 of the SSH protocol, the version in use today. You can ignore it.

Failed logins look similar: `Failed password for jlee from ...`, or `Failed password for invalid user admin from ...` when the account doesn't exist at all.

### Worked example: who logged in to the portal overnight?

The following is **sample data written for this course**, an authentication log excerpt from Northstar's portal server, `ns-portal`. The addresses come from ranges that RFC 5737 reserves for documentation, so they will never belong to a real computer. It uses the classic format to keep the commands short; the part after this example, "The format on current Ubuntu", shows what changes on a current Ubuntu server.

To follow along, save the excerpt as `sample-auth.log` in your home folder. This block writes the twelve lines exactly and prints nothing. `cat > sample-auth.log` means "write what you're given into the file `sample-auth.log`", replacing the file if it already exists. `<<'EOF'` tells the shell that what `cat` is given is the lines that follow, up to a line holding only `EOF`. The quotes around the first `EOF` make the shell copy those lines exactly as written. Paste the whole block, including the last `EOF` line:

**Linux**

```bash
# Go to your home folder
cd ~
# Save the sample authentication log: the lines up to EOF go into sample-auth.log
cat > sample-auth.log <<'EOF'
Oct 28 02:31:05 ns-portal sshd[2210]: Failed password for invalid user admin from 203.0.113.45 port 51122 ssh2
Oct 28 02:31:09 ns-portal sshd[2212]: Failed password for invalid user admin from 203.0.113.45 port 51130 ssh2
Oct 28 02:31:14 ns-portal sshd[2215]: Failed password for root from 203.0.113.45 port 51141 ssh2
Oct 28 02:31:20 ns-portal sshd[2219]: Failed password for invalid user test from 203.0.113.45 port 51150 ssh2
Oct 28 02:31:26 ns-portal sshd[2222]: Failed password for root from 203.0.113.45 port 51163 ssh2
Oct 28 02:33:40 ns-portal sshd[2290]: Failed password for jlee from 198.51.100.23 port 40112 ssh2
Oct 28 02:33:52 ns-portal sshd[2291]: Accepted password for jlee from 198.51.100.23 port 40118 ssh2
Oct 28 02:33:52 ns-portal sshd[2291]: pam_unix(sshd:session): session opened for user jlee(uid=1004) by (uid=0)
Oct 28 02:41:10 ns-portal sudo:     jlee : TTY=pts/0 ; PWD=/home/jlee ; USER=root ; COMMAND=/usr/bin/tar czf /tmp/results.tgz /srv/research
Oct 28 02:45:03 ns-portal sshd[2291]: pam_unix(sshd:session): session closed for user jlee
Oct 28 08:02:17 ns-portal sshd[3105]: Accepted publickey for mpatel from 192.0.2.10 port 55012 ssh2
Oct 28 08:02:17 ns-portal sshd[3105]: pam_unix(sshd:session): session opened for user mpatel(uid=1002) by (uid=0)
EOF
```

Now answer the IT lead's question step by step.

**Step 1: How many failed logins, and from where?** Count the failures, then group them by source address. `grep -c` prints how many lines match instead of the lines themselves. The second command uses `awk`, a tool that splits every line into fields wherever there are spaces and prints the fields you choose. In `awk`, `$1` is the first field, `$2` the second, and `NF` is the number of fields on the line, so `$NF` is the last one. The `awk` program goes in single quotes, and `{print ...}` runs once for each line. In the failure lines, the address is always the fourth field from the end (`ssh2` is last, before it the port number, before that the word `port`, before that the address), which `awk` writes as `$(NF-3)`. Then `sort` puts equal addresses next to each other, and `uniq -c` squeezes each run of equal lines into one line with a count in front.

**Linux**

```bash
# Count the failed password attempts
grep -c "Failed password" sample-auth.log
# Keep the failed lines, print the 4th field from the end ($(NF-3): the address), then sort and count each address
grep "Failed password" sample-auth.log | awk '{print $(NF-3)}' | sort | uniq -c
```

Output:

```text
6
      1 198.51.100.23
      5 203.0.113.45
```

Six failures. Five came from 203.0.113.45 in about 20 seconds, against `admin`, `root` and `test`. That pattern is automated guessing of common account names. One came from 198.51.100.23.

**Step 2: Who actually got in?** Print the date, time, account, address and method from each successful login. Counting the words in an `Accepted` line, field 9 is the account, field 11 is the address and field 7 is the method. Count them yourself on the line you read earlier: `Oct` is 1, `28` is 2, the time is 3, `ns-portal` is 4, `sshd[2291]:` is 5, `Accepted` is 6, `password` is 7, `for` is 8, `jlee` is 9, `from` is 10 and the address is 11. The commas in `print` put a space between the fields.

**Linux**

```bash
# Keep the successful logins and print the date, time, account (field 9), address (field 11) and method (field 7)
grep "Accepted" sample-auth.log | awk '{print $1, $2, $3, $9, $11, $7}'
```

Output:

```text
Oct 28 02:33:52 jlee 198.51.100.23 password
Oct 28 08:02:17 mpatel 192.0.2.10 publickey
```

Two successful logins. None came from 203.0.113.45, so the guessing failed. `jlee` logged in at 02:33 with a password, twelve seconds after one failed attempt from the same address. `mpatel` logged in at 08:02 with the method `publickey`: instead of typing a password, the user's computer proved it holds a secret key file that matches a public key stored in the account on the server. Module 10 covers SSH keys. A real `Accepted publickey` line is longer than this sample: after `ssh2` the server adds a colon and details of the key that was used, its type and a short identifier called a fingerprint. That tells you which key opened the session, so keep it in your notes.

**Step 3: What did the overnight session do?** Use the process ID to pull every line of `jlee`'s session, then check for `sudo`. The backslashes in `sshd\[2291\]` are needed because `grep` gives square brackets a special meaning; `\[` means a plain `[`.

**Linux**

```bash
# Print every line from process 2291, one SSH session (\[ means a plain [)
grep "sshd\[2291\]" sample-auth.log
# Print every line where sudo recorded a command
grep "sudo:" sample-auth.log
```

Output:

```text
Oct 28 02:33:52 ns-portal sshd[2291]: Accepted password for jlee from 198.51.100.23 port 40118 ssh2
Oct 28 02:33:52 ns-portal sshd[2291]: pam_unix(sshd:session): session opened for user jlee(uid=1004) by (uid=0)
Oct 28 02:45:03 ns-portal sshd[2291]: pam_unix(sshd:session): session closed for user jlee
Oct 28 02:41:10 ns-portal sudo:     jlee : TTY=pts/0 ; PWD=/home/jlee ; USER=root ; COMMAND=/usr/bin/tar czf /tmp/results.tgz /srv/research
```

Read the four lines in order. The first three share process ID 2291, so they belong to one session. In the second, `pam_unix(sshd:session)` means the message comes from PAM's standard module, working for `sshd`. It reports `session opened` for `jlee`, whose UID is 1004. The third is the matching `session closed`, at 02:45:03, so the session lasted about eleven minutes.

The fourth line is how `sudo` records each use: the account that ran it (`jlee`), the terminal it was typed in (`TTY=pts/0`), the working directory (`PWD=/home/jlee`), the account the command ran as (`USER=root`) and the full command (`COMMAND=`). Here the command is `tar czf /tmp/results.tgz /srv/research`. `tar` packs files into one archive file; `c` means create, `z` means compress and `f` names the archive. So during the session, `jlee` used `sudo` to run `tar` as root, packing the `/srv/research` folder into one compressed file in `/tmp`. The `sudo` line doesn't carry the session's process ID. What ties it to this session is the account name and a time between the open and the close.

**Step 4: Separate facts from conclusions.** What the log shows: an account called `jlee` logged in from 198.51.100.23 at 02:33 server time and archived the research folder with administrator rights. What it doesn't show: whether the person typing was really the employee, whether 198.51.100.23 is their home address, or whether the archive left the server. The authentication log answers "who logged in" for an *account*, not a person. The next step is to ask `jlee` directly, and to check the network records for the archive leaving.

### The format on current Ubuntu

Current Ubuntu doesn't write the classic format. Since Ubuntu 23.04, rsyslog, the logging service that writes the text files under `/var/log`, starts every line with one **RFC 3339 timestamp**: the date, the time to the microsecond and the offset from UTC, joined into a single field. Ubuntu 24.04, including WSL2, writes its `/var/log/auth.log` this way. You can check your own file. Reading it needs membership in the `adm` group, like the journal in the next part. This block shows the shape of the first timestamp without printing your dates. `head -n 1` keeps only the first line of the file, and `awk '{print $1}'` keeps that line's first field. `sed` edits text as it passes through: in `s/[0-9]/9/g`, the `s` means substitute, `[0-9]` matches any one digit, the `9` is what replaces it, and the final `g` means every match on the line, not just the first. So every digit comes out as `9`:

**Linux**

```bash
# Take the first line of your real auth.log, keep its first field (the timestamp) and replace every digit with 9, so only its shape shows
head -n 1 /var/log/auth.log | awk '{print $1}' | sed 's/[0-9]/9/g'
```

Output:

```text
9999-99-99T99:99:99.999999-99:99
```

On the machine used for this lesson, the unmasked field was `2026-11-07T14:06:32.670333-07:00`: November 7, 2026, at 14:06:32 local time, on a clock seven hours behind UTC. On a machine east of UTC, or set to UTC, a `+` comes before the offset. All 4,461 lines in that file started with a timestamp of this form. If you get `Permission denied`, your account isn't in `adm`.

That one change moves every field in the `awk` commands above. The date and time now fill field 1 instead of fields 1 to 3, so every later field moves two places to the left. Here are the two successful logins from the worked example written the way a current Ubuntu server records them (sample data again, on a server five hours behind UTC). Save them as a second file and print the same facts:

**Linux**

```bash
# Go to your home folder
cd ~
# Save two sample logins in the current Ubuntu format (one timestamp field) as a second file
cat > sample-auth-iso.log <<'EOF'
2026-10-28T02:33:52.418207-05:00 ns-portal sshd[2291]: Accepted password for jlee from 198.51.100.23 port 40118 ssh2
2026-10-28T08:02:17.093551-05:00 ns-portal sshd[3105]: Accepted publickey for mpatel from 192.0.2.10 port 55012 ssh2
EOF
# Print the timestamp (field 1), account (7), address (9) and method (5) from each login
grep "Accepted" sample-auth-iso.log | awk '{print $1, $7, $9, $5}'
```

Output:

```text
2026-10-28T02:33:52.418207-05:00 jlee 198.51.100.23 password
2026-10-28T08:02:17.093551-05:00 mpatel 192.0.2.10 publickey
```

The account is now field 7, the address field 9 and the method field 5. Counting from the end of the line works in both formats for password lines: `$(NF-3)` is the address in either one, which is why Step 1 used it. It stops working on a real `Accepted publickey` line, where the key details add fields after `ssh2`, so for those lines count from the front. The new timestamp also answers the time zone question by itself: `2026-10-28T02:33:52.418207-05:00` is 07:33:52 UTC.

This course uses the text file for "who logged in" questions because Ubuntu, including WSL2, still writes `/var/log/auth.log`. The next part shows how to query the journal.

### Querying the journal

The journal answers the same kind of questions with filters instead of `grep`. According to the `journalctl` manual:

- `-u ssh` shows messages from one service unit (on Ubuntu, the SSH service is `ssh`; on some other systems it's `sshd`).
- `--since` and `--until` limit the time range, for example `--since "2026-10-28 02:00" --until "2026-10-28 03:00"`, and accept words like `today`.
- `-p warning` shows messages at warning level or more severe, on the standard scale from 0 (emerg) to 7 (debug).
- `-b` limits output to the current boot, and `-b -1` to the previous one.
- `-o short-iso` prints timestamps in ISO 8601 format, and `--utc` shows them in UTC, which is far better for evidence notes.

For example:

**Linux**

```bash
# Show the ssh service's journal messages (-u) for one hour, timestamps in ISO format (-o short-iso) shown in UTC
journalctl -u ssh --since "2026-10-28 02:00" --until "2026-10-28 03:00" -o short-iso --utc
```

Run that on a server that runs SSH. WSL2 Ubuntu doesn't install the SSH server, so there it prints `-- No entries --`.

One trap: `--utc` changes only how times are displayed. According to the `systemd.time` manual, a time you give without a zone is read in the machine's own time zone, and that includes the times after `--since` and `--until`. To ask for a window in UTC, say so in the time itself, as in `--since "2026-10-28 07:00 UTC"`.

Reading the system journal also needs privilege. The manual says the system journal is restricted to root and members of groups such as `systemd-journal` and `adm`. Check whether your account is in `adm`, and count how many of the newest 50 entries it can read.

In the first line, `id -nG` prints your groups on one line, `tr ' ' '\n'` turns each space into a line break so there is one group per line, and `grep -x adm` prints a line only if the whole line is `adm`. In the second, `-n 50` asks for the newest 50 entries, `-q` hides `journalctl`'s own notices, `--no-pager` prints straight to the terminal instead of opening a scrolling viewer, and `wc -l` counts the lines:

**Linux**

```bash
# Print your group names one per line (tr turns spaces into line breaks) and keep only an exact match (-x) for adm
id -nG | tr ' ' '\n' | grep -x adm
# Read the last 50 journal entries (-n 50) without info messages (-q), and count the lines instead of printing them
journalctl -q -n 50 --no-pager | wc -l
```

Output:

```text
adm
50
```

The account used for this lesson is in `adm`, so it read all 50. An account outside those groups isn't shut out completely: the manual says every user may read their own private journal, just not the system's or other users'. If there is nothing it may read, `journalctl` prints `No journal files were opened due to insufficient permissions.` instead. That's correct behavior, not a bug. The block counts lines instead of printing them because the real entries name the machine and its users, which is why access is restricted.

**How far back the journal goes.** Two settings decide this, and both are in the `journald.conf` manual. The first is where the journal is stored. On Ubuntu 24.04 the default is `auto`: if the folder `/var/log/journal` exists, entries are kept on disk there and survive a reboot. If it doesn't, they are kept only in memory, under `/run/log/journal`, and a reboot erases them. The second is size. By default the journal may fill up to 10% of the filesystem it's on, and never more than 4 GB. Once it's full, old entries are removed to make room. So before you tell anyone "the journal shows nothing for that night," check that the journal reaches back that far: plain `journalctl` starts with the oldest entry it still holds.

### When the journal itself is the target

The settings that trim the journal for housekeeping can also destroy evidence. According to the `journalctl` manual, `--rotate` closes the files being written and starts new ones, and **vacuuming** deletes archived files: `--vacuum-time=` removes files older than a time span, `--vacuum-size=` removes the oldest until the rest fit a size, and `--vacuum-files=` keeps only a number of files. Run as root together with `--rotate`, a vacuum can take everything written so far. An intruder can also run `systemctl stop rsyslog`, so the text logs under `/var/log` stop growing while they work.

Practice on copies, never on a real journal. `--directory` makes `journalctl` read one folder instead of the system journal:

**Linux**

```bash
# Go to your home folder
cd ~
# Make a scratch folder for copies of journal files, and go into it
mkdir -p journal-copy && cd journal-copy
# Copy the three oldest archived journal files you can read (ls -tr lists oldest first)
cp $(ls -tr /var/log/journal/*/*@*.journal* | head -3) .
# Count the copies
ls | wc -l
# Print the timestamp of the oldest entry in the copies (--directory: read only this folder)
journalctl --directory=. -o short-iso --no-pager | head -1 | cut -d' ' -f1
# Delete every archived file in this folder except the newest one (2>&1 shows its report)
journalctl --directory=. --vacuum-files=1 2>&1
# Count the files again
ls | wc -l
# Print the oldest timestamp again
journalctl --directory=. -o short-iso --no-pager | head -1 | cut -d' ' -f1
```

Output:

```text
3
2026-12-02T16:26:28-07:00
Deleted archived journal ./user-1000@3dfd0512774746aeb25928cd7390f51d-00000000001017c5-000661aef8e64587.journal (3.5M).
Deleted archived journal ./system@3dfd0512774746aeb25928cd7390f51d-00000000001017e7-000661aefa62d85f.journal (3.5M).
Vacuuming done, freed 7.1M of archived journals from ..
1
2026-12-02T16:27:24-07:00
```

Your file names, times and sizes will differ. The vacuum deleted two of the three copies, and the oldest entry moved forward. On a real server that's the trace: the journal starts later than it should. But the journal also deletes old files by itself. The `journald.conf` manual sets a default limit of 100 journal files as well as the size limits above, and the WSL2 machine used for this lesson rotated so often that its journal began on the day of the run. A late start alone proves nothing; look for who ran a vacuum, which `sudo` records in `auth.log` like any other command.

Stops leave traces too. When `systemd` stops a service it writes a `Stopped` line, and `systemd-journald` writes `Journal started` each time it starts. This block prints the oldest boots the journal still holds, then the latest shutdowns, `rsyslog` stops and journal starts, without the machine name:

**Linux**

```bash
# Go to your home folder
cd ~
# Print the oldest boots the system journal still holds (a header and three boots)
journalctl --list-boots --no-pager | head -4
# Print the last 9 shutdowns, rsyslog stops and journal starts; cut drops field 2, the machine name
journalctl -u rsyslog -u systemd-logind -u systemd-journald -o short-iso --no-pager | grep -E 'powering down|Stopped rsyslog|Journal started' | cut -d' ' -f1,3- | tail -9
```

Output:

```text
IDX BOOT ID                          FIRST ENTRY                 LAST ENTRY
 -4 d396bde630ed43b6888b27034da2e727 Wed 2026-12-02 16:26:28 MST Wed 2026-12-02 16:28:34 MST
 -3 8bdceef982c64b858b3adf75ad30051d Wed 2026-12-02 16:37:06 MST Wed 2026-12-02 16:41:16 MST
 -2 07ef1ad6e72345d585771c6580d165b7 Wed 2026-12-02 16:44:37 MST Wed 2026-12-02 19:08:07 MST
2026-12-02T19:17:01-07:00 systemd-logind[194]: System is powering down.
2026-12-02T19:17:01-07:00 systemd[1]: Stopped rsyslog.service - System Logging Service.
2026-12-02T19:18:56-07:00 systemd-journald[59]: Journal started
2026-12-02T19:19:16-07:00 systemd-logind[195]: System is powering down.
2026-12-02T19:19:16-07:00 systemd[1]: Stopped rsyslog.service - System Logging Service.
2026-12-02T19:19:36-07:00 systemd-journald[59]: Journal started
2026-12-02T19:20:01-07:00 systemd-logind[201]: System is powering down.
2026-12-02T19:20:01-07:00 systemd[1]: Stopped rsyslog.service - System Logging Service.
2026-12-02T19:20:32-07:00 systemd-journald[59]: Journal started
```

Your times will differ. Here every `Stopped rsyslog` comes in the same second as `System is powering down`, and a `Journal started` follows: ordinary shutdowns. A stop with no shutdown around it, at a time nobody planned a change, is the one to explain.

Two defenses don't depend on the server's own disk. Copy logs to another machine as they're written, so deleting the local copy doesn't delete the evidence; [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1) covers this. And consider **Forward Secure Sealing**: after `journalctl --setup-keys`, journald seals its persistent files, and `journalctl --verify` with the verification key, kept off the server, shows whether they were altered. Sealing detects changes; it doesn't stop deletion.

### Check your understanding

1. A colleague copies `awk '{print $1, $2, $3, $9, $11, $7}'` from the worked example and runs it on the `Accepted` lines of a current Ubuntu server's authentication log. The account names don't appear. Which file is that, what about it explains the result, and which fields hold the account, address and method there?
2. A log line reads `Oct 28 02:33:52 ...`. What two pieces of information are missing for an evidence note, and how would you find them?
3. A manager reads "`jlee` logged in at 02:33" and wants to ask Jordan Lee (`jlee`) why they were working at night. Explain what the log line does and doesn't prove.

## Auditing with auditd

### The problem

The authentication log tells you who logged in and when they used `sudo`. It doesn't tell you who *read* a sensitive file, who changed a configuration file without `sudo`, or which program ran a particular command. Ordinary logs record what programs choose to report. For questions like "who touched `/etc/passwd`?" you need records the kernel itself produces, whether or not the program cooperates.

### The Linux audit system

Linux has a built-in **audit system**: the kernel watches for events matching rules you set, and a service called **auditd**, the audit daemon, writes each matching event to a log. By default, according to the `auditd.conf` manual, that log is `/var/log/audit/audit.log`.

You control what gets recorded with **audit rules**, managed with the `auditctl` command. Two kinds matter to beginners:

- A **watch rule** watches a file or directory. Its `-p` option sets which kinds of access to record: `r` (read), `w` (write), `x` (execute) and `a` (attribute change, such as permissions or ownership). The manual adds a detail that matters when you read the results: for `r` and `w` the kernel doesn't record every single read or write, which would flood the log. It records the moment a program opens the file, and looks at whether the program asked to read or to write.
- A **system call rule** records a particular system call, such as the one that runs programs. Rules of this kind look like `-a always,exit -F arch=b64 -S <call>`.

Every rule should carry a **search key**, set with `-k`: a label you choose, such as `identity`. Later, the `ausearch` tool finds every event with that label, so you don't have to dig through the whole audit log.

Two practical notes from the manuals. First, the watch form (`-w`) is on its way out. The current `auditctl` manual calls it "deprecated due to poor system performance" and says to convert watches to the system call form. The older manual installed with Ubuntu 24.04 (audit 3.1.2) doesn't use the word deprecated yet; it says `-w` is kept for backwards compatibility. The current manual shows the same rule written both ways:

```text
-w /etc/shadow -p wa
-a always,exit -F arch=b64 -F path=/etc/shadow -F perm=wa
```

Read the second line piece by piece. `-a always,exit` means "always write a record when a matching system call finishes." Each `-F` adds a condition: `arch=b64` limits the rule to 64-bit system calls, `path=` names the file, and `perm=wa` is the same access list as `-p wa`. A search key goes on the end with `-k` in either form. Watch rules are still the clearest way to learn, and they fill existing rule sets and guides, so this lesson uses them. When you write rules for a real server, use the second form. Second, rules typed with `auditctl` take effect immediately, but the permanent rule set comes from files in `/etc/audit/rules.d/`, which the `augenrules` tool merges into `/etc/audit/audit.rules` and loads. Put rules there if they must survive a reboot.

### Worked example: watching Northstar's account files

Northstar wants a record of every change to the files that define accounts, `/etc/passwd` and `/etc/shadow`, because adding a hidden account is a classic way to keep access to a server.

This course doesn't run the audit system for you, because WSL2 can't run it. The WSL2 kernel has audit support built in, but Windows starts your Ubuntu inside a compartment of its own, and the Linux kernel accepts audit commands only from outside such compartments.

On the WSL2 Ubuntu 24.04 system used for this course (kernel 6.18.58.1, checked November 12, 2026), a status request sent to the kernel's audit interface as root came back `Operation not permitted`. That is the answer the kernel's audit code gives to a control request from inside such a compartment. The kernel's start-up log there also reads `audit: initializing netlink subsys (disabled)`, but don't read that line as the cause: a Linux kernel prints it at every start-up unless it was booted with the `audit=1` option. `auditctl` and `auditd` use that same interface, so the audit section is for a lab VM only.

That's also why the commands below weren't run in WSL2. Run them in your Ubuntu lab VM; they need `sudo`. The one event shown in Step 3 comes from the lab guest used for this course. Install the package there first:

**Linux**
```
# Install the audit daemon
sudo apt install auditd
```

**Step 1: Add watch rules with a search key.** These commands need root and change the running audit rules, so they are plain blocks for your Ubuntu lab VM.

**Linux**

```
# Watch /etc/passwd for writes and attribute changes, tagged identity
sudo auditctl -w /etc/passwd -p wa -k identity
# Watch /etc/shadow the same way
sudo auditctl -w /etc/shadow -p wa -k identity
# List the rules that are loaded
sudo auditctl -l
```

The `-p wa` means "record writes and attribute changes." Reads aren't included, because every login reads these files and the log would fill with noise. The last command lists the loaded rules so you can confirm both are there.

**Step 2: Make a change you're allowed to make.** In your lab VM, create a test account with `sudo adduser testuser`. It asks for a password for the new account and then for a name and other details: type a throwaway password and press Enter through the rest. Creating the account writes to both files. It also adds a group for the new user, which changes the group files `/etc/group` and `/etc/gshadow`, so a fuller rule set would watch those too.

**Step 3: Find the events by key.**

**Linux**

```
# Show recent events tagged identity, with names instead of numbers (-i)
sudo ausearch -k identity -i -ts recent
```

According to the `ausearch` manual, `-k identity` returns only events with that key, `-i` translates numbers such as user IDs into names, and `-ts recent` limits results to the last ten minutes. The search prints events. One event is everything the kernel recorded about one action. It's made of several lines called records, and every record of the same event carries the same time and event number inside `msg=audit(...)`. Each record starts with `type=`. For a file rule, look for these, as Red Hat's guide to the audit log describes them:

- `type=SYSCALL` is the main record. Read these fields in it: `syscall` (the system call the program made), `success` (whether it worked), `exe` (the path of the program that made it), `uid` (the user the program ran as), `auid` (the **audit user ID**: the identity the person logged in with, which stays the same even after they use `sudo` or switch accounts) and `key` (your search key, `identity`).
- `type=PATH` has a `name=` field: the file the system call was given. This is where `/etc/passwd` or `/etc/shadow` appears.
- `type=CWD` gives the working directory, and `type=PROCTITLE` the full command line of the program.

Put together, one event answers "which program touched which file, as which user, and who logged in to do it?" Because you used `sudo`, `uid` is root, while `auid` should still be your own lab account. Here is one event from that search on the lab guest used for this course (four records, each one long line):

```text
type=PROCTITLE msg=audit(11/12/2026 17:53:59.809:225) : proctitle=/sbin/useradd -d /home/testuser -g 1003 -s /bin/bash -u 1003 testuser
type=PATH msg=audit(11/12/2026 17:53:59.809:225) : item=0 name=/etc/passwd inode=1325405 dev=08:02 mode=file,644 ouid=root ogid=root rdev=00:00 nametype=NORMAL cap_fp=none cap_fi=none cap_fe=0 cap_fver=0 cap_frootid=0
type=CWD msg=audit(11/12/2026 17:53:59.809:225) : cwd=/home/learner
type=SYSCALL msg=audit(11/12/2026 17:53:59.809:225) : arch=x86_64 syscall=openat success=yes exit=5 a0=AT_FDCWD a1=0x56257e9fc040 a2=O_RDWR|O_NOCTTY|O_NONBLOCK|O_NOFOLLOW a3=0x0 items=1 ppid=3476 pid=3488 auid=learner uid=root gid=root euid=root suid=root fsuid=root egid=root sgid=root fsgid=root tty=pts1 ses=3 comm=useradd exe=/usr/sbin/useradd subj=unconfined key=identity
```

This is the moment `useradd` opened `/etc/passwd` for reading and writing (`O_RDWR` in the `a2` field). `adduser` is a friendlier front end that runs `useradd` for you, which is why `exe` names `useradd`. `uid=root` is the account the program ran as, and `auid=learner` is the lab account that logged in and typed `sudo`. In that run the search printed eight events: four from `useradd`, two from `chfn` (which `adduser` runs to store the name and other details) and two recording the `auditctl` commands that added the rules.

If the search prints `<no matches>`, run `sudo auditctl -l` to check that both rules are loaded, and make sure you did Step 2 less than ten minutes ago. If `auid` shows `unset`, the program wasn't started from a login; a service started at boot is the usual case.

For totals instead of single events, `aureport` reads the same log. According to its manual, `sudo aureport -k --summary` reports on audit rule keys with a total for each, and `sudo aureport -au` reports authentication attempts.

**Step 4: Make it permanent.** Put the same two rules, without the word `auditctl`, in a file such as `/etc/audit/rules.d/identity.rules`:

```text
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
```

Then load them with `sudo augenrules --load`.

**Step 5: Clean up.** Remove the test account with `sudo deluser testuser`. If you added the rules only for practice, delete them with `sudo auditctl -D -k identity` and remove the rules file.

This rule doesn't stop anyone from adding an account. Auditing is a detective control: it creates the evidence an analyst needs to answer, later and with confidence, "who changed the account files, and when?"

### When the audit system is the target

An intruder with root can blind the audit system too: delete the rules with `auditctl -D`, switch auditing off with `auditctl -e 0`, stop `auditd`, or edit `auditd.conf` so old logs are removed sooner. Look for these records:

- Changing rules or switching auditing on or off writes a `type=CONFIG_CHANGE` record, which Red Hat's table of record types describes as "Triggered when the Audit system configuration is modified." Its `op` field names the change, such as `remove_rule`, and its `auid` shows who logged in to make it.
- According to its manual, `auditd` writes a shutdown event before it exits when stopped normally; that record's type is `DAEMON_END`. Killed outright with `kill -9`, it gets no chance, so look for a gap instead.
- An edit to `auditd.conf` is recorded only if a rule watches the file.

Two rules close those gaps. Watch the audit configuration itself, and end your rules with `-e 2`. The `auditctl` manual says that locks the configuration: any attempt to change it "will be audited and denied", and only a reboot unlocks it, which then shows in the boot list. In your lab VM (these need `sudo` and change the running rules, so they weren't run for this lesson):

**Linux**

```
# Watch the audit configuration folder for writes and attribute changes
sudo auditctl -w /etc/audit/ -p wa -k auditconfig
# List today's audit configuration changes and audit daemon stops, with names instead of numbers
sudo ausearch -m CONFIG_CHANGE,DAEMON_END -i -ts today
# Remove the practice rule
sudo auditctl -D -k auditconfig
```

Adding a rule is itself a configuration change, so the search should show your first command, just as the identity search above showed the `auditctl` commands that added those rules. To make both protections permanent, end a file in `/etc/audit/rules.d/` with:

```text
-w /etc/audit/ -p wa -k auditconfig
-e 2
```

### What logs can't tell you

Logs are evidence, and evidence has limits:

- **An attacker with root can change logs.** That's why organizations copy logs to a separate server as they're written. NIST SP 800-92 covers building that kind of log management. You'll go deeper into what to collect and how to protect it in [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1).
- **Missing logs prove nothing.** If a rule wasn't in place, no record isn't the same as no event.
- **Clocks drift.** If a server's clock is wrong, every timestamp is wrong. Compare times across systems carefully.

### Check your understanding

4. A colleague wants to watch `/etc/shadow` with `-p rwa`. Explain why `-p wa` is usually the better choice.
5. What does a search key let you do later, and which tool uses it?
6. An analyst found no audit record of changes to `/etc/passwd` last week and is about to write "nobody changed it." Explain what they must check first.

## Common mistakes

**Trusting a timestamp without its time zone.** Classic log lines show local time with no year or zone. Write every time in your notes with a zone, preferably UTC, and confirm the server's zone before building a timeline.

**Confusing an account with a person.** A successful login proves the right password or key was used, not who typed it. Write "the account `jlee` logged in," then verify the person separately.

**Forgetting rotated logs.** Last week's events may be in `auth.log.1` or a compressed `.gz` file, which you can search with `zgrep`. Check the rotated files before concluding something didn't happen.

**Treating missing evidence as proof.** If the audit rule or log source didn't exist at the time, the absence of a record tells you nothing. Say what was and wasn't being recorded.

**Watching everything.** Recording every read of busy files buries the events you care about. Watch the specific files and access types that answer your question, and give each rule a search key.

## Try it

This exercise takes about 65 minutes and has eight parts. Parts 1 to 7 run as an ordinary user in WSL2 Ubuntu 24.04, with no `sudo` and no installs. Part 8 needs the lab guest and says what to do if you only have WSL2. Write down each command and its output as you go. The answers are under "Check your answers", numbered by part.

**Part 1: Extend the sample log.**

Purpose: give the questions new input, so the worked example's answers no longer fit.

Do: work in the folder that holds `sample-auth.log` from the worked example and run this block once. The `>>` adds the four lines to the end of the file; a single `>` would replace the file. `wc -l` counts the lines.

**Linux**

```bash
# Go to your home folder
cd ~
# Append (>>, add to the end) four more lines to the sample log
cat >> sample-auth.log <<'EOF'
Oct 28 09:14:22 ns-portal sshd[3302]: Accepted publickey for jlee from 198.51.100.23 port 40220 ssh2
Oct 28 09:14:22 ns-portal sshd[3302]: pam_unix(sshd:session): session opened for user jlee(uid=1004) by (uid=0)
Oct 28 09:20:05 ns-portal sudo:   mpatel : TTY=pts/1 ; PWD=/home/mpatel ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx
Oct 28 09:31:47 ns-portal sshd[3350]: Failed password for root from 192.0.2.77 port 60114 ssh2
EOF
# Count the sample log's lines
wc -l sample-auth.log
```

```text
16 sample-auth.log
```

Expected: `16 sample-auth.log`, as shown: the twelve original lines plus four.

If it differs: `20` means you ran the block twice. A number below 16 means the file wasn't complete to begin with. Either way, run the block from the worked example again (its single `>` starts the file fresh), then run this block once.

**Part 2: Count the failed logins for root.**

Purpose: narrow a count to one account, the first thing you do when an administrator account is being guessed at.

Do: write one `grep -c` command that counts the failed password attempts for the account `root` in `sample-auth.log`.

Expected: one number, smaller than 7. The file now holds seven failed attempts in all.

If it differs: `0` means your pattern doesn't match the log's wording; the text must match exactly, capital `F` included. `7` means your pattern doesn't name the account.

**Part 3: Count the attempts on accounts that don't exist.**

Purpose: separate guessing at made-up names from attempts on real accounts.

Do: look at the failure lines to find the words the SSH server uses when the account doesn't exist, then count the lines that have them.

Expected: one number. Add it to your Part 2 number and take the total from seven: exactly one failure is left over. Work out which account that failure was for.

If it differs: print the failures with `grep "Failed password" sample-auth.log` and mark each line as root, made-up name or neither. The three groups must add up to seven.

**Part 4: List every session that was opened.**

Purpose: practice picking fields with `awk` from a kind of line the worked example didn't pick apart.

Do: write a `grep` and `awk` pipeline that prints the date, the time and the account from every `session opened` line.

Expected: three lines, each with a month, a day, a time and an account. The account has its user ID stuck to it in parentheses, and that's fine.

If it differs: if the last column shows `user` or `for`, count the fields again on one `session opened` line. Its fields are not in the same places as in an `Accepted` line.

**Part 5: Find out how long your machine keeps its authentication log.**

Purpose: know where the text logs are set up and how far back they reach, before you promise anyone an answer about last month.

Do: print the rotation rules for the text logs. This reads one settings file and changes nothing.

**Linux**

```bash
# Print logrotate's settings for the rsyslog log files
cat /etc/logrotate.d/rsyslog
```

```text
/var/log/syslog
/var/log/mail.log
/var/log/kern.log
/var/log/auth.log
/var/log/user.log
/var/log/cron.log
{
	rotate 4
	weekly
	missingok
	notifempty
	compress
	delaycompress
	sharedscripts
	postrotate
		/usr/lib/rsyslog/rsyslog-rotate
	endscript
}
```

Expected: a list of log files that includes `/var/log/auth.log`, followed by settings between braces. Find the word that says how often the files are rotated and the `rotate` line that says how many old copies are kept, then work out roughly how many weeks of `auth.log` this machine keeps.

If it differs: `No such file or directory` means this system has no text-file logging service. Then its login messages are only in the journal: write that down as your answer and go on to Part 6.

**Part 6: Query the journal by priority, unit and time.**

Purpose: practice the `journalctl` filters without printing your machine's entries.

Do: run these four commands. Each of the first three counts lines instead of showing them. The fourth prints only the end of one timestamp, its offset from UTC: `grep -o` prints just the part of a line that matches, and this pattern means a plus or minus sign followed by digits and colons at the end of the line.

**Linux**

```bash
# Count this boot's (-b) messages at warning level or worse (-p warning)
journalctl -q -b -p warning --no-pager | wc -l
# Count this boot's messages at error level or worse (-p err)
journalctl -q -b -p err --no-pager | wc -l
# Count this boot's messages from the journal service itself (-u systemd-journald)
journalctl -q -b -u systemd-journald --no-pager | wc -l
# Print one timestamp in ISO format and UTC, and keep only its offset from UTC (grep -o: a + or - and digits and colons at the end)
journalctl -q -b -n 20 -o short-iso --utc --no-pager | head -n 1 | awk '{print $1}' | grep -o '[+-][0-9:]*$'
```

```text
39
27
9
+00:00
```

Expected: three counts and one offset. Your counts won't match the ones shown, but the second is never larger than the first, and the third is at least 1 because the journal service logs its own start. Before you read the answer, explain why the second count can't be larger than the first, and what the offset tells you.

If it differs: if all three counts are 0, run the `adm` check from "Querying the journal". No output from that check means your account may not read the system journal; do this part in your lab guest instead.

**Part 7: Write the evidence note.**

Purpose: turn counts into something the IT lead can act on, keeping what you saw apart from what it means.

Do: write a short evidence note about the 203.0.113.45 activity, with the seven headings from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6): what I saw, when, where, how I found it, what it means, what I don't know, next step. Mark the time zone as unknown, because the sample doesn't say.

Expected: seven short entries. Every time has "zone unknown" beside it, and "how I found it" names the file and the commands.

If it differs: if "what I saw" holds a word like "attack" or "hacker", move it to "what it means". The log shows failed logins and where they came from. Who was behind them is an inference.

**Part 8: Watch a file with an audit rule (lab guest only).**

Purpose: write a watch rule, trigger it, and find the event by its search key.

Do: these commands need `sudo` and change the running audit rules, so they are for your Ubuntu lab guest with the `auditd` package installed, not for WSL2. Take a snapshot first if you want an easy way back.

**Linux**
```
# Watch /etc/hosts for writes, tagged hosts
sudo auditctl -w /etc/hosts -p w -k hosts
# List the rules that are loaded
sudo auditctl -l
# Update the file's timestamps, which counts as opening it for writing
sudo touch /etc/hosts
# Show recent events tagged hosts
sudo ausearch -k hosts -i -ts recent
# Remove the practice rule
sudo auditctl -D -k hosts
```

On the lab guest used for this course, the search printed two events: one recording the `auditctl` command that added the rule, and this one for `touch`:

```text
type=PROCTITLE msg=audit(11/12/2026 17:54:01.008:236) : proctitle=touch /etc/hosts
type=PATH msg=audit(11/12/2026 17:54:01.008:236) : item=0 name=/etc/hosts inode=1311114 dev=08:02 mode=file,644 ouid=root ogid=root rdev=00:00 nametype=NORMAL cap_fp=none cap_fi=none cap_fe=0 cap_fver=0 cap_frootid=0
type=CWD msg=audit(11/12/2026 17:54:01.008:236) : cwd=/home/learner
type=SYSCALL msg=audit(11/12/2026 17:54:01.008:236) : arch=x86_64 syscall=openat success=yes exit=3 a0=AT_FDCWD a1=0x7ffc44e4571f a2=O_WRONLY|O_CREAT|O_NOCTTY|O_NONBLOCK a3=0x1b6 items=1 ppid=2933 pid=3529 auid=learner uid=root gid=root euid=root suid=root fsuid=root egid=root sgid=root fsgid=root tty=pts1 ses=3 comm=touch exe=/usr/bin/touch subj=unconfined key=hosts
```

`touch` opens the file for writing and sets its modification time to now. It doesn't change what the file says.

Expected: the second command lists your rule. The fourth prints at least one event with `key=hosts`, a `type=PATH` record naming `/etc/hosts`, and a `type=SYSCALL` record whose `exe` is the `touch` program. The last command deletes the rule. Run `sudo auditctl -l` once more to see that it's gone.

If it differs: `<no matches>` means the rule wasn't loaded when you ran `touch`; check the output of the second command and repeat. `command not found` means the package isn't installed; the worked example shows the install command.

*If you only have WSL2:* don't run the block. On paper, write the rule, the search command, and the record type and field where you would expect to find each of these: the program that touched the file, the file's name, and the person who logged in. Then compare with the answer.

## Summary

- Linux logs come from text files under `/var/log`, written by a logging service, and from the structured systemd journal, read with `journalctl`.
- On Ubuntu, `/var/log/auth.log` records SSH logins, `sudo` use and PAM activity; it's the first stop for "who logged in, and when?"
- `grep`, `awk`, `sort` and `uniq -c` turn thousands of lines into counts and lists you can reason about.
- `journalctl` filters by service, time, priority and boot; reading the system journal requires privilege.
- Vacuuming, rotation and stopped services can cut logs short: check where the journal starts, `Stopped` lines outside a shutdown, and `CONFIG_CHANGE` or `DAEMON_END` audit records.
- The audit system records kernel-level events, such as file changes, that ordinary logs miss; rules use search keys, and `ausearch` finds them.
- Logs show what accounts did, not who the person was; they carry time zone gaps, rotate away, and can be altered by anyone with root.

### Key terms

- **Log:** A time-stamped record of events written by the system or a program.
- **Authentication log:** The log of login and privilege activity, such as SSH logins and `sudo` use; `/var/log/auth.log` on Ubuntu.
- **Systemd journal:** The structured, indexed log store collected by `systemd-journald`.
- **journalctl:** The command-line tool for querying the systemd journal.
- **Log rotation:** The routine renaming, compressing and eventual deletion of old log files.
- **Vacuuming:** Deleting archived journal files by age, total size or number, with `journalctl --vacuum-time=`, `--vacuum-size=` or `--vacuum-files=`.
- **Forward Secure Sealing:** A journald feature that seals persistent journal files so `journalctl --verify` with a verification key kept elsewhere can show whether they were altered.
- **RFC 3339 timestamp:** A single-field date and time with its offset from UTC, such as `2026-10-28T02:33:52.418207-05:00`; current Ubuntu text logs start each line with one.
- **Audit system:** The Linux kernel feature that records events matching rules you set.
- **auditd:** The audit daemon, which writes audit events to the audit log.
- **Audit rules:** The rules, managed with `auditctl`, that tell the audit system what to record.
- **Watch rule:** An audit rule that records chosen kinds of access to a file or directory.
- **System call rule:** An audit rule that records a particular system call.
- **Search key:** A label attached to an audit rule so its events can be found with `ausearch`.
- **Audit user ID:** The identity a person logged in with, which the audit system keeps even after they switch accounts or use `sudo`.

## Check your answers

1. **/var/log/auth.log, and its timestamp format.** The file records SSH logins, `sudo` use and PAM activity. On current Ubuntu each line starts with one RFC 3339 timestamp where the classic format had three fields (month, day, time), so every later field moves two places left. The account is field 7, the address field 9 and the method field 5. The copied command prints the address where the account should be and the port number where the address should be.
2. **The year and the time zone.** The year comes from context, such as the file's dates or rotation. For the time zone, check the server's configuration (for example with `timedatectl`) or compare with a source that records UTC, such as the journal with `--utc`. Current Ubuntu text logs avoid the problem: an RFC 3339 timestamp such as `2026-10-28T02:33:52.418207-05:00` carries both the year and the offset from UTC.
3. **Because a login proves the account's password was used, not who typed it.** The password could have been stolen. You confirm the person separately, for example by asking them.
4. **To avoid noise.** Logins and many programs read `/etc/shadow` constantly, so recording reads would bury the changes you care about. Writes and attribute changes are what reveal tampering.
5. **It lets you find every event from that rule quickly.** `ausearch -k <key>` returns only events carrying that label.
6. **Whether the rule existed and auditd was running at that time.** No record only means "nothing was recorded." Check the rules, the audit log's coverage and whether rotation removed older files before concluding anything.

**Try it answers.**

The numbers match the parts. The outputs for Parts 2 to 4 come from a real run against the sample file.

1. **Nothing to answer.** `wc -l sample-auth.log` prints `16 sample-auth.log`.
2. **3.** `grep -c "Failed password for root" sample-auth.log` prints `3`: two from 203.0.113.45 and one from 192.0.2.77.
3. **3.** `grep -c "invalid user" sample-auth.log` prints `3` (two for `admin`, one for `test`). The one failure left over is for `jlee`, a real account, at 02:33:40.
4. **Three sessions.** `grep "session opened" sample-auth.log | awk '{print $1, $2, $3, $11}'` prints:

    ```text
    Oct 28 02:33:52 jlee(uid=1004)
    Oct 28 08:02:17 mpatel(uid=1002)
    Oct 28 09:14:22 jlee(uid=1004)
    ```

5. **It depends on the file you printed.** Look for the word that sets how often (`daily`, `weekly` or `monthly`) and the line `rotate N`, the number of old copies kept. Multiply them. The WSL2 Ubuntu 24.04 file shown in Part 5 says `weekly` and `rotate 4`, which means about four weeks of old files plus the current one. Anything older is gone from this machine unless it was copied somewhere else.
6. **Your counts will differ; the pattern shouldn't.** `-p warning` shows levels 0 to 4 and `-p err` shows only levels 0 to 3, so every line the second command counts is also counted by the first. `-u systemd-journald` keeps only messages from that one service unit. The offset is `+00:00`, because `--utc` displays every time in UTC whatever the machine's own zone is.
7. A strong note says: five failed logins from 203.0.113.45 between 02:31:05 and 02:31:26 on Oct 28 (server local time, zone unknown), against `admin`, `test` and `root`; found with the Step 1 commands; it looks like automated guessing of common account names; no successful login from that address appears in this excerpt; unknown: the time zone, whether other servers saw the same address, and whether the excerpt is complete; next step: check other servers' logs for the address and confirm SSH password logins are needed at all.
8. **The rule is** `sudo auditctl -w /etc/hosts -p w -k hosts`. `-p w` is enough, because the task asks only about writes. **The search is** `sudo ausearch -k hosts -i`, with `-ts recent` to keep it to the last ten minutes. In the event, the program is the `exe` field of the `type=SYSCALL` record, the file is the `name` field of the `type=PATH` record, and the person who logged in is the `auid` field of the `type=SYSCALL` record. `sudo auditctl -D -k hosts` removes the rule.

## Sources and further reading

Sources and facts checked as of October 29, 2026, except where a line gives a later date. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- Linux manual, [journalctl(1)](https://man7.org/linux/man-pages/man1/journalctl.1.html) (unit, time, priority and boot filters; output formats; who can read the system journal).
- Linux manual, [auditctl(8)](https://man7.org/linux/man-pages/man8/auditctl.8.html) (watch rules, permissions, keys, system call rules, listing and deleting rules).
- Linux manual, [ausearch(8)](https://man7.org/linux/man-pages/man8/ausearch.8.html) (searching by key, interpreting values, time ranges).
- Linux manual, [augenrules(8)](https://man7.org/linux/man-pages/man8/augenrules.8.html) and [auditd.conf(5)](https://man7.org/linux/man-pages/man5/auditd.conf.5.html) (persistent rules in /etc/audit/rules.d; default audit log location).
- Ubuntu Community Help, [Linux Log Files](https://help.ubuntu.com/community/LinuxLogFiles) (auth.log, syslog and log rotation), accessed October 29, 2026.
- IETF, [RFC 5737: IPv4 Address Blocks Reserved for Documentation](https://www.rfc-editor.org/rfc/rfc5737).
- IETF, [RFC 3339: Date and Time on the Internet: Timestamps](https://www.rfc-editor.org/rfc/rfc3339).
- Ubuntu lunar-changes list, [rsyslog 8.2210.0-3ubuntu1 (Accepted)](https://lists.snapcraft.io/archives/lunar-changes/2022-November/001806.html) ("Enable high precision timestamps with timezone information"; Ubuntu 23.04 cycle), accessed November 9, 2026.
- OpenSSH, [Release notes for OpenSSH 9.8](https://www.openssh.org/txt/release-9.8) (some log messages tagged `sshd-session`), accessed November 9, 2026.
- Ubuntu, [26.04 summary for LTS users](https://documentation.ubuntu.com/release-notes/26.04/summary-for-lts-users/) (OpenSSH 1:10.2p1; 24.04 had 1:9.6p1), accessed November 9, 2026.
- Ubuntu manuals for 24.04, [auditctl(8)](https://manpages.ubuntu.com/manpages/noble/en/man8/auditctl.8.html) (audit 3.1.2: `-w` kept for backwards compatibility; `-p` looks at open flags, not read and write calls) and [aureport(8)](https://manpages.ubuntu.com/manpages/noble/en/man8/aureport.8.html) (`-k`, `-au`, `--summary`), accessed November 12, 2026. The man7.org auditctl(8) page above is the newer text that calls `-w` deprecated.
- Red Hat, [Auditing the system](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening), section "Understanding Audit log files" (record types and the syscall, success, exe, uid, auid, key and name fields), accessed November 12, 2026.
- Linux kernel source, [kernel/audit.c](https://github.com/torvalds/linux/blob/master/kernel/audit.c) (audit control requests are refused outside the initial PID namespace; the "initializing netlink subsys" start-up line reports the `audit=` boot setting), accessed November 12, 2026.
- Ubuntu manuals for 24.04, [journald.conf(5)](https://manpages.ubuntu.com/manpages/noble/en/man5/journald.conf.5.html) (`Storage=auto`, /var/log/journal and /run/log/journal, size limits) and [systemd.time(7)](https://manpages.ubuntu.com/manpages/noble/en/man7/systemd.time.7.html) (timestamps without a zone use the local time zone), accessed November 12, 2026.
- Ubuntu manuals for 24.04, [last(1)](https://manpages.ubuntu.com/manpages/noble/en/man1/last.1.html) (`last` reads /var/log/wtmp; `lastb` reads /var/log/btmp), accessed November 12, 2026.
- Debian, [wtmpdb README.Debian](https://metadata-backend.ftp-master.debian.org/changelogs/main/w/wtmpdb/testing_README.Debian) (login records kept in /var/log/wtmp.db; its `last` cannot read the old wtmp file), accessed November 12, 2026.
- Ubuntu foundations-bugs list, [Bug 2084854: last and lastb missing in 24.10](https://lists.snapcraft.io/archives/foundations-bugs/2024-November/527384.html) (the old commands are gone from Ubuntu 24.10; wtmpdb and lastlog2 replace `last` and `lastlog`), accessed November 12, 2026.
- Debian, [Release notes for Debian 12, issues to be aware of](https://www.debian.org/releases/bookworm/amd64/release-notes/ch-information.en.html), section 5.1.7 "Changes to system logging" (rsyslog no longer installed by default), accessed November 12, 2026.
- OpenSSH source, [auth.c](https://github.com/openssh/openssh-portable/blob/master/auth.c) (the format of the Accepted and Failed log lines, with optional detail after `ssh2`), accessed November 12, 2026.
- Ubuntu manuals for 24.04, [journalctl(1)](https://manpages.ubuntu.com/manpages/noble/en/man1/journalctl.1.html) (`--rotate`, the three `--vacuum` options, `--directory`, `--list-boots`, `--setup-keys`, `--verify`) and journald.conf(5) above (`SystemMaxFiles=` defaults to 100; `Seal=`), read from systemd 255 on the lab machine, accessed December 2, 2026.
- Ubuntu manuals for 24.04, [auditd(8)](https://manpages.ubuntu.com/manpages/noble/en/man8/auditd.8.html) (on SIGTERM, a shutdown audit event before exiting) and auditctl(8) above (`-e 0` and `-e 2`: a locked configuration changes only after a reboot), audit 3.1.2, accessed December 2, 2026.
- Red Hat, [Audit Record Types](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/6/html/security_guide/sec-audit_record_types) (CONFIG_CHANGE, DAEMON_END), accessed December 2, 2026.
- Steve Grubb, linux-audit list, [Config_change events](https://listman.redhat.com/archives/linux-audit/2020-January/015925.html) (CONFIG_CHANGE records carry `op` and `auid`; tying them to a person), accessed December 2, 2026.
- NIST, [SP 800-92, Guide to Computer Security Log Management](https://csrc.nist.gov/pubs/sp/800/92/final) (September 2006). A revision, SP 800-92 Rev. 1 (Cybersecurity Log Management Planning Guide), has been in draft since October 2023.

---

Previous: [Processes and services](03-04_linux-services.md) (Lesson 3.4)

[Module 3 overview](00_Module_overview.md)

Next: [Hardening Linux](03-06_linux-hardening.md) (Lesson 3.6)

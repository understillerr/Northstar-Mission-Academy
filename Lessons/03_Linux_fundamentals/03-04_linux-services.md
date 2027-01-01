# Lesson 3.4: Processes and services

Module 3: Linux fundamentals · about 130 minutes · status: reviewed · facts checked 2026-10-29

## Why this matters

A Northstar Research server has been acting strangely: every night around 02:00, its disk activity spikes for a few minutes. The IT lead asks you to find out why.

Nobody is logged in at 02:00, so a person isn't typing commands. Something on the server is starting a program on a schedule, by itself. On a modern Linux system that "something" is usually **systemd**, the program that starts and manages background services and scheduled jobs. Most of the time the scheduled job is harmless, such as log rotation (renaming and compressing old log files so they don't fill the disk, which [Linux logging and auditing](03-05_linux-logging.md) (Lesson 3.5) covers) or a backup. But the same mechanism is one of the first places defenders look after a compromise, because an attacker who can add a service or a timer gets their code started again after every reboot, often with full administrator rights. MITRE ATT&CK, the public catalog of attacker behavior, lists both systemd services and systemd timers as persistence techniques, meaning ways an attacker keeps access to a system across restarts and password changes.

To answer the IT lead, and to check a server you suspect, you need two skills: controlling running processes safely, and reading what systemd has been told to run, when, and as whom. This lesson teaches both.

## Before you start

- [Processes, threads and memory](../02_How_computers_work/02-03_processes-and-memory.md) (Lesson 2.3) taught what a process is: a running program with its own process ID (PID), a parent, and its own memory. This lesson builds on that and doesn't re-teach it.
- You'll type commands in a Linux shell: your WSL2 Ubuntu terminal from Module 1 or your lab guest. Every command here is safe to run in either. The outputs were captured in WSL2 Ubuntu 24.04, which runs systemd; limits, process IDs, timer times and the list of enabled timers depend on the machine and the moment you run them. The outputs for `type kill`, the soft and hard limits, `is-enabled`, the `/usr/lib` links and `systemctl cat`, and every Try it command, were run there on November 12, 2026.

## What you'll be able to do

- Send the right signal to stop, pause or resume a process, and explain why `SIGTERM` comes before `SIGKILL`.
- Read a process's exit status and tell whether it ended normally or was killed by a signal.
- Check a process's resource limits with `ulimit`.
- Read a systemd service file and timer file and say what runs, when, and as which user.
- Find the logs for a service with `journalctl`, and name what a defender checks when hunting for unwanted services and timers.

## Processes, signals and resources

### The problem

Processes don't always behave. One hangs, another eats all the memory, a third needs to reload its settings without restarting. You need a way to tell a running process what to do, from outside it, without opening it up. And when a process ends, you need to know *how* it ended: did it finish its work, fail, or get stopped by someone?

### Signals

A **signal** is a short notification the kernel delivers to a process, telling it that an event happened or asking it to do something. Each signal has a name and a number. The ones you'll use most:

| Signal | Number (x86) | Default action | Typical use |
| --- | --- | --- | --- |
| `SIGHUP` | 1 | Terminate | Terminal closed; many services treat it as "reload your settings" |
| `SIGINT` | 2 | Terminate | Ctrl+C in a terminal |
| `SIGKILL` | 9 | Terminate | Force a process to end immediately |
| `SIGTERM` | 15 | Terminate | Ask a process to end cleanly |
| `SIGCONT` | 18 | Continue | Resume a stopped process |
| `SIGSTOP` | 19 | Stop | Pause a process |

A process can **catch** most signals, meaning it runs its own code when the signal arrives instead of taking the default action. A well-written program catches `SIGTERM`, saves its work, closes its files and then exits. Two signals are different: the Linux manual states that `SIGKILL` and `SIGSTOP` cannot be caught, blocked or ignored. The kernel acts on them directly, and the process gets no chance to clean up.

That's why the order matters. Send `SIGTERM` first and give the process a few seconds. Use `SIGKILL` only when it won't respond. A process killed with `SIGKILL` can leave half-written files and stale lock files behind, and for an investigator it also destroys the chance to see what the process was doing.

### Sending signals with kill

The command that sends signals is named `kill`, which is misleading: it sends *any* signal. With no signal named, it sends `SIGTERM`. You can name a signal with `-s TERM` or the shorter `-TERM`. `kill -l` lists the signal names your system knows. In the command below, `| head -3` passes that list to `head`, which keeps only the first 3 lines.

**Linux**

```bash
# List the signal names this system knows, keeping only the first 3 lines (head -3)
kill -l | head -3
```

```text
 1) SIGHUP	 2) SIGINT	 3) SIGQUIT	 4) SIGILL	 5) SIGTRAP
 6) SIGABRT	 7) SIGBUS	 8) SIGFPE	 9) SIGKILL	10) SIGUSR1
11) SIGSEGV	12) SIGUSR2	13) SIGPIPE	14) SIGALRM	15) SIGTERM
```

There are two `kill` commands on your system, and it helps to know which one you're running. Bash has its own `kill` built in. A builtin is a command the shell carries out itself instead of starting a separate program. There's also a separate program, `/usr/bin/kill`. When you type `kill` in Bash, you get the builtin. `type` tells you what a command name means to your shell:

**Linux**

```bash
# Ask the shell what kill is: a builtin or a program file
type kill
```

```text
kill is a shell builtin
```

Both send `SIGTERM` by default, and both accept `-s TERM`, `-TERM` and `-l`, so everything in this lesson works with either. The difference matters when you look things up: `help kill` describes the Bash builtin, and `man kill` describes the separate program, which on Ubuntu comes from the `procps` package. The table that `kill -l` printed above is the builtin's format.

### Exit status

Every process ends with an exit status, the number you met in [The shell and the filesystem](03-01_linux-shell.md) (Lesson 3.1), which it hands back to its parent. Zero means success, and any other number means something went wrong. The Bash manual adds a rule that makes signals visible: when a command is ended by a fatal signal N, Bash uses 128 + N as the exit status. So a process ended by `SIGTERM` (15) shows exit status 143, and one ended by `SIGKILL` (9) shows 137. When you see those numbers in a log, you know the process didn't finish on its own.

### Resource limits

The kernel also limits how much of the system each process may use: how many files it may have open, how many processes a user may run, how large a core dump (a file holding the memory of a crashed program) may be, and more. The shell command `ulimit` shows the limits for your current shell and the programs it starts.

**Linux**

```bash
# Print the most files one process may have open at once
ulimit -n
# Print the most processes (threads included) your user account may run at once
ulimit -u
```

```text
10240
63761
```

The first number is the maximum number of files one process may have open at once. The second is the maximum number of processes your user account may have at once. That one is counted across the whole account, not per process. On Linux the count includes every thread, and the kernel doesn't enforce it for root. Your numbers will differ.

Each limit has two values. The soft limit is the one the kernel enforces right now. The hard limit is the ceiling for the soft limit: an ordinary user can raise a soft limit only as far as the hard limit, and can lower a hard limit but never raise it again. Plain `ulimit -n` prints the soft limit. Add `-S` or `-H` to choose which one you see:

**Linux**

```bash
# Print the soft open-file limit (-S), the one enforced right now
ulimit -Sn
# Print the hard open-file limit (-H), the ceiling for the soft one
ulimit -Hn
```

```text
10240
1048576
```

The first line is the soft limit and matches plain `ulimit -n`. The second is the hard limit, which is the same or higher.

Limits like these are a defense: a runaway or malicious process that tries to open endless files or start endless copies of itself, a pattern called a fork bomb, hits the limit instead of taking down the whole machine.

### Worked example: stopping a stuck process the right way

You'll start a harmless process, `sleep 300`, which simply waits for 300 seconds, and then stop it the way you would a stuck program. The lines below start the process in the background, show it, send `SIGTERM`, and print the exit status. Three pieces of shell syntax are new:

- `&` at the end of a line starts the command in the background. The shell doesn't wait for it to finish and is ready for your next command at once.
- `$!` holds the PID of the most recent background command. `P=$!` saves that number in a shell variable named `P`, and `$P` puts the number back into a later command.
- `wait $P` pauses until that process has ended, and then takes on its exit status. That's why `$?` on the last line holds the status of `sleep 300`, not of `wait`.

Copy the whole block and paste it into your terminal in one go:

**Linux**

```bash
# Start sleep in the background (&)
sleep 300 &
# Save its PID ($! is the last background job's PID) in P
P=$!
# Wait half a second so it is running
sleep 0.5
# Show the process: PID, parent PID, state, elapsed time and program name
ps -o pid,ppid,stat,etime,comm -p $P
# Send it SIGTERM, the polite request to end
kill -TERM $P
# Wait until it has ended and take on its exit status
wait $P
# Print that status (128 plus the signal's number when a signal ended it)
echo "exit status: $?"
```

Real output:

```text
    PID    PPID STAT     ELAPSED COMMAND
    512     509 S          00:00 sleep
exit status: 143
```

This capture came from running the lines as a script. When you paste them into a terminal, Bash adds lines of its own: one such as `[1] 25647` when the background job starts (a job number in brackets, then the PID), and one reporting that the job has ended. Those extra lines are normal.

Read it line by line:

1. `$!` holds the PID of the last background process, so `P` is the PID of `sleep`. The number is different on every run.
2. `ps -p $P` shows only that one process, and `-o pid,ppid,stat,etime,comm` picks the columns: PID, parent PID, state, elapsed time and command name. `STAT` is `S`, meaning sleeping: it's waiting, not using the processor. `ELAPSED` is how long it has run.
3. `kill -TERM` asks it to end. `sleep` doesn't catch `SIGTERM`, so it takes the default action and terminates.
4. `wait` collects its exit status: 143, which is 128 + 15. The status itself tells you it was ended by `SIGTERM`, not by finishing.

Now pause and resume a process instead of ending it:

**Linux**

```bash
# Start sleep in the background
sleep 300 &
# Save its PID in Q
Q=$!
# Wait a moment so it is running
sleep 0.3
# Pause it with SIGSTOP (it cannot be caught or ignored)
kill -STOP $Q
# Show its state: T means stopped
ps -o pid,stat,cmd -p $Q
# Resume it with SIGCONT
kill -CONT $Q
# Show its state again: S means sleeping, running normally
ps -o pid,stat,cmd -p $Q
# End it with SIGKILL, which cannot be caught
kill -KILL $Q
# Wait until it has ended and take on its exit status
wait $Q
# Print that status
echo "exit status: $?"
```

Real output:

```text
    PID STAT CMD
    515 T    sleep 300
    PID STAT CMD
    515 S    sleep 300
bash:   515 Killed                  sleep 300
exit status: 137
```

After `SIGSTOP`, the state is `T`, stopped. After `SIGCONT`, it's back to `S`. The final `SIGKILL` ends it immediately: bash reports `Killed`, and the exit status is 137, which is 128 + 9.

Pausing has a real use in security work. If a process looks malicious, `SIGSTOP` freezes it in place: it stops doing harm, but it still exists, so its memory and open files can be examined before anyone decides to end it.

### Check your understanding

1. You send `SIGTERM` to a process and it ignores it. Why might that be, and what do you send next?
2. A colleague sees "exited with status 137" in a service log and asks what it means. Explain how to read it and what might have caused it.
3. A teammate wants to `SIGKILL` a suspicious process straight away. Explain why sending `SIGSTOP` first might be better.

## Services, timers and the journal

### The problem

Many programs aren't started by a person at all. A web server should start at boot and restart if it crashes. Log files should be rotated every night. Something has to start these programs, run them as the right user, restart them when they fail, run some on a schedule, and record what they said. On most modern Linux distributions, that something is systemd.

### Units, services and timers

systemd is the first process the kernel starts, and it starts and supervises everything else. It works from small text files called **units**. Each unit describes one thing systemd manages, and its file name ends with its type:

- A **service** unit (`.service`) describes a program to run and how: the command, the user, and what to do if it stops.
- A **timer** unit (`.timer`) describes *when* to start something. By default, a timer starts the service with the same name, so `logrotate.timer` starts `logrotate.service`. A `Unit=` line in the timer file can name a different unit, so check for one.

systemd looks for unit files in several folders. Three matter most for system units:

| Folder | What belongs there |
| --- | --- |
| `/etc/systemd/system/` | Units the administrator added or changed |
| `/run/systemd/system/` | Units created while the system runs; they're gone after a reboot |
| `/usr/lib/systemd/system/` | Units installed by packages (on many distributions also reachable as `/lib/systemd/system/`) |

The order is the rule to remember: when two of these folders hold a unit file with the same name, the one higher in the table wins. A `logrotate.service` placed in `/etc/systemd/system/` silently replaces the packaged one in `/usr/lib/systemd/system/`. A unit can also be changed without being replaced. A folder named after the unit plus `.d`, such as `/etc/systemd/system/logrotate.service.d/`, holds small `.conf` files called drop-ins, and systemd merges their settings on top of the unit file. A defender who reads only the packaged file misses both. Each user can also have personal units, which run as that user, in `~/.config/systemd/user/`.

When a unit is enabled, systemd records it with a symbolic link in a `.wants` folder, usually under `/etc/systemd/system/`. For example, `timers.target.wants/` holds links to the timers that start at boot. Those folders are a quick list of what an administrator switched on, but not a complete one: packages can ship the same kind of link under `/usr/lib/systemd/system/`, and you'll meet one in the worked example.

### Reading a service file

Unit files are plain text with sections in square brackets. The settings that matter most for security:

- **`ExecStart=`** is the command the service runs.
- **`Type=`** says how the service behaves. `Type=oneshot` means it runs a task to completion and exits, rather than staying running. With an `ExecStart=` line and no `Type=` line, the default is `simple`: systemd starts the command and counts the service as running for as long as that process lives.
- **`Restart=`** says when systemd restarts it after it exits. The default, `no`, never restarts it. `on-failure` restarts it when it fails, and `always` restarts it however it exited, unless an administrator stopped it with `systemctl stop`.
- **`User=`** says which account the service runs as. The systemd documentation states that for system services the default is root. A system service file with no `User=` line runs as root. (One exception you may meet: `DynamicUser=yes` makes systemd create a temporary unprivileged account for the service.)

That last point is the security core of this lesson. Most services need far less than full administrator rights, and systemd offers hardening settings to take rights away: for example, `NoNewPrivileges=true` stops the service and its children from gaining new privileges through setuid programs. A good service file uses `User=` and hardening settings; one that doesn't is a finding worth recording.

### Timers

A timer file has a `[Timer]` section. **`OnCalendar=`** gives a wall-clock schedule, such as `daily` or `weekly`. Those words are shorthand for exact times: `daily` means 00:00:00 every day and `weekly` means 00:00:00 every Monday, by the machine's own clock and time zone. **`Persistent=true`** tells systemd to remember when the timer last ran. If the computer was off when a run was due, the service runs as soon as the timer starts again, so the job isn't silently skipped.

Two more settings move the start time, and you need them to predict when a job really runs. `AccuracySec=` gives systemd a window: the timer fires somewhere between the scheduled time and that much later, which lets systemd group wake-ups together. The default is one minute. systemd picks one position in the window for each machine and keeps to it, so the job still runs at about the same time every night. `RandomizedDelaySec=` is different: it adds a fresh random delay, between zero and the value given, to every run. Packages use it so that thousands of machines don't all contact an update server in the same second.

Timers do the same job as the older `cron` scheduler, which many servers still run alongside systemd. cron reads schedule files called crontabs. Each job is one line: five time fields (minute, hour, day of month, month, day of week) and then the command. This line is an illustration, not taken from any machine. It runs a script at 02:00 every day:

```text
0 2 * * * /usr/local/bin/nightly-report.sh
```

A `*` means "every". On Debian and Ubuntu, cron reads four places:

- `/etc/crontab`, the system crontab. Its lines carry one extra field after the time fields: the user to run the command as.
- Files in `/etc/cron.d/`, in that same format.
- Scripts in `/etc/cron.hourly/`, `/etc/cron.daily/`, `/etc/cron.weekly/` and `/etc/cron.monthly/`, which `/etc/crontab` runs on those schedules.
- One personal crontab per user, kept in `/var/spool/cron/crontabs/`. You list your own with `crontab -l`. Reading another user's needs root.

For a defender, timers and crontabs are both places where something can be set to run on its own, again and again. A check has to cover both.

### The journal

Services don't usually write to a terminal; nobody is watching one. Their output goes to the **journal**, systemd's central log, and you read it with `journalctl`. The options you'll use most:

- `journalctl -u logrotate.service` shows the messages for one unit.
- `journalctl -b` limits output to the current boot; `-b -1` shows the boot before it.
- `journalctl --since "2026-10-29 01:00"` shows entries from that time on.
- `journalctl -p err` shows errors and anything more severe.
- `journalctl -n 20` shows only the 20 newest entries, and `-f` keeps printing new ones as they arrive.

Options combine, so `journalctl -u logrotate.service --since yesterday` answers "what did log rotation say since yesterday?" Reading the whole system journal needs privileges: the documentation says root and members of the `systemd-journal`, `adm` and `wheel` groups can read all of it, while ordinary users see their own messages.

### Asking systemd with systemctl

Unit files tell you what systemd was told to do. `systemctl` asks systemd what it's doing right now. Two words in its answers are easy to mix up:

- *Enabled* is about the next boot. The unit is linked into a `.wants` folder, so systemd starts it automatically. Enabling a unit doesn't start it now.
- *Active* is about this moment. The unit is started. For a service, that means its program is running. For a timer, it means the timer is waiting for its next run.

The two are independent. A unit can be enabled but not active. It can also be active but not enabled, which is how a service started by hand, or by an attacker, looks until the next reboot.

The `systemctl` commands that only read work for an ordinary user:

| Command | What it tells you |
| --- | --- |
| `systemctl status NAME` | A summary: which file it was loaded from, enabled or not, active or not, and its newest log lines |
| `systemctl is-enabled NAME` | One word, such as `enabled`, `disabled` or `static` |
| `systemctl is-active NAME` | One word, such as `active` or `inactive` |
| `systemctl cat NAME` | The unit file systemd uses, under a comment line giving its path, then any drop-ins |
| `systemctl show -p PROPERTY NAME` | One named property as `Name=value`, easy to copy into notes |
| `systemctl list-timers` | The active timers and when each runs next |
| `systemctl list-unit-files --type=timer` | Every installed timer unit file and its enabled state |

`static` means the unit file has no `[Install]` section, so `systemctl` can't enable or disable it; something else pulls it in. Add `--no-pager` to any of these commands to print straight to the terminal instead of opening a scrolling viewer.

These commands need a running systemd to talk to, and WSL2 Ubuntu 24.04 runs one. Ask it about three timers at once:

**Linux**

```bash
# Print one word per timer: is it set to start (enabled, disabled or static)?
systemctl is-enabled logrotate.timer fstrim.timer systemd-tmpfiles-clean.timer
# Print one word per timer: is it running right now (active or inactive)?
systemctl is-active logrotate.timer fstrim.timer systemd-tmpfiles-clean.timer
```

```text
enabled
enabled
static
active
inactive
active
```

Each command prints one word per unit, in the order you named them. Compare the two sets of three. A timer that reads `enabled` in the first set and `inactive` in the second is switched on for boot but isn't waiting to run. The third timer reads `static` and is `active` all the same. The worked example below explains both.

The commands that change things need root. They're for your lab guest only, never for a machine you don't own, and you don't need them in this lesson:

```
sudo systemctl start NAME      # start it now
sudo systemctl stop NAME       # stop it now
sudo systemctl enable NAME     # start it at every boot from now on
sudo systemctl disable NAME    # stop starting it at boot
sudo systemctl edit NAME       # write a drop-in that changes its settings
sudo systemctl daemon-reload   # make systemd read unit files again after you change one
```

You'll use them in this module's mission. For now, notice the split: `start` and `stop` change what's active, while `enable` and `disable` change what's enabled.

Now list the timers that are waiting to run:

**Linux**

```bash
# List the active timers with their next and last run times; --no-pager prints straight to the terminal
systemctl list-timers --no-pager
```

```text
NEXT                            LEFT LAST                        PASSED UNIT                         ACTIVATES
Mon 2026-11-09 03:35:37 UTC    14min -                                - systemd-tmpfiles-clean.timer systemd-tmpfiles-clean.service
Mon 2026-11-09 04:07:19 UTC    46min Sat 2026-11-07 21:06:33 UTC      - apt-daily.timer              apt-daily.service
Mon 2026-11-09 07:00:00 UTC 3h 39min Sun 2026-11-08 07:00:06 UTC      - dpkg-db-backup.timer         dpkg-db-backup.service
Mon 2026-11-09 07:00:00 UTC 3h 39min Sun 2026-11-08 07:00:06 UTC      - logrotate.timer              logrotate.service
Mon 2026-11-09 09:37:36 UTC       6h Sun 2026-11-08 22:25:12 UTC      - motd-news.timer              motd-news.service
Mon 2026-11-09 13:16:06 UTC       9h Sat 2026-11-07 21:06:33 UTC      - man-db.timer                 man-db.service
Mon 2026-11-09 13:38:06 UTC      10h Mon 2026-11-09 02:54:51 UTC      - apt-daily-upgrade.timer      apt-daily-upgrade.service
Sun 2026-11-15 10:10:08 UTC   6 days Sun 2026-11-08 17:29:30 UTC      - e2scrub_all.timer            e2scrub_all.service

8 timers listed.
Pass --all to see loaded but inactive timers, too.
```

Each row is an active timer: when it will next run (NEXT), how long until then (LEFT), when it last ran (LAST) and which unit it activates (ACTIVATES). The times come from the moment of this run, so yours will differ. Find `logrotate.timer`, which activates `logrotate.service` once a day; you'll trace it in the worked example below. Look closely at its times. This listing was printed in UTC, and it shows the last run at 07:00:06 and the next at 07:00:00. Keep those two times in mind.

### Worked example: tracing the 02:00 disk activity

Back to the Northstar server. You can't watch it at 02:00, but you can read what it has been told to run. Work through the evidence in order.

**Step 1: List the enabled timers.**

**Linux**

```bash
# List the timers an administrator or a package's install step set to start at boot
ls /etc/systemd/system/timers.target.wants/
```

Real output:

```text
apport-autoreport.timer
apt-daily-upgrade.timer
apt-daily.timer
dpkg-db-backup.timer
e2scrub_all.timer
fstrim.timer
logrotate.timer
man-db.timer
motd-news.timer
snapd.snap-repair.timer
ua-timer.timer
```

Eleven timers are enabled here. Each name is a symbolic link that tells systemd to start that timer at boot. Compare this with `systemctl list-timers` above, which showed eight. Two differences stand out.

First, four enabled timers are missing from that listing: `apport-autoreport.timer`, `fstrim.timer`, `snapd.snap-repair.timer` and `ua-timer.timer`. `list-timers` shows only active timers unless you add `--all`. The usual reason an enabled timer isn't active is a condition in its unit file that this machine doesn't meet, and on this machine all four have one. systemd then skips starting the unit and doesn't treat that as a failure. `fstrim.timer`, for example, contains `ConditionVirtualization=!container`, which means "don't start inside a container", and systemd counts WSL as a container.

Second, `systemd-tmpfiles-clean.timer` is active but isn't in this folder. Look in the matching folder under `/usr/lib`, where packages ship their own links:

**Linux**

```bash
# List the timers the packages' own files pull in
ls /usr/lib/systemd/system/timers.target.wants/
```

```text
systemd-tmpfiles-clean.timer
```

So no single view is complete. The `.wants` folders show what's set to start at boot, `list-timers` shows what's waiting right now, and `systemctl list-unit-files --type=timer` lists every timer file with its state. A persistence check reads all three.

Log rotation is a likely candidate for nightly disk activity, so start there.

**Step 2: Read the timer.**

**Linux**

```bash
# Print the logrotate timer's unit file
cat /usr/lib/systemd/system/logrotate.timer
```

Real output:

```text
[Unit]
Description=Daily rotation of log files
Documentation=man:logrotate(8) man:logrotate.conf(5)

[Timer]
OnCalendar=daily
AccuracySec=1h
Persistent=true

[Install]
WantedBy=timers.target
```

`OnCalendar=daily` means 00:00:00 every day, by the server's own clock and time zone. `AccuracySec=1h` widens that into a window: the timer fires somewhere between 00:00 and 01:00. There's no `RandomizedDelaySec=` line, so nothing pushes it later than that. `Persistent=true` means a missed run happens the next time the timer starts, for example after the machine was switched off overnight.

Check that reading against the `list-timers` capture. It showed the last run at 07:00:06 and the next at 07:00:00, in UTC. That isn't midnight UTC, and it doesn't have to be, because `daily` follows the machine's local time zone. The capture machine's zone is seven hours behind UTC, so 07:00 UTC is its midnight. The job started six seconds into its one-hour window.

That's a problem for the first guess. The report said 02:00, and this timer is due between 00:00 and 01:00 on the server's clock. Don't bend the evidence to fit. Note the mismatch and keep going.

**Step 3: Read the service it starts.**

**Linux**

```bash
# Print only lines 1 to 10 of the service file the timer starts
sed -n 1,10p /usr/lib/systemd/system/logrotate.service
```

Real output (first 10 lines):

```text
[Unit]
Description=Rotate log files
Documentation=man:logrotate(8) man:logrotate.conf(5)
RequiresMountsFor=/var/log
ConditionACPower=true

[Service]
Type=oneshot
ExecStart=/usr/sbin/logrotate /etc/logrotate.conf

```

`sed -n 1,10p` prints only lines 1 to 10 of the file, to keep the output short; `cat` would print all of it. The service runs `/usr/sbin/logrotate` once and exits. There's no `User=` line, so it runs as root. That makes sense for a tool that rewrites log files owned by many accounts, and the rest of the file adds hardening settings to limit what it can do.

**Step 4: Check that it belongs to an installed package.**

**Linux**

```bash
# Ask the package database which package installed logrotate.timer
dpkg -S logrotate.timer
```

Real output:

```text
logrotate: /usr/lib/systemd/system/logrotate.timer
```

On Debian and Ubuntu, `dpkg -S` names the package that installed a file. This timer came from the `logrotate` package, not from someone hand-placing a file. That's a strong sign it's legitimate. A unit file that no package claims, in a system folder, deserves a much closer look.

Two cautions. `dpkg -S` shows that a package owns that path, not that the file is unchanged. It also says nothing about a file with the same name, or a drop-in, under `/etc/systemd/system/` that would override it. `systemctl cat` settles the second point, because it prints the files systemd actually uses, each under a comment line giving its path:

**Linux**

```bash
# Print the unit file systemd really uses for the timer, under a comment giving its path, plus any drop-ins
systemctl cat logrotate.timer --no-pager
```

```text
# /usr/lib/systemd/system/logrotate.timer
[Unit]
Description=Daily rotation of log files
Documentation=man:logrotate(8) man:logrotate.conf(5)

[Timer]
OnCalendar=daily
AccuracySec=1h
Persistent=true

[Install]
WantedBy=timers.target
```

If the only path shown is the one under `/usr/lib/systemd/system/`, nothing overrides the packaged timer.

Last, ask systemd how it sees the service right now. `systemctl show` prints a unit's properties, and each `-p` names one property to print:

**Linux**

```bash
# Print four named properties (-p) of the service as Name=value: its name, file path, state and what triggers it
systemctl show -p Id -p FragmentPath -p ActiveState -p TriggeredBy logrotate.service
```

Real output:

```text
Id=logrotate.service
TriggeredBy=logrotate.timer
ActiveState=inactive
FragmentPath=/usr/lib/systemd/system/logrotate.service
```

`TriggeredBy=logrotate.timer` confirms the timer starts this service. `FragmentPath` is the unit file systemd loaded, the packaged copy under `/usr/lib/systemd/system`. `ActiveState=inactive` is normal for this kind of job: it runs once, exits and waits for the next trigger.

The picture sums up the trail you just followed, and the folder rule that decides which unit file counts.

![logrotate.timer, enabled by a link in timers.target.wants, holds OnCalendar=daily, AccuracySec=1h and Persistent=true, so it fires between 00:00 and 01:00 on the server's clock. It starts logrotate.service, the unit with the same name, which runs ExecStart=/usr/sbin/logrotate once and, with no User= line, as root; its messages go to the journal. On the right, three folders in order of priority: /etc/systemd/system beats /run/systemd/system, which beats /usr/lib/systemd/system, and drop-in files in a folder named after the unit plus .d are merged on top.](assets/03-04-timer-service.svg)

**Step 5: Write it up.** An honest evidence note doesn't claim more than the evidence shows. Its "What it means" would say: the server has a legitimate daily log rotation job, shipped by the `logrotate` package and running as root with hardening settings, and it's a candidate for the nightly disk activity. But the job is due between 00:00 and 01:00 on the server's clock and the report says 02:00, so the timing doesn't match yet.

"What I don't know" carries the rest, as two competing hypotheses of the kind you met in [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5). One: the job is log rotation, and the 02:00 in the report is in a different time zone from the server's clock. Monitoring tools often display UTC or the viewer's local time, and you just saw a midnight job appear as 07:00 in a UTC listing. Two: something else runs at 02:00, such as another timer or a cron job like the example crontab line earlier. Two checks on the real server would separate them:

- Ask the IT lead which time zone the 02:00 is in, and compare it with the server's.
- Read the job's real start times. `journalctl -u logrotate.service --since yesterday` prints every message from that service since 00:00 yesterday, each with its time. Don't use `--since "02:00"` for this: a time with no date means today, so it would hide a run that started just after midnight.

The same five steps are a persistence check. ATT&CK's detection strategy for systemd services (DET0253) points at the same evidence: `.service` files created or changed in system and user unit folders, and `ExecStart=` commands that run from unusual places such as `/tmp` or `/dev/shm`. Its strategy for systemd timers (DET0231) adds new `.timer` and `.service` files followed by unusual programs started by systemd, especially as root.

### Check your understanding

4. A file named `backup.timer` has no `Unit=` line. It contains `OnCalendar=daily` and `AccuracySec=30min`, and no other timing lines. Which service does it start, and between which times on the server's clock?
5. A service file has no `User=` line. Which account does the service run as, and why does that matter?
6. You find `/etc/systemd/system/sysupdate.service` with `ExecStart=/tmp/.u/run`, and `dpkg -S` finds no package for it. Name two reasons this deserves investigation.

## Common mistakes

**Reaching for `kill -9` first.** `SIGKILL` gives the process no chance to save data or release locks, and it ends any chance to examine a suspicious process. Send `SIGTERM`, wait a few seconds, and escalate only if needed.

**Reading 137 or 143 as an ordinary error code.** Exit statuses above 128 usually mean a signal ended the process: 143 is `SIGTERM` and 137 is `SIGKILL`. Subtract 128 to find the signal before concluding the program itself failed.

**Assuming a service runs as a normal user.** A system service without `User=` runs as root. Check the unit file instead of assuming.

**Checking only one place for scheduled jobs.** Timers aren't the only scheduler. Cron jobs (`/etc/crontab`, `/etc/cron.d/`, the `/etc/cron.daily/` family of folders and per-user crontabs), user-level units in `~/.config/systemd/user/`, and enabled services can all start programs automatically. A persistence check that looks only at timers misses the rest.

Two smaller slips belong with that one.

- *Comparing times from different clocks.* `OnCalendar=daily` means midnight in the server's time zone, and a monitoring graph may show UTC or your own local time. Before you say a job does or doesn't match a reported time, find out which time zone each time is in.
- *Reading "enabled" as "running."* Enabled means systemd starts the unit at boot. Active means it's started now. Check both with `systemctl is-enabled` and `systemctl is-active`.

**Trusting the file name.** An attacker can name a unit `system-update.service`. Judge it by what it runs, which account it runs as, where its program lives, and whether a package installed it.

## Try it

This exercise takes about 70 minutes. Do it in your WSL2 Ubuntu terminal or in your lab guest. Every part works as an ordinary user, with no `sudo` and nothing to install, and nothing here changes the system. Keep a notes file open, and paste in each command and what it printed. Answers are under "Check your answers".

**Part 1: Pause, resume and stop a process.**

Purpose: Practice sending the right signal and reading a process's state.

Do: Paste the first block, read what it prints, then paste the second. `sleep 0.5` gives the new process half a second to start before you signal it.

**Linux**

```bash
# Start sleep in the background
sleep 600 &
# Save its PID in S
S=$!
# Wait half a second
sleep 0.5
# Pause it
kill -STOP $S
# Show its state (T: stopped)
ps -o pid,stat,cmd -p $S
# Resume it
kill -CONT $S
# Show its state again (S: sleeping)
ps -o pid,stat,cmd -p $S
```

**Linux**

```bash
# Send it SIGTERM
kill -TERM $S
# Wait for it to end and take on its exit status
wait $S
# Print the status (143 = 128 + 15, SIGTERM)
echo "exit status: $?"
```

Expected: The first `ps` shows `T` under `STAT` and the second shows `S`. The last line reads `exit status: 143`. Bash also prints its own job lines, starting with `[1]` or another job number in brackets.

If it differs: If `ps` prints only its header line, the process is gone, so start again from `sleep 600 &`. If the status is 127, `wait` ran in a different terminal from the one that started `sleep`; a shell can only wait for its own children. Do the whole part in one terminal.

**Part 2: Read two exit statuses.**

Purpose: Tell a process that finished from one that a signal ended.

Do: Run the first block and let it finish. Then run `sleep 300` on its own, press Ctrl+C after a few seconds, and run the `echo` line again straight away.

**Linux**

```bash
# Wait one second and finish normally
sleep 1
# Print its exit status
echo "exit status: $?"
```

**Linux**

```bash
# Wait 300 seconds; press Ctrl+C after a few seconds
sleep 300
```

**Linux**

```bash
# Print the exit status straight away
echo "exit status: $?"
```

Expected: `exit status: 0` the first time and `exit status: 130` the second. Work out which signal 130 stands for before you read the answer.

If it differs: `$?` holds the status of the most recent command only. If you ran anything between `sleep` and `echo`, you're reading that command's status. Repeat the pair.

**Part 3: Read your limits.**

Purpose: Check resource limits with `ulimit`, and see the difference between a soft and a hard limit.

Do: Run the block. The parentheses on the fourth line run the commands inside them in a subshell, a temporary copy of your shell, so the lowered limit can't affect your real one.

**Linux**

```bash
# Print your soft open-file limit
ulimit -Sn
# Print your hard open-file limit
ulimit -Hn
# Print your process limit
ulimit -u
# In a subshell (the parentheses), lower the soft limit to 64 and print it; your real shell is not touched
( ulimit -Sn 64; ulimit -Sn )
# Print your soft limit again: unchanged
ulimit -Sn
```

Expected: Five lines. The first two are your soft and hard open-file limits, and the hard one is the same or larger. The third is your process limit. The fourth is `64`. The fifth repeats the first.

If it differs: `unlimited` in place of a number is a valid answer; record it. If the fourth line is an error, check that you typed the parentheses and the semicolon exactly.

Write one sentence on what each of `-n` and `-u` protects against, and one on why the fifth line isn't 64.

**Part 4: Compare enabled timers with active timers.**

Purpose: See what's set to run on its own, and tell enabled from active.

Do:

**Linux**

```bash
# List the timers set to start at boot
ls /etc/systemd/system/timers.target.wants/
# List the timers waiting right now
systemctl list-timers --no-pager
# List every timer, inactive ones too (--all)
systemctl list-timers --all --no-pager
```

Expected: A list of names ending in `.timer`, then a table that ends with a count such as `8 timers listed.`, then the same table with the inactive timers added. Count the names in the first list and compare with the count in the second. Then pick one timer that appears in both and isn't `logrotate.timer`. The rest of this exercise calls it NAME.

If it differs: If `systemctl` answers with an error saying systemd isn't running, your WSL2 distribution isn't using systemd. Do Parts 4 to 6 in your lab guest, or read the unit files directly with `ls` and `cat` under `/usr/lib/systemd/system/`, which needs no running systemd.

**Part 5: Read the timer and the service it starts.**

Purpose: Read unit files and say what runs, when, and as which user.

Do: Replace NAME with your timer's name, without the `.timer` ending.

**Linux**

```bash
# Print the timer's unit file (replace NAME)
systemctl cat NAME.timer --no-pager
# Print the unit file of the service it starts
systemctl cat NAME.service --no-pager
# Print whether the timer is enabled
systemctl is-enabled NAME.timer
# Print whether the timer is active now
systemctl is-active NAME.timer
# Find the package that installed the timer
dpkg -S NAME.timer
# Print the service's hardening settings, with an overall exposure score at the end
systemd-analyze security NAME.service --no-pager
```

Expected: Each `systemctl cat` starts with a comment line giving the path of the file. `is-enabled` prints `enabled` or `static`, and `is-active` prints `active`. `dpkg -S` prints a package name, a colon and the path. `systemd-analyze security` prints a long table of hardening settings and ends with an overall exposure level from 0 to 10; lower means more tightly restricted. It rates only systemd's own restrictions, not how safe the program is.

Record these in your notes:

- Every timing line in the `[Timer]` section, and from them the earliest and latest time the job can start. If the timer has `OnBootSec=` or `OnUnitActiveSec=` instead of `OnCalendar=`, it counts from boot or from its last run and not from the clock; record that instead.
- The full `ExecStart=` line.
- The `User=` value, or "none, so root".
- Every path that `systemctl cat` printed, and whether any is under `/etc/systemd/system/`.
- The package name, and the exposure level.

If it differs: If `systemctl cat` says it found no such unit, check the spelling against the Part 4 list. If `dpkg -S` finds no package for a timer that's really on your system, that's exactly the finding this lesson teaches you to notice. Write it down, with the path.

**Part 6: Find its logs.**

Purpose: Find a service's logs with `journalctl`, and check them against the schedule you worked out.

Do:

**Linux**

```bash
# Print the last 20 log lines (-n 20) of that service (-u picks the unit)
journalctl -u NAME.service -n 20 --no-pager
# Show the service's state, its unit file and the timer that triggers it
systemctl status NAME.service --no-pager
```

Expected: Up to 20 log lines, each starting with a date and time, or a single line saying there are no entries if the job hasn't run since the journal began. `systemctl status` then shows lines beginning `Loaded:` and `Active:`, and one naming the timer that triggers the service.

Compare the time of the last run with the window from Part 5. If it falls outside, look for the reason before you call it suspicious: a different time zone, a `RandomizedDelaySec=` line, or a machine that was off and caught up later because of `Persistent=true`.

If it differs: If `journalctl` prints a hint that you aren't seeing messages from other users, run `groups` and look for `adm` or `systemd-journal`. If neither is there, record that and move on. On your lab guest only, you can read the whole journal with `sudo`:

**Linux**
```
# Show the last 20 log lines of one service
sudo journalctl -u NAME.service -n 20 --no-pager
```

**Part 7: Sweep the other places.**

Purpose: Practice the full list of places a defender checks for programs set to start on their own.

Do:

**Linux**

```bash
# List the units and links added in the administrator's folder
ls /etc/systemd/system/
# List your own user units (this folder may not exist)
ls ~/.config/systemd/user/
# List the cron job folders
ls /etc/cron.d/ /etc/cron.daily/
# List your own crontab, if you have one
crontab -l
# List every installed timer unit file and its enabled state
systemctl list-unit-files --type=timer --no-pager
```

Expected: The first command lists the `.wants` folders and any units or links an administrator or a package's install step added. The second most likely says there's no such folder, and the fourth that you have no crontab: both mean you have no personal scheduled jobs. The third lists a few files that packages installed. The last lists every timer unit file with its state.

If it differs: An error for `/etc/cron.d/` means cron isn't installed, so that location is empty by definition; record it. If the second or fourth command does list something and you didn't put it there, read it with `cat` and record what it runs.

Write one evidence note for Parts 4 to 7. Name your timer, the earliest and latest time it can start, what it runs, as which user, which package owns it, when it last ran, and whether that fits the schedule. Finish with a "What I don't know" line.

## Summary

- A signal is a notification the kernel delivers to a process; `kill` sends any signal, `SIGTERM` by default.
- Processes can catch most signals, but `SIGKILL` and `SIGSTOP` can't be caught, blocked or ignored.
- Stop processes with `SIGTERM` first; use `SIGKILL` only when needed. `SIGSTOP` freezes a suspicious process for examination.
- An exit status of 128 + N means signal N ended the process: 143 for `SIGTERM`, 137 for `SIGKILL`.
- `ulimit` shows the limits your shell and the programs it starts run under, such as open files per process and processes per user; they contain runaway programs.
- systemd manages services and timers from unit files; a timer starts the service with the same name by default, and `OnCalendar=daily` means midnight in the machine's time zone.
- A system service with no `User=` line runs as root; check `ExecStart=`, `User=`, hardening settings, package ownership and whether a file under `/etc/systemd/system/` overrides the packaged one.
- The journal collects service output; `journalctl` filters it by unit, boot, time and priority.

### Key terms

- **systemd:** The first process the Linux kernel starts, which starts, supervises and schedules other programs.
- **Signal:** A short notification the kernel delivers to a process, telling it an event happened or asking it to act.
- **Catch:** To handle a signal with the program's own code instead of the default action.
- **Units:** The text files systemd works from, each describing one thing it manages.
- **Service:** A unit describing a program systemd runs, how, and as whom.
- **Timer:** A unit describing when systemd starts another unit, usually the service with the same name.
- **`ExecStart=`:** The service setting that names the command systemd runs.
- **`User=`:** The setting that names the account a service runs as; for system services the default is root.
- **`OnCalendar=`:** The timer setting that gives a wall-clock schedule, such as daily.
- **`Persistent=true`:** The timer setting that makes a missed run happen at the next start.
- **Journal:** systemd's central log, read with `journalctl`.

## Check your answers

1. **It may catch `SIGTERM`.** The program may be busy, stuck or written to handle the signal in a way that doesn't exit. Wait a few seconds, then send `SIGKILL`, which it can't catch or ignore.
2. **A signal ended it, and the signal was `SIGKILL`.** 137 is 128 + 9. Something, such as an administrator, systemd or the kernel's out-of-memory killer (which ends a process when the machine runs out of memory), forced it to end immediately.
3. **To stop the harm without destroying the evidence.** `SIGSTOP` freezes the process so it does nothing more, but its memory, open files and network connections still exist and can be examined. `SIGKILL` ends it and those details are lost.
4. **`backup.service`, between 00:00 and 00:30.** By default a timer starts the service with the same base name. `daily` means 00:00:00 in the server's time zone, and `AccuracySec=30min` lets systemd fire the timer anywhere in the 30 minutes after that. A report of activity at 03:00 wouldn't match this timer unless the report used a different time zone.
5. **Root.** For system services the default user is root, so whatever that service runs has full control of the system. Most services need far less, and a missing `User=` line is worth checking.
6. **Any two of these:** its program runs from `/tmp`, a temporary folder any user can write to, and a hidden folder (`.u`) at that; no installed package claims it, so someone placed it by hand; its name imitates a system update to look harmless; and if it has no `User=` line, it runs as root. ATT&CK's detection strategy for systemd services names execution from `/tmp` as a pattern to look for.

**Try it answers.**

1. The state reads `T` while stopped and `S` after `SIGCONT`. `wait` reports 143, which is 128 + 15: `SIGTERM` ended the process, and it never finished its 600 seconds.
2. 0, then 130. The first `sleep` finished on its own. 130 is 128 + 2, and signal 2 is `SIGINT`, which is what Ctrl+C sends.
3. `ulimit -n` limits open files per process, so a buggy or hostile program can't use up the system's file handles. `ulimit -u` limits how many processes and threads your account may have, so a fork bomb run as an ordinary user hits a ceiling. The fifth line isn't 64 because the change was made inside the parentheses: a limit passes down from a process to the programs it starts, never back up to its parent. You also lowered only the soft limit, so the hard limit never moved.
4. Your counts depend on the machine. In this lesson's WSL2 capture the folder held 11 links and `list-timers` showed 8 timers. A timer that's in the folder but only appears with `--all` is enabled but not active. Common choices for NAME on Ubuntu are `apt-daily`, `man-db` and `dpkg-db-backup`.
5. A strong answer quotes the timing lines exactly and turns them into a window. For example, `OnCalendar=daily` with `AccuracySec=1h` and no random delay is "between 00:00 and 01:00 local time". It also gives the full `ExecStart=` line, the `User=` value or "none, so root", the paths `systemctl cat` printed, the package name and the exposure level.
6. The last run should fall inside your window from Part 5. If you're in the `adm` group, as the first user on Ubuntu normally is, you see the service's messages without `sudo`. The documentation names root and the `systemd-journal`, `adm` and `wheel` groups as able to read the whole journal; everyone else sees only their own messages.
7. On a fresh system you have no personal units and no personal crontab, and the files in `/etc/cron.d/` and `/etc/cron.daily/` came from packages. You can confirm each one with `dpkg -S` and its full path. Anything in these places that no package claims, and that you didn't put there, gets the same questions as a unit file: what does it run, as whom, and from where?

## Sources and further reading

Sources and facts checked as of October 29, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- Linux manual, [signal(7)](https://man7.org/linux/man-pages/man7/signal.7.html) (signal numbers, default actions, `SIGKILL` and `SIGSTOP` can't be caught, blocked or ignored).
- Linux manual, [kill(1)](https://man7.org/linux/man-pages/man1/kill.1.html) (default signal `TERM`, `-l`, choosing a signal).
- Ubuntu manual, [kill(1) for Ubuntu 24.04](https://manpages.ubuntu.com/manpages/noble/en/man1/kill.1.html) (the separate `kill` program comes from `procps`; "your shell may have a built-in kill command"), accessed November 12, 2026.
- GNU Bash manual, [Job Control Builtins](https://www.gnu.org/software/bash/manual/html_node/Job-Control-Builtins.html) (the `kill` and `wait` builtins) and [Job Control Basics](https://www.gnu.org/software/bash/manual/html_node/Job-Control-Basics.html) (the `[1] 25647` line for a background job), accessed November 12, 2026.
- GNU Bash manual, [Bash Builtins](https://www.gnu.org/software/bash/manual/html_node/Bash-Builtins.html) (`ulimit`, `-S` and `-H`, soft limit printed by default, `-n`, `-u`), accessed November 12, 2026.
- Linux manual, [getrlimit(2)](https://man7.org/linux/man-pages/man2/getrlimit.2.html) (soft and hard limits; `RLIMIT_NPROC` counts threads per real user ID and isn't enforced for root), accessed November 12, 2026.
- GNU Bash manual, [Exit Status](https://www.gnu.org/software/bash/manual/html_node/Exit-Status.html) (128 + N for a fatal signal).
- systemd documentation, [systemd.service](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html) (`ExecStart=`, `Type=oneshot`, `Restart=`).
- systemd documentation, [systemd.exec](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html) (`User=` defaults to root for system services, `NoNewPrivileges=`).
- systemd documentation, [systemd.timer](https://www.freedesktop.org/software/systemd/man/latest/systemd.timer.html) (same-name service, `Unit=`, `OnCalendar=`, `AccuracySec=`, `RandomizedDelaySec=`, `Persistent=`).
- systemd documentation, [systemd.time](https://www.freedesktop.org/software/systemd/man/latest/systemd.time.html) (`daily` is `*-*-* 00:00:00`, `weekly` is Monday 00:00:00; a time with no date means today), accessed November 12, 2026.
- systemd documentation, [journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) (`-u`, `-b`, `--since`, `-p`, `-n`, `-f`, who can read all logs).
- systemd documentation, [systemd.unit](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html) (unit search path and which folder wins, drop-ins, `.wants` folders, conditions that skip a unit, `ConditionVirtualization=`), accessed November 12, 2026.
- systemd documentation, [systemctl](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html) (`status`, `is-enabled` states, `is-active`, `cat`, `show`, `list-timers`, `list-unit-files`, `enable` doesn't start a unit, `edit`, `daemon-reload`), accessed November 12, 2026.
- systemd documentation, [systemd-analyze](https://www.freedesktop.org/software/systemd/man/latest/systemd-analyze.html) (`security` and its exposure level from 0 to 10) and [systemd-detect-virt](https://www.freedesktop.org/software/systemd/man/latest/systemd-detect-virt.html) (WSL is categorized as a container), accessed November 12, 2026.
- util-linux source, [fstrim.timer](https://raw.githubusercontent.com/util-linux/util-linux/master/sys-utils/fstrim.timer) (`ConditionVirtualization=!container`), accessed November 12, 2026.
- Debian manual, [cron(8)](https://manpages.debian.org/bookworm/cron/cron.8.en.html) (`/etc/crontab`, `/etc/cron.d/`, the `/etc/cron.daily/` family, `/var/spool/cron/crontabs`) and Ubuntu manual, [crontab(5)](https://manpages.ubuntu.com/manpages/noble/en/man5/crontab.5.html) (the five time fields and the user field), accessed November 12, 2026.
- MITRE ATT&CK, [Systemd Timers (T1053.006)](https://attack.mitre.org/techniques/T1053/006/) and [Systemd Service (T1543.002)](https://attack.mitre.org/techniques/T1543/002/), with their detection strategies DET0231 and DET0253 (ATT&CK v20.1), accessed November 12, 2026.

---

Previous: [Software and package trust](03-03_linux-packages.md) (Lesson 3.3)

[Module 3 overview](00_Module_overview.md)

Next: [Linux logging and auditing](03-05_linux-logging.md) (Lesson 3.5)

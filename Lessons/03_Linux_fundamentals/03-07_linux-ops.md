# Lesson 3.7: Shell environment, scheduling and archives

Module 3: Linux fundamentals · about 95 minutes · status: reviewed · facts checked 2026-12-02

## Why this matters

Northstar Research's portal server misbehaves every night at 02:10. Nothing in the service's own log explains it. Joe Doe (`jdoe`), the on-call administrator, finds three things in an hour: a one-character edit someone made to the portal's config file with a quick `sed` command, with no copy of the old file; a personal crontab under a contractor's account that runs a script every few minutes; and, in that contractor's home folder, a tool "installed from GitHub" by cloning whatever the project's main branch held that day.

None of this is exotic. It's the everyday Linux toolkit: editing text from the command line, the shell's environment and startup files, scheduled jobs, archives, and software that arrives as source code instead of a package. Administrators use all of it daily, and attackers use the same tools because they're already installed and look normal. A defender who knows exactly how each one behaves can read what happened from what it left behind.

## Before you start

This lesson builds on:

- [The shell and the filesystem](03-01_linux-shell.md) (Lesson 3.1): paths, `grep`, pipes, redirection and exit status.
- [The kernel boundary](../02_How_computers_work/02-04_kernel-and-syscalls.md) (Lesson 2.4): what an environment variable is, how PATH is searched, and PATH hijacking.
- [Processes and services](03-04_linux-services.md) (Lesson 3.4): the crontab line format, where cron reads its schedules, and systemd timers.

Run every command in your WSL2 Ubuntu terminal from Module 1 or in your Ubuntu lab guest, as your ordinary account. Nothing here needs `sudo` except installing two packages once:

**Linux**
```
# Install at and bzip2
sudo apt install at bzip2
```

`at` adds the one-off job scheduler and its service, `atd`. `bzip2` adds one of the three compressors. `zip`, `unzip`, `xz`, `cron` and `git` are already on a standard Ubuntu 24.04 install; if `git` is missing, add it to the same line. The outputs below were captured in WSL2 Ubuntu 24.04 on December 2, 2026. Your folder paths, dates and times will differ.

**If you have not read one of these, this is enough to start:**

- [The kernel boundary](../02_How_computers_work/02-04_kernel-and-syscalls.md) (Lesson 2.4): An environment variable is a name and value, such as `HOME=/home/analyst`, that a program gets from the program that started it. PATH lists the folders the shell searches, in order, for a command. The first match runs.

## What you'll be able to do

- Read and change text files from the command line with `nl`, `less` and `sed`, keeping a backup of anything you edit in place.
- Explain which startup files Bash reads for login, interactive and script shells, and where persistence hides in them.
- Schedule, list and remove jobs with `crontab` and `at`, and find the trace each run leaves.
- Create, list, check and safely extract `tar` and `zip` archives compressed with gzip, bzip2 or xz.
- Install a tool from a git repository pinned to a reviewed commit, and explain why a tag alone is not a pin.

## Text tools and the shell environment

### The problem

Most Linux configuration is plain text, and much of it gets changed from a terminal, often over SSH where there's no graphical editor. You need to read a long file comfortably, point at an exact line, and make a change you can repeat and undo. You also need to know what a program inherits from the shell that starts it, because that's where a lot of surprising behavior, and some persistence, comes from.

### Reading: nl and less

`nl` prints a file with line numbers. Its manual gives three numbering styles: `a` numbers all lines, `t` numbers only non-empty lines, and `n` numbers none. The default for the body of a file is `t`, so blank lines get no number. That surprises people: `nl` and `grep -n` can disagree about which line is line 7. Use `nl -b a` when you'll quote a line number to someone else.

`less` is a pager: it shows a file one screen at a time and never changes it. The keys you'll use, from its manual:

- Space and `b` move a screen forward and back; `g` goes to the start and `G` to the end.
- `/pattern` searches forward for a regular expression and `?pattern` searches backward; `n` repeats the search.
- `q` quits.
- `-N` on the command line shows line numbers, and `-S` stops long lines from wrapping, which helps with wide log lines.

`less` is interactive, so this lesson doesn't capture its output. Try it on any file you can read, for example `less -N /etc/passwd`.

### Editing: sed

**sed**, the stream editor, reads text line by line, applies commands to each line and prints the result. Three forms cover most real use:

- `sed 's/old/new/' file` replaces the first match of `old` on each line with `new`. Add `g` after the last slash to replace every match on the line.
- `sed -n '/start/,/end/p' file` prints only a range of lines. `-n` turns off sed's automatic printing, and `p` prints the lines the range selects.
- `sed -i.bak 's/old/new/' file` edits the file in place and keeps the original as `file.bak`. The suffix is optional, which is the trap: `sed -i` without one changes the file and keeps nothing.

The patterns are regular expressions, so characters such as `.`, `[` and `*` have special meanings. `\[` matches a literal `[`.

### Worked example: checking and changing the portal's config

Start with a small config file shaped like the one in the story. The blank lines matter:

**Linux**

```bash
# Make the lesson folder and, if that worked, move into it
mkdir -p ~/linux-ops && cd ~/linux-ops
# Write a small portal config file, exactly as typed (the quotes around EOF stop the shell from changing it)
cat > portal.conf <<'EOF'
[web]
listen = 127.0.0.1:8080
debug = true

[db]
host = db01.northstar.lab
user = portal

[log]
level = info
EOF
# Number the lines; by default nl leaves blank lines unnumbered
nl portal.conf
```

Real output:

```text
     1	[web]
     2	listen = 127.0.0.1:8080
     3	debug = true
       
     4	[db]
     5	host = db01.northstar.lab
     6	user = portal
       
     7	[log]
     8	level = info
```

The `[db]` heading is the fifth line of the file, but `nl` calls it 4 because it skipped the blank line. Now number every line, print just the `[db]` section, and preview a change without making it:

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-ops
# Number every line (-b a) and keep lines 5 to 7 with sed's print command
nl -b a portal.conf | sed -n '5,7p'
# Print only the lines from [db] to the next empty line (^$ matches an empty line)
sed -n '/^\[db\]/,/^$/p' portal.conf
# Preview a substitution: sed prints the changed text and diff compares it with the file (- means its input)
sed 's/^debug = true/debug = false/' portal.conf | diff portal.conf -
# diff's exit status: 1 means "the two differ"
echo "diff exit status: $?"
```

Real output:

```text
     5	[db]
     6	host = db01.northstar.lab
     7	user = portal
[db]
host = db01.northstar.lab
user = portal

3c3
< debug = true
---
> debug = false
diff exit status: 1
```

`diff` printed the one line that would change: `<` is the old line and `>` the new one. The preview touched nothing. Now make the change for real and keep a backup:

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-ops
# Edit the file in place (-i), keeping the original as portal.conf.bak
sed -i.bak 's/^debug = true/debug = false/' portal.conf
# List the file and its backup
ls portal.conf*
# Print the debug line from each file, with the file name in front (-H)
grep -H '^debug' portal.conf portal.conf.bak
```

Real output:

```text
portal.conf
portal.conf.bak
portal.conf:debug = false
portal.conf.bak:debug = true
```

If the change is wrong, `mv portal.conf.bak portal.conf` undoes it. Joe had no `.bak` file, which is why the night went the way it did.

### The environment and startup files

[The kernel boundary](../02_How_computers_work/02-04_kernel-and-syscalls.md) (Lesson 2.4) explained environment variables and how PATH is searched. Two more facts from the Bash manual explain most environment surprises.

First, a variable you set in the shell stays in that shell until you **export** it. `export` marks a name so that every program the shell starts afterward gets a copy. A child gets a *copy*: when the child changes it, the parent never sees the change.

Second, Bash runs **startup files** before it shows you a prompt, and which ones depends on how it was started. The Bash manual, under INVOCATION, says:

- A **login shell** (one you get by logging in on a console or over SSH, or with `bash -l`) reads `/etc/profile`, then the first one that exists of `~/.bash_profile`, `~/.bash_login` and `~/.profile`. Only the first: if `~/.bash_profile` exists, `~/.profile` is ignored.
- An **interactive shell** that isn't a login shell, such as a new terminal tab, reads `/etc/bash.bashrc` and `~/.bashrc`.
- A shell running a script reads neither. It reads the file named in `BASH_ENV`, if that variable is set.

On Ubuntu, `/etc/profile` also runs every `*.sh` file in `/etc/profile.d/`, and the default `~/.profile` runs `~/.bashrc`, so in practice a login shell reads both. Ubuntu's `/etc/bash.bashrc` and `~/.bashrc` also set **PS1**, the variable holding the prompt string. Escapes in it are filled in each time the prompt is drawn: `\u` the user name, `\h` the host name, `\w` the working directory, and `\$` a `$`, or `#` for root.

Here are both facts in action. To leave your real startup files alone, the startup-file test points a child shell's HOME at a demo folder:

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-ops
# Set a shell variable; it is not exported yet
REPORT=q4
# Start a child bash and ask it for REPORT (the brackets show an empty value)
bash -c 'echo "child sees: [$REPORT]"'
# Export it, so programs started from now on get a copy
export REPORT
# Ask a new child bash for REPORT again
bash -c 'echo "child sees: [$REPORT]"'
# A change made in a child dies with the child
bash -c 'REPORT=changed'; echo "parent still has: $REPORT"
# Start bash with an empty environment (env -i): with no PATH given, it falls back to its built-in default
env -i /usr/bin/bash -c 'echo "default PATH: $PATH"'
```

Real output:

```text
child sees: []
child sees: [q4]
parent still has: q4
default PATH: /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
```

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-ops
# Make a demo home with a marker line in each personal startup file
mkdir -p demo-home && echo 'echo "read .profile"' > demo-home/.profile && echo 'echo "read .bashrc"' > demo-home/.bashrc
# A login shell (-l) running one command, with HOME pointed at the demo home
HOME="$PWD/demo-home" bash -l -c 'echo "login shell done"'
# An interactive shell (-i); 2>/dev/null hides its warning that there is no terminal to control
HOME="$PWD/demo-home" bash -i -c 'echo "interactive shell done"' 2>/dev/null
# A script-style shell reads neither file
HOME="$PWD/demo-home" bash -c 'echo "script shell done"'
# The prompt string an interactive shell ends up with, before Bash fills in the escapes
HOME="$PWD/demo-home" bash -i -c 'echo "PS1 is: $PS1"' 2>/dev/null
# The system-wide snippets every login shell runs
ls /etc/profile.d/
```

Real output:

```text
read .profile
login shell done
To run a command as administrator (user "root"), use "sudo <command>".
See "man sudo_root" for details.

read .bashrc
interactive shell done
script shell done
To run a command as administrator (user "root"), use "sudo <command>".
See "man sudo_root" for details.

read .bashrc
PS1 is: ${debian_chroot:+($debian_chroot)}\u@\h:\w\$ 
01-locale-fix.sh
Z97-byobu.sh
Z99-cloud-locale-test.sh
Z99-cloudinit-warnings.sh
apps-bin-path.sh
bash_completion.sh
debuginfod.csh
debuginfod.sh
gawk.csh
gawk.sh
update-motd.sh
```

Each shell read exactly what the manual says. The two lines about `sudo` before each `read .bashrc` come from Ubuntu's `/etc/bash.bashrc`, which an interactive shell runs before `~/.bashrc`; it prints that hint until you've used `sudo` once from that home. The demo `.bashrc` didn't set PS1, so the prompt string also came from `/etc/bash.bashrc`.

For a defender, every startup file is a place where one added line runs each time someone opens a shell. MITRE ATT&CK lists this as **Unix shell configuration modification** (T1546.004): `/etc/profile` and `/etc/profile.d/` for every user, and `~/.bash_profile`, `~/.profile` and `~/.bashrc` for one. Its detection advice is to flag changes to these files followed by unexpected programs or network connections when a shell starts. [Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5) checks for exactly that with a saved list of hashes.

### Check your understanding

1. A colleague runs `sed -i 's/8080/8443/' portal.conf` and the portal breaks. What would have made the change easy to undo, and why?
2. You set `TOKEN=abc` in your shell and run a Python script that reads `TOKEN`. It finds nothing. Why, and what's the fix?
3. A user has both `~/.bash_profile` and `~/.profile`. An attacker adds a line to `~/.profile`. Does it run when that user logs in over SSH?

## Scheduling jobs with cron and at

### The problem

[Processes and services](03-04_linux-services.md) (Lesson 3.4) showed what a crontab line means and where cron looks for schedules. Reading the format is half the job. The other half is knowing what actually happens when a job runs, because a job runs without you, without your terminal, and without most of your environment, and the trace it leaves is somewhere other than your screen.

### Personal crontabs in practice

Each user manages a personal **crontab** with the `crontab` command: `crontab -l` lists it, `crontab -e` edits it in an editor, `crontab FILE` replaces it with the contents of a file, and `crontab -r` removes it. The cron manual says the files live in `/var/spool/cron/crontabs/` and should only be changed through the `crontab` command, never edited directly.

The crontab manual adds the details that break real jobs:

- **A different environment.** A job doesn't run your startup files. cron runs the line with `sh`, not Bash (the manual says `/usr/bin/sh`; on Ubuntu `/bin` is a link to `/usr/bin`, so `/bin/sh` is the same file), and sets HOME and LOGNAME from the account database. On Ubuntu, cron's login settings in `/etc/pam.d/cron` load `/etc/environment`, so PATH is the system default from that file. Anything your `.profile` or `.bashrc` adds, such as `~/.local/bin`, is missing, so a command that works in your terminal can fail in cron with "not found". Use full paths, or set PATH at the top of the crontab.
- **`%` is special.** In the command part of a line, an unescaped `%` becomes a newline, and everything after the first `%` is sent to the command as input. `date +%F` in a crontab must be written `date +\%F`.
- **Output goes to mail.** Anything a job prints is mailed to the crontab's owner, or to the address in a `MAILTO=` line, which needs a working mail system on the machine. Redirect output to a file, so it ends up somewhere you'll actually look.
- **Shortcuts.** `@reboot` runs once when the cron service starts, and `@daily`, `@hourly`, `@weekly` and others replace the five time fields.

Who may use `crontab` is set by `/etc/cron.allow` and `/etc/cron.deny`: if the allow file exists you must be listed in it; otherwise you must not be listed in the deny file. On the Ubuntu 24.04 install used for this lesson neither exists, so every account may use it.

![How a cron job runs: you edit the crontab with crontab -e, the file sits in the cron spool, and at the set time cron runs the line with sh and a short environment, sending output to mail or a redirect and leaving a CMD line in the journal](assets/03-07-cron-job.svg)

### Worked example: a job you can watch run

This crontab line runs every minute. It appends the time to a log, and saves the environment the job ran with so you can compare it with your shell's:

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-ops
# Check you have no personal crontab yet (2>&1 shows its message in the output)
crontab -l 2>&1
# Write a one-line crontab; the shell fills in this folder's full path ($PWD) and the \% stays as written
cat > my.cron <<EOF
* * * * * date '+\%F \%T' >> $PWD/cron.log; env | sort > $PWD/cron-env.txt
EOF
# Print the line exactly as it will be installed
cat my.cron
# Install the file as your crontab and, if that worked, list it
crontab my.cron && crontab -l
```

Real output:

```text
no crontab for learner
* * * * * date '+\%F \%T' >> /home/learner/linux-ops/cron.log; env | sort > /home/learner/linux-ops/cron-env.txt
* * * * * date '+\%F \%T' >> /home/learner/linux-ops/cron.log; env | sort > /home/learner/linux-ops/cron-env.txt
```

cron checks the schedules once a minute, so the first run comes within 60 seconds. The next block waits for it, then reads three traces: the job's own output, its environment, and cron's record in the journal:

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-ops
# Wait until the job has written its log (checks once a second, gives up after 70 seconds)
for i in $(seq 70); do [ -s cron.log ] && break; sleep 1; done
# Show the time the job wrote
cat cron.log
# Show the PATH, SHELL and HOME the job ran with
grep -E '^(PATH|SHELL|HOME)=' cron-env.txt
# Find cron's record of the run: messages tagged CRON in the last 3 minutes, message text only (-o cat)
journalctl -t CRON --since '-3 min' --no-pager -o cat | grep -F "$PWD" | tail -n 1
# Remove your crontab (-r), then list again: no crontab, so crontab -l fails
crontab -r; crontab -l 2>&1; echo "crontab -l exit status: $?"
```

Real output:

```text
2026-12-21 13:08:01
HOME=/home/learner
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin
SHELL=/bin/sh
(learner) CMD (date '+%F %T' >> /home/learner/linux-ops/cron.log; env | sort > /home/learner/linux-ops/cron-env.txt)
no crontab for learner
crontab -l exit status: 1
```

The PATH is the one in `/etc/environment` and SHELL is `/bin/sh`. Compare them with your own `echo "$PATH"`: in WSL2 your shell's PATH also carries the Windows folders, and cron's doesn't. The journal line names the account in brackets and the exact command, with `\%` already turned back into `%`; that line is what a defender searches for. Reading other services' journal entries needs membership in the `adm` or `systemd-journal` group ([Linux logging and auditing](03-05_linux-logging.md) (Lesson 3.5)); `id` shows your groups.

### One-off jobs with at

**at** runs a command once, at a time you give it: `now + 5 minutes`, `16:00`, `tomorrow`. It reads the commands from its input, so you usually pipe them in. `atq` lists your waiting jobs and `atrm` removes one by its number. The `atd` service runs the jobs, and they wait in `/var/spool/cron/atjobs/`, which only root can read. Access works like cron's, through `/etc/at.allow` and `/etc/at.deny`.

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-ops
# Queue a one-off job for the next minute (at prints its messages on stderr, so 2>&1 shows them)
echo "date '+%F %T' > $PWD/at.out" | at now + 1 minute 2>&1
# Queue a second job two hours ahead, hiding at's messages this time
echo "touch $PWD/never" | at now + 2 hours 2>/dev/null
# List the waiting jobs: number, start time, queue letter and owner
atq | sort -n
# Remove the later job: the highest job number
atrm "$(atq | sort -n | tail -n 1 | cut -f1)"
# Wait for the first job (at most 70 seconds), then show what it wrote
for i in $(seq 70); do [ -s at.out ] && break; sleep 1; done; cat at.out
# The queue is empty again: atq prints nothing
atq; echo "atq printed $(atq | wc -l) lines"
```

Real output:

```text
warning: commands will be executed using /bin/sh
job 4 at Wed Dec  2 17:03:00 2026
4	Wed Dec  2 17:03:00 2026 a learner
5	Wed Dec  2 19:02:00 2026 a learner
2026-12-02 17:03:00
atq printed 0 lines
```

### What scheduled jobs leave behind

MITRE ATT&CK lists both schedulers under **Scheduled Task/Job**: cron is T1053.003 and at is T1053.002, used for persistence and for running code as another account. Its advice for cron is to watch for crontab changes, especially by unexpected accounts, and to review cron's records; for at, to restrict it with `at.allow` and to watch for job files appearing in the spool. For a quick check on one machine:

- `sudo ls /var/spool/cron/crontabs/` lists every account that has a personal crontab, and `sudo crontab -l -u NAME` prints one.
- `/etc/crontab`, `/etc/cron.d/` and the `/etc/cron.*` folders hold the system schedules ([Processes and services](03-04_linux-services.md) (Lesson 3.4)), and `systemctl list-timers` lists the systemd ones.
- `sudo atq` lists every user's waiting `at` jobs, and `sudo at -c NUMBER` prints a job's full script, including the environment it saved.
- `journalctl -t CRON` shows each run as a `CMD` line with the account name, as above.

### Check your understanding

4. You installed `logcount` into `~/.local/bin`, and your `.profile` adds that folder to PATH. It runs from your terminal but fails in cron with `logcount: not found`. Why, and what are two ways to fix it?
5. A crontab line runs `date +%Y%m%d > /tmp/stamp`. The file is created but empty, and cron mails an error. What went wrong?
6. Why does an `at` job queued by an attacker not show up in `crontab -l`, and where would you look instead?

## Archives, compression and installing from git

### The problem

Logs are rotated and compressed, evidence is collected into archives, software arrives as tarballs, and attackers stage stolen data in archives before sending it out. You need to make archives, read what's inside one without trusting it, and check that the file you have is the one you meant to get. The same care applies to software you install from a git repository instead of a package: [Software and package trust](03-03_linux-packages.md) (Lesson 3.3) showed how apt checks signatures for you, and with git, nobody does that for you unless you do it yourself.

### Archiving and compressing are two jobs

**tar** (tape archiver) packs many files and folders into one file, keeping names, permissions, owners and times. It doesn't compress. A compressor squeezes one stream of bytes. The usual pairing is a tar file run through a compressor, and `tar` can call the compressor itself:

| Compressor | tar option | Extension | Notes |
|---|---|---|---|
| gzip | `-z` | `.tar.gz` or `.tgz` | Fast; the most common |
| bzip2 | `-j` | `.tar.bz2` | Slower, often smaller than gzip |
| xz | `-J` | `.tar.xz` | Slowest to pack, usually smallest |

The main `tar` actions are `-c` create, `-t` list and `-x` extract, with `-f` naming the archive file and `-v` for details. Run on their own, `gzip`, `bzip2` and `xz` replace a file with a compressed copy and delete the original, as their manuals say; `-k` keeps the original, and `gzip -l` and `xz -l` describe a compressed file without unpacking it. `zip` is different: it archives and compresses in one format that Windows opens natively, and `unzip -l` lists one. Its manual calls zip's standard encryption relatively weak and points to strong encryption instead, so a zip password is not a way to protect data.

### Worked example: packing a week of logs

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-ops
# Make three log files of 20,000 repetitive lines each, the way real access logs look
mkdir -p logs && for d in 01 02 03; do seq -f "2026-12-$d portal GET /reports/%g 200" 1 20000 > logs/portal-$d.log; done
# Pack the folder three ways: create (-c) a file (-f) through gzip (-z), bzip2 (-j) and xz (-J)
tar -czf logs.tar.gz logs && tar -cjf logs.tar.bz2 logs && tar -cJf logs.tar.xz logs
# Also make a zip of the folder (-r for everything under it, -q for quiet)
zip -qr logs.zip logs
# Size of the folder's files in bytes (du -sb), then the size and name of each archive
du -sb logs; ls -l logs.tar.* logs.zip | awk '{print $5, $9}'
```

Real output:

```text
2426682	logs
76224 logs.tar.bz2
153810 logs.tar.gz
17264 logs.tar.xz
153847 logs.zip
```

Repetitive text compresses very well, so all four are a small fraction of the original, and xz won. Before you extract any archive, list it, and check it against a checksum you got separately:

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-ops
# List what is inside (-t) with details (-v), without extracting anything
tar -tvzf logs.tar.gz
# The same for the zip
unzip -l logs.zip
# Record the archive's SHA-256 checksum in a file, then check the archive against it (-c)
sha256sum logs.tar.xz > logs.tar.xz.sha256 && sha256sum -c logs.tar.xz.sha256
# Extract into a separate folder (-C) so nothing in this folder can be overwritten
mkdir -p restore && tar -xJf logs.tar.xz -C restore && ls restore/logs
```

Real output:

```text
drwxr-xr-x learner/learner   0 2026-12-02 17:03 logs/
-rw-r--r-- learner/learner 808894 2026-12-02 17:03 logs/portal-03.log
-rw-r--r-- learner/learner 808894 2026-12-02 17:03 logs/portal-02.log
-rw-r--r-- learner/learner 808894 2026-12-02 17:03 logs/portal-01.log
Archive:  logs.zip
  Length      Date    Time    Name
---------  ---------- -----   ----
        0  2026-12-02 17:03   logs/
   808894  2026-12-02 17:03   logs/portal-03.log
   808894  2026-12-02 17:03   logs/portal-02.log
   808894  2026-12-02 17:03   logs/portal-01.log
---------                     -------
  2426682                     4 files
logs.tar.xz: OK
portal-01.log
portal-02.log
portal-03.log
```

### Names inside an archive

An archive member's name is just a string the archive's creator chose. A name starting with `/`, or containing `../`, would put the file outside the folder you extract into, on top of something that matters, which is called path traversal ([Uploads, traversal and deserialization](../21_Web_and_API_security/21-06_file-handling-flaws.md) (Lesson 21.6) covers it in web applications). GNU `tar` defends against this by default. Its manual says it strips a leading `/` both when creating and when extracting, and when extracting it refuses members whose names contain `..`. The `-P` (`--absolute-names`) option turns all of that off. Watch what it does when creating an archive from both kinds of name:

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-ops
# Archive a file by its absolute path; tar warns (on stderr, shown by 2>&1) and stores it without the leading /
tar -cf abs.tar /etc/hostname 2>&1
# List the stored name
tar -tf abs.tar
# Archive a file by a path that climbs out of this folder with ..
tar -cf up.tar ../linux-ops/portal.conf 2>&1
# List the stored name
tar -tf up.tar
```

Real output:

```text
tar: Removing leading `/' from member names
etc/hostname
tar: Removing leading `../' from member names
linux-ops/portal.conf
```

Both warnings went to stderr and the stored names stayed inside the folder. Not every tool is as careful as GNU `tar`, and an archive made with `-P`, or by another program, can still carry such names. So list first, extract into an empty folder with `-C`, and don't extract archives from strangers as root: the `tar` manual says that for the superuser it restores the owners and permissions recorded in the archive by default, special bits such as setuid included ([Users, groups and permissions](03-02_linux-permissions.md) (Lesson 3.2)). An ordinary user's extracted files belong to that user.

### Installing from git

Some tools are published only as a git repository. You clone it and install from the source. A tag such as `v1.0` names a release, but a tag is only a pointer: anyone who can push to the repository can move it to another commit. A **commit hash** names exact content, so the safe habit is to review a version once, record its hash, and refuse to install anything that doesn't match. That's **pinning**.

The example makes a stand-in "upstream" project locally, so it works without a network and every reader gets the same hashes. The fixed names and dates make git produce the same commit hash on every machine:

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-ops
# Fixed author, committer and dates, so this commit gets the same hash on every machine
export GIT_AUTHOR_NAME=Northstar GIT_AUTHOR_EMAIL=dev@northstar.lab GIT_COMMITTER_NAME=Northstar GIT_COMMITTER_EMAIL=dev@northstar.lab GIT_AUTHOR_DATE=2026-12-01T09:00:00Z GIT_COMMITTER_DATE=2026-12-01T09:00:00Z
# Make the upstream project: an empty repository on branch main, then move into it
mkdir -p upstream && cd upstream && git init -q -b main
# Write a two-line script that counts the lines in a file, and make it executable
printf '#!/bin/sh\necho "logcount 1.0: $(wc -l < "$1") lines in $1"\n' > logcount && chmod 755 logcount
# Commit it quietly (-q) and tag that commit v1.0
git add logcount && git commit -q -m "logcount 1.0" && git tag v1.0
# Back in the lesson folder, clone the project at tag v1.0 (the -c setting hides git's long hint)
cd ~/linux-ops && git -c advice.detachedHead=false clone -q --branch v1.0 upstream src/logcount
# Print the full hash of the commit you got
git -C src/logcount rev-parse HEAD
# Print the short form of the hash with the commit message
git -C src/logcount log --oneline -1
```

Real output:

```text
e01c75bdcddf343382824c48a5561ce40015c69c
e01c75b logcount 1.0
```

Suppose you reviewed that script and recorded its hash. Now install it only if the hash matches, then see what a moved tag does:

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-ops
# The commit hash you recorded when you reviewed v1.0
PINNED=e01c75bdcddf343382824c48a5561ce40015c69c
# Install only if the clone's commit matches the pin
[ "$(git -C src/logcount rev-parse HEAD)" = "$PINNED" ] && echo "commit matches the pin"
# Install the script into your personal bin folder, mode 755
mkdir -p ~/.local/bin && install -m 755 src/logcount/logcount ~/.local/bin/logcount
# Run it through PATH (the folder is added for this one command) on one of the logs
PATH="$HOME/.local/bin:$PATH" logcount logs/portal-01.log
# Same fixed names and dates as before
export GIT_AUTHOR_NAME=Northstar GIT_AUTHOR_EMAIL=dev@northstar.lab GIT_COMMITTER_NAME=Northstar GIT_COMMITTER_EMAIL=dev@northstar.lab GIT_AUTHOR_DATE=2026-12-01T10:00:00Z GIT_COMMITTER_DATE=2026-12-01T10:00:00Z
# Upstream changes the script and moves the v1.0 tag (-f) to the new commit
cd upstream && echo 'echo "(changed)"' >> logcount && git commit -qam "change" && git tag -f v1.0 > /dev/null && cd ..
# A fresh clone of "v1.0" now gets a different commit, and the same check catches it
git -c advice.detachedHead=false clone -q --branch v1.0 upstream src/again
# Check the new clone against the same pin
[ "$(git -C src/again rev-parse HEAD)" = "$PINNED" ] && echo "matches the pin" || echo "DOES NOT MATCH the pin: stop and review"
```

Real output:

```text
commit matches the pin
logcount 1.0: 20000 lines in logs/portal-01.log
DOES NOT MATCH the pin: stop and review
```

The tag name was the same both times; only the hash showed that the content had changed. Real projects add more: many sign their tags or release files, and `git tag -v` checks a signed tag against the project's published key, the same idea as apt's signed repositories. Install into your own `~/.local/bin` rather than with `sudo` into `/usr/local/bin` unless every user needs the tool, so a bad version can't change the whole system.

### Check your understanding

7. Someone sends you `evidence.tar.gz`. Name the two things to do before extracting it, and why you'd extract with `-C` into a new folder.
8. A colleague says "we pinned the tool to tag v2.3, so we always get the reviewed version." What's wrong with that, and what should they record instead?
9. You compress a 40 MB log with `xz` and the original file disappears. Is the data lost, and how would you keep both next time?

## Common mistakes

**Running `sed -i` with no backup suffix.** The edit happens and the old file is gone. Use `sed -i.bak`, or preview with plain `sed ... | diff file -` first.

**Assuming a cron job sees your shell's environment.** cron gives a job a short PATH, `/usr/bin/sh` and HOME from the account database. Use full paths and redirect output to a file, or the job fails silently.

**Writing `%` unescaped in a crontab.** Everything after it becomes the command's input. Write `\%`.

**Extracting before listing.** List with `tar -tvf` or `unzip -l`, check the checksum, and extract into an empty folder with `-C`, never as root unless you must.

**Trusting a tag or a branch name.** Both can move. Record the commit hash you reviewed and check it before every install.

## Try it

This exercise takes about 40 minutes. Use your WSL2 terminal or your Ubuntu lab guest, as your ordinary account, after the worked examples (it uses their files in `~/linux-ops`). Keep a notes file open.

**Part 1: Read and change a file safely.**

Purpose: practice pointing at exact lines and previewing a change before making it.

Do:

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-ops
# Print lines 8 to 10 of the original config with every line numbered
nl -b a portal.conf.bak | sed -n '8,10p'
# Write a copy with the port changed from 8080 to 8443, then compare the two files
sed 's/127.0.0.1:8080/127.0.0.1:8443/' portal.conf > portal-8443.conf; diff portal.conf portal-8443.conf; echo "diff exit status: $?"
```

Expected: three numbered lines, then one changed line shown as a `<` and `>` pair, then `diff exit status: 1`. Record which line number holds `[log]`.

If it differs: if `portal.conf.bak` doesn't exist, you skipped the `sed -i.bak` step in the worked example; run it first.

**Part 2: Your real environment and startup files.**

Purpose: see what your own shells inherit and which personal startup files exist.

Do:

**Linux**

```bash
# Count your environment variables (one per line), then print two of them
printenv | wc -l; printenv HOME SHELL
# Count the folders in your PATH: tr turns each colon into a line break
echo "$PATH" | tr ':' '\n' | wc -l
# List which personal startup files exist in your home folder (-a shows dot files)
ls -a ~ | grep -E '^\.(profile|bashrc|bash_profile|bash_login|bash_logout)$'; echo "done"
```

Expected: a count, your home folder and `/bin/bash`, then the number of PATH folders, then the startup files you have and `done`. Using the rules in this lesson, write which of them a login shell over SSH would read, and in what order.

If it differs: if `SHELL` isn't `/bin/bash`, your account uses another shell, which has its own startup files; note which.

**Part 3: Schedule, list and cancel.**

Purpose: practice the full life of an at job, and look at the system's own schedules.

Do:

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-ops
# Queue a job for 30 minutes from now, hiding at's messages
echo "touch $PWD/later" | at now + 30 minutes 2>/dev/null
# List your jobs, then remove the one you just queued (the highest number) and list again
atq; atrm "$(atq | sort -n | tail -n 1 | cut -f1)"; atq; echo "removed"
# List the system schedule folders from Lesson 3.4
ls /etc/cron.d /etc/cron.daily
```

Expected: one job in the first `atq` listing and none after `atrm`, then the files in the two folders. Pick one file from `/etc/cron.daily`, read it with `less`, and write one line on what it does.

If it differs: `Can't open /var/run/atd.pid to signal atd. No atd running?` means the `atd` service isn't running. On your lab guest, `sudo systemctl start atd`; in WSL2, check that systemd is on ([Processes and services](03-04_linux-services.md) (Lesson 3.4)). `You do not have permission to use at.` means an `at.allow` or `at.deny` file excludes you.

**Part 4: Compress one file two ways.**

Purpose: compare compressors on one file and read a compressed file's details without unpacking it.

Do:

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-ops
# Compress copies of one log with gzip and xz, keeping the original (-k) each time
gzip -k logs/portal-02.log && xz -k logs/portal-02.log
# Describe both compressed files without unpacking them (-l)
gzip -l logs/portal-02.log.gz; xz -l logs/portal-02.log.xz
```

Expected: a `gzip -l` table and an `xz -l` table, each with the compressed and uncompressed sizes and a ratio. Record both ratios and which compressor won.

If it differs: `already exists` means you ran it before; delete the `.gz` and `.xz` copies and run it again.

**Part 5: Check a pin by hand.**

Purpose: tell a moved tag from the content you reviewed.

Do:

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-ops
# Show the commit each clone holds, and the commit the upstream tag points to now
git -C src/logcount rev-parse HEAD; git -C src/again rev-parse HEAD; git -C upstream rev-parse 'v1.0^{commit}'
# Show what changed between the reviewed commit and the new one
git -C upstream diff --stat "$(git -C src/logcount rev-parse HEAD)" v1.0
```

Expected: three hashes, of which the second and third match each other and not the first, then a one-file summary of the change. Write the line you'd put in a change record to approve or reject the new version.

If it differs: if `src/again` doesn't exist, run the second git block in the worked example first.

## Summary

- `nl` numbers non-empty lines by default; use `nl -b a` to match other tools, and `less` to page through files without changing them.
- `sed` edits text streams; preview with `sed ... | diff file -`, and edit in place only with a backup suffix: `sed -i.bak`.
- An exported variable is copied to child programs, and a child's change never reaches its parent.
- Bash login shells read `/etc/profile` and the first of `~/.bash_profile`, `~/.bash_login` and `~/.profile`; interactive shells read `/etc/bash.bashrc` and `~/.bashrc`; script shells read neither. Each is a persistence spot.
- cron jobs run with a short PATH, `/usr/bin/sh`, HOME from the account database and `%` as a special character, and leave a `CMD` line in the journal.
- `at` runs one-off jobs through `atd`; `atq` and `atrm` list and remove them, and every user's jobs wait in a root-only spool.
- tar archives, gzip, bzip2 and xz compress; list and checksum an archive before extracting it into an empty folder.
- A git tag can move; pin installs to a reviewed commit hash.

### Key terms

- **sed:** The stream editor, which applies editing commands to text line by line.
- **Export:** Marking a shell variable so that programs started afterward get a copy of it.
- **Startup files:** Files a shell reads and runs as it starts, such as `/etc/profile` and `~/.bashrc`.
- **Login shell:** A shell started by logging in, or with `bash -l`, which reads the profile files.
- **Interactive shell:** A shell that takes commands from a person at a terminal. It reads the bashrc files.
- **PS1:** The shell variable holding the primary prompt string.
- **Unix shell configuration modification:** MITRE ATT&CK T1546.004, persistence by adding commands to shell startup files.
- **Crontab:** A user's or the system's file of cron schedules, managed with the `crontab` command.
- **at:** A command that runs a job once at a given time, through the `atd` service.
- **Scheduled Task/Job:** MITRE ATT&CK T1053, using schedulers such as cron (T1053.003) and at (T1053.002) to run code later or repeatedly.
- **tar:** The tool that packs files and folders into one archive file, optionally through a compressor.
- **Commit hash:** The identifier git computes from a commit's content and history; it changes if anything in it changes.
- **Pinning:** Recording the exact version you reviewed, such as a commit hash, and refusing anything else.

## Check your answers

1. **A backup: `sed -i.bak`.** It keeps the original as `portal.conf.bak`, so `mv portal.conf.bak portal.conf` undoes the change. Plain `sed -i` keeps nothing. Previewing with `sed ... | diff portal.conf -` first would have shown the change before it happened.
2. **The variable wasn't exported.** A shell variable stays in the shell; only exported variables are copied to programs it starts. Run `export TOKEN` (or `export TOKEN=abc`) and start the script again.
3. **No.** An SSH login starts a login shell, which reads only the first of `~/.bash_profile`, `~/.bash_login` and `~/.profile` that exists. `~/.bash_profile` exists, so `~/.profile` is skipped, unless `~/.bash_profile` itself runs it. Check both files anyway.
4. **cron doesn't run your startup files.** Its PATH comes from `/etc/environment`, which doesn't include `~/.local/bin`. Use the full path (`/home/you/.local/bin/logcount`) in the crontab line, or set a `PATH=` line at the top of the crontab that includes the folder.
5. **The unescaped `%`.** cron turned it into a newline and sent the rest as input, so the command became `date +` and failed. Write `date +\%Y\%m\%d`.
6. **Because `at` jobs aren't in crontabs.** They wait in `/var/spool/cron/atjobs/`, run by `atd`. As root, `atq` lists every user's jobs and `at -c NUMBER` prints a job's script.
7. **List it (`tar -tvzf`) and check its checksum against one you got separately.** Extracting into a new folder with `-C` means a hostile or careless name can't overwrite anything you have, and you can inspect everything before moving it.
8. **A tag can be moved to another commit.** The name `v2.3` stays the same while the content changes. Record the reviewed commit hash and check it before installing.
9. **No, it's in `file.xz`.** `xz`, like `gzip`, replaces the file with a compressed copy; `xz -d` or `unxz` brings it back. Use `-k` to keep the original.

**Try it answers.**

1. Lines 8 to 10 are the empty line, `[log]` on line 9 and `level = info` on line 10. `diff` prints `2c2`, meaning line 2 changed, with the 8080 line after `<` and the 8443 line after `>`, then `diff exit status: 1` because the files differ.
2. Answers vary. A typical Ubuntu account has `.bash_logout`, `.bashrc` and `.profile`, copied from `/etc/skel` when it was created, and no `.bash_profile`. A login shell over SSH reads `/etc/profile` (which runs `/etc/profile.d/*.sh`), then `~/.profile`, which on Ubuntu runs `~/.bashrc`. If you also have a `~/.bash_profile`, it is read instead of `~/.profile`.
3. The first `atq` shows one job, with its number, the time 30 minutes ahead, queue `a` and your account name; after `atrm` the second `atq` prints nothing and `removed` follows. On the Ubuntu 24.04 install used here, `/etc/cron.d` held `e2scrub_all`, and `/etc/cron.daily` held `apport`, `apt-compat`, `dpkg`, `logrotate` and `man-db`, plus `apache2` once Apache was installed. `logrotate`, for example, rotates and compresses log files once a day.
4. In the run for this lesson, gzip made the 808,894-byte log 51,097 bytes, which it reports as a 93.7% saving, and xz made it 8,440 bytes, which it reports as a ratio of 0.010 (compressed size divided by original). xz won by a wide margin on this repetitive text. Note that the two tools describe the same idea in opposite ways: gzip's column is the space saved, xz's is the size left.
5. `src/logcount` holds `e01c75bdcddf343382824c48a5561ce40015c69c`, the reviewed commit. `src/again` and the tag now point to `ab29bed1f6adf8462f44ce940c9560249aadfda6`. The diff summary shows one file, `logcount`, with one line added. A good change-record line: "logcount v1.0 tag moved from e01c75b to ab29bed (one line added to the script); not approved until the change is reviewed; installs stay pinned to e01c75b."

## Sources and further reading

Sources and facts checked as of December 2, 2026. Versions, defaults and dates change; recheck anything time-sensitive before relying on it.

- GNU Bash manual page, bash(1), version 5.2 on Ubuntu 24.04: INVOCATION (login, interactive and non-interactive startup files, BASH_ENV), PS1, PATH and `export`.
- Ubuntu 24.04 manual pages: [sed(1)](https://manpages.ubuntu.com/manpages/noble/man1/sed.1.html), [nl(1)](https://manpages.ubuntu.com/manpages/noble/man1/nl.1.html), [less(1)](https://manpages.ubuntu.com/manpages/noble/man1/less.1.html), [env(1)](https://manpages.ubuntu.com/manpages/noble/man1/env.1.html).
- Ubuntu 24.04 manual pages: [crontab(1)](https://manpages.ubuntu.com/manpages/noble/man1/crontab.1.html), [crontab(5)](https://manpages.ubuntu.com/manpages/noble/man5/crontab.5.html), [cron(8)](https://manpages.ubuntu.com/manpages/noble/man8/cron.8.html) and [at(1)](https://manpages.ubuntu.com/manpages/noble/man1/at.1.html).
- Ubuntu 24.04 manual pages: [tar(1)](https://manpages.ubuntu.com/manpages/noble/man1/tar.1.html), [gzip(1)](https://manpages.ubuntu.com/manpages/noble/man1/gzip.1.html), [bzip2(1)](https://manpages.ubuntu.com/manpages/noble/man1/bzip2.1.html), [xz(1)](https://manpages.ubuntu.com/manpages/noble/man1/xz.1.html), [zip(1)](https://manpages.ubuntu.com/manpages/noble/man1/zip.1.html), [unzip(1)](https://manpages.ubuntu.com/manpages/noble/man1/unzip.1.html), [sha256sum(1)](https://manpages.ubuntu.com/manpages/noble/man1/sha256sum.1.html).
- Git manual pages, [git-clone](https://git-scm.com/docs/git-clone) (`--branch` with a tag) and [git-tag](https://git-scm.com/docs/git-tag) (`-f` to move a tag, `-v` to verify a signed one).
- MITRE ATT&CK, [Scheduled Task/Job: Cron, T1053.003](https://attack.mitre.org/techniques/T1053/003/) and [Scheduled Task/Job: At, T1053.002](https://attack.mitre.org/techniques/T1053/002/), both version of October 24, 2025, accessed December 2, 2026.
- MITRE ATT&CK, [Event Triggered Execution: Unix Shell Configuration Modification, T1546.004](https://attack.mitre.org/techniques/T1546/004/), version of May 12, 2026, accessed December 2, 2026.
- Further reading: the GNU tar manual's [security chapter](https://www.gnu.org/software/tar/manual/html_node/Security.html), on member names and extracting archives you don't trust.

---

Previous: [Hardening Linux](03-06_linux-hardening.md) (Lesson 3.6)

[Module 3 overview](00_Module_overview.md)

Next: [Storage, kernel, network and services](03-08_linux-system.md) (Lesson 3.8)

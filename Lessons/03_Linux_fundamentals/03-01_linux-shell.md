# Lesson 3.1: The shell and the filesystem

Module 3: Linux fundamentals · about 135 minutes · status: reviewed · facts checked 2026-12-17

## Why this matters

At 11:40 on a Tuesday, Northstar's monitoring tool flags the research portal: a burst of failed logins. The analyst on shift has a Linux server, a log file with thousands of lines and no graphical tools. Within two minutes she has the answer: five failures, three from one outside address, one aimed at the `root` account. She got there by typing four short commands.

Most of the systems security people defend run Linux: web servers, cloud machines, firewalls, network appliances. Most of the evidence on those systems is plain text: log files, configuration files, lists of users. The tool for reading that evidence is the **shell**, a program that reads the commands you type and runs them. Attackers use it too. Once someone gets into a Linux server, the shell is usually the first thing they reach for, and the commands they type are often what a defender later finds in the logs.

This lesson teaches the shell as a defender uses it: finding your way around the filesystem, reading and searching files, and chaining commands together to answer questions quickly. Every Linux lab in this course builds on it.

## Before you start

This lesson builds on [Files and filesystems](../02_How_computers_work/02-05_filesystems.md) (Lesson 2.5): a file is a name pointing to an inode that holds its metadata, and separate filesystems are mounted into one tree starting at `/`. You won't need to know more about inodes or mounts than that.

You need a Linux command line: your WSL2 Ubuntu terminal from Module 1 (the platform Modules 1 and 2 use), the Ubuntu guest from your lab, or a browser lab such as Killercoda. All commands below are safe to run; they only read files or work in a folder you create. The outputs were captured in WSL2 Ubuntu 24.04. Home-folder paths in them are shown as `/home/analyst`; yours show your own user name. The two `pipefail` outputs and every Try it command were run there on November 12, 2026.

## What you'll be able to do

- Move around the Linux filesystem with `pwd`, `cd` and `ls`, using absolute and relative paths.
- Name what the main top-level directories hold and where to look first for configuration and logs.
- Read and search files with `head`, `tail`, `less`, `grep` and `find`.
- Build a pipeline that counts or ranks entries in a log file.
- Use quoting and exit status correctly, and explain why getting them wrong causes security bugs.

## Navigating the filesystem

### The problem

On a Linux server there's no desktop and no file browser. You need to know where you are, what's around you and how to get somewhere else, using only text. You also need to know where things *usually* live, because during an investigation you won't have time to search the whole disk.

### The shell and the prompt

When you open a terminal, the shell shows a **prompt**, a short line ending in `$` that means it's waiting for a command. On Ubuntu the default shell is Bash. You type a command, press Enter, and the shell runs it and prints the result. A command is a program name followed by **arguments**: extra words that tell the program what to work on. Arguments that start with a dash, such as `-n 3`, are usually called options.

In this course's examples, a command block shows what to type, and the text block under it shows what the command printed. Lines in a command block that start with `#` are comments: they say what the next command does, and the shell ignores them.

### Paths: absolute and relative

As you saw in Files and filesystems, Linux has one tree of directories starting at the root, `/`. A **file path** (usually just called a path) names a place in that tree.

- An **absolute path** starts with `/` and gives the full route from the root, such as `/var/log/auth.log`. It means the same thing wherever you are.
- A **relative path** starts from your current location, the **working directory**. If you're in `/home/analyst`, the relative path `shelldemo/portal.log` means `/home/analyst/shelldemo/portal.log`.

Two special names help with relative paths: `.` means "this directory" and `..` means "the directory above." The `~` character means your home directory.

Three commands do most of the navigating:

- `pwd` (print working directory) shows where you are.
- `cd` (change directory) moves you. `cd ..` goes up one level; `cd` alone takes you home.
- `ls` (list) shows what's in a directory. `ls -l` adds detail such as permissions, owner, size and date.

### Where things live

Linux systems follow a common layout, described by the Filesystem Hierarchy Standard (FHS) and summarized in the Linux manual page `hier(7)`. You don't need to memorize it, but a defender should know these by heart:

| Directory | What it holds | Why a defender cares |
| --- | --- | --- |
| `/etc` | Configuration files for this machine | Changed settings, added users and new services show up here |
| `/var/log` | Log files | The first place to look for evidence |
| `/home` | Users' home directories | Users' files, shell history and personal configuration |
| `/root` | The superuser's home directory | Should rarely change; activity here deserves attention |
| `/tmp` | Temporary files that can be removed at any time | Writable by everyone, so a common place for attackers to drop tools |
| `/usr/bin` | Programs users run | A changed or added program here is suspicious |
| `/proc`, `/dev` | Information about processes and the kernel; device files | Not ordinary files on disk; you'll meet them again later |

You'll also see `/bin` in commands and scripts, as in `/bin/bash`. On older systems `/bin` was a separate directory for the programs needed to start and repair the machine. Current distributions have merged it into `/usr/bin` and left `/bin` behind as a symbolic link. On Ubuntu 24.04, `/bin` is a symbolic link to `usr/bin`, so `/bin/ls` and `/usr/bin/ls` are the same file.

The picture puts the table and the two kinds of path together. It also answers a question that comes up below: from `/var/log`, the relative path `../tmp` leads to `/var/tmp`, not to `/tmp`.

![The directory tree from the root, /. Under it: etc for configuration, var with log for logs, home with a user's folders, root for the superuser, tmp which anyone can write, usr with bin for programs, and bin drawn dashed because it is only a symbolic link to usr/bin. Blue arrows go from /var/log up to /var and down to /var/tmp, showing that ../tmp from /var/log means /var/tmp.](assets/03-01-filesystem-tree.svg)

Remember from the previous module that some of these may be separate filesystems mounted into the tree. Paths hide that: `/var/log` looks like any other directory even if it lives on its own partition.

### Getting help and getting unstuck

Nobody remembers every option. Linux ships its own reference, the manual pages, and later lessons and Mission 3 expect you to read them.

- `man grep` opens the manual page for `grep`. Move with the arrow keys or Space, type `/` and a word and press Enter to search, and press `q` to quit. A name written as `hier(7)` or `grep(1)` means the page `hier` in section 7 of the manual, or `grep` in section 1. Section 1 holds user commands. `man 7 hier` asks for a page by section number.
- `grep --help` prints a short summary of the options straight to the terminal. Most commands accept `--help`. If `man` isn't available (some trimmed-down cloud and browser lab images leave the manual pages out), use `--help`, or read the same pages on the web; this lesson's sources link to them.
- Press Tab to complete a name. Type `cd ~/sh` and press Tab, and Bash fills in the rest of `shelldemo/` if that's the only match. If there's more than one match, press Tab twice to list them. Completion saves typing and prevents typos in long paths.
- Press the Up arrow to bring back earlier commands, then edit and rerun them. `history` lists them with numbers. Bash saves this list to the file `~/.bash_history` when the shell exits, which is why the table above counts shell history as evidence.
- Press Ctrl+C to stop a command that's running or stuck and get your prompt back. Ctrl+C also abandons a half-typed line.

### Worked example: finding your way

Build the practice folder first. This block creates `~/shelldemo`, a `reports` folder with two empty summary files and an empty file with a space in its name, and the eight-line portal log the later examples search. It prints nothing.

**Linux**

```bash
# Make the practice folders (-p also makes the missing ones on the way) and, only if that worked (&&), move into shelldemo
mkdir -p ~/shelldemo/reports/old && cd ~/shelldemo
# Create three empty files; the first name is in quotes because it contains a space
touch "reports/my notes.txt" reports/q3-summary.txt reports/old/q2-summary.txt
# Write the lines up to EOF into portal.log, exactly as typed (the quotes around EOF stop the shell changing them)
cat > portal.log <<'EOF'
2026-10-28T09:12:03Z portal sshd: Accepted password for maria from 10.20.0.15
2026-10-28T09:40:51Z portal sshd: Failed password for admin from 203.0.113.7
2026-10-28T09:40:53Z portal sshd: Failed password for admin from 203.0.113.7
2026-10-28T09:40:55Z portal sshd: Failed password for root from 203.0.113.7
2026-10-28T10:05:44Z portal sshd: Failed password for maria from 10.20.0.15
2026-10-28T10:05:58Z portal sshd: Accepted password for maria from 10.20.0.15
2026-10-28T10:47:12Z portal sshd: Accepted password for devon from 10.20.0.22
2026-10-28T11:31:09Z portal sshd: Failed password for admin from 198.51.100.24
EOF
```

That block uses five things you haven't met yet. Here is what each one does:

- `mkdir -p ~/shelldemo/reports/old` makes a directory. The `-p` option also makes any missing directories on the way (`shelldemo`, then `reports`, then `old`) and doesn't complain if they already exist.
- `&&` joins two commands: the second runs only if the first worked. Here, `cd` runs only if `mkdir` succeeded. The last section of this lesson comes back to it.
- `touch` creates an empty file for each name you give it. If a file with that name already exists, `touch` leaves its contents alone and only updates its timestamps. The first name is in double quotes because it contains a space; the last section explains why that matters.
- `>` after a command sends what the command would have printed into a file instead of onto the screen. `cat > portal.log` writes into `portal.log`. Careful: if the file already exists, `>` empties it first.
- `<<'EOF'` starts a here-document. The shell feeds the lines that follow to the command as its input, up to a line that contains only `EOF`. `EOF` is just a marker word; any word works. The single quotes around it tell the shell to pass the lines through exactly as typed.

Paste the whole block at once, including the final `EOF` line. If the prompt changes to `>` and nothing happens, the shell is still waiting for that last line: type `EOF` and press Enter.

Here is a real session in that practice folder. First, where are we?

**Linux**

```bash
# Print the directory you are in now (print working directory)
pwd
```

```text
/home/analyst/shelldemo
```

Your own output shows your home folder in place of `/home/analyst`.

The prompt is in `/home/analyst/shelldemo`, an absolute path. Move into the `reports` folder using a relative path, check where you are, and list it:

**Linux**

```bash
# Move into the reports directory, a path relative to where you are
cd reports
# Print where you are now
pwd
# List what is in this directory
ls
```

```text
/home/analyst/shelldemo/reports
my notes.txt
old
q3-summary.txt
```

`cd reports` worked because `reports` is inside the current directory. `ls` shows two files and one directory, `old`. In your terminal the same `ls` prints the names side by side on one line and puts single quotes around `'my notes.txt'`, because the name contains a space. The quotes aren't part of the name; `ls` adds them on screen so you can tell one name with a space from two names. The capture above shows one name per line and no quotes because it wasn't taken from a live terminal, and `ls` formats its output plainly in that case. `ls` alone also doesn't say which entry is a directory. To be sure, run `ls -l`: a directory's line starts with `d`. Now go back up and look inside `old` without moving into it:

**Linux**

```bash
# Move up one level, to the parent directory
cd ..
# List the old directory without moving into it
ls reports/old
```

```text
q2-summary.txt
```

Notice the habit: `pwd` before you act, so you always know where a command will take effect. Running a command in the wrong directory is one of the most common ways to change or delete the wrong thing.

### Check your understanding

1. A classmate in `/var/log` thinks `../tmp` means `/tmp`. Explain where it really points and why.
2. Explain to a new responder which two top-level directories they should check first on a Linux machine, and what each one tells them.
3. A colleague asks why you always look in `/tmp` during an investigation. Explain it to them.

## Reading and searching files

### The problem

Log files are long. A busy server's authentication log can grow by thousands of lines a day. Opening one and scrolling isn't analysis. You need to look at the start or the end, page through slowly when needed, and above all search for the lines that matter.

### Reading files

- `cat file` prints the whole file. Good for short files only.
- `head -n 5 file` prints the first 5 lines; `tail -n 5 file` prints the last 5. Logs grow at the end, so `tail` shows the newest entries.
- `tail -f file` keeps printing new lines as they're added. Press Ctrl+C to stop.
- `less file` opens a file one screen at a time. Use the arrow keys or Space to move, `/word` to search and `q` to quit.
- `wc -l file` counts the lines in a file.

### Searching inside files with grep

`grep` searches text for lines matching a **pattern** and prints those lines. The Linux manual describes a handful of options you'll use constantly:

- `-i` ignores upper and lower case.
- `-c` prints a count of matching lines instead of the lines.
- `-n` adds the line number to each match.
- `-r` searches every file under a directory.
- `-q` prints nothing and just reports, through its exit status, whether anything matched. You'll use that in the next section.

Two things about the pattern catch beginners. First, `grep` matches anywhere in a line, so `grep "root"` also prints lines that contain `chroot` or `rootkit`. Second, `grep` reads its pattern as a regular expression, a small matching language in which some characters are special. The one that matters today is the dot: `.` matches any single character, so the pattern `10.20.0.15` also matches the text `10x20y0z15`. `.*` means "any run of characters." When you want every character taken literally, add `-F` (fixed strings), as in `grep -F "203.0.113.7" portal.log`.

One detail on `-r`: it doesn't follow symbolic links it meets inside the directory. `-R` follows them all, which can lead a search out of the folder you meant to stay in.

### Finding files with find

`grep` looks inside files. `find` looks for the files themselves. It walks a directory tree and tests every file against an expression. The most common test is `-name`, which matches a file's name against a pattern such as `"*.log"`. In a `-name` pattern, `*` stands for any run of characters (including none) and `?` for exactly one, so `"*.log"` matches every name that ends in `.log`. These characters are called wildcards. This is a different pattern language from `grep`'s: in `grep`, `*` does not mean "anything." The word right after `find` is the directory to start from; `.` starts in the current one. Quote the pattern; the next section explains why.

### Worked example: the portal log

Northstar's portal log in this practice folder is short, so you can check every result by eye. How big is it, and what do the first lines look like?

**Linux**

```bash
# Count the lines (-l) in portal.log
wc -l portal.log
# Print the first 3 lines (-n 3) of the file
head -n 3 portal.log
```

```text
8 portal.log
2026-10-28T09:12:03Z portal sshd: Accepted password for maria from 10.20.0.15
2026-10-28T09:40:51Z portal sshd: Failed password for admin from 203.0.113.7
2026-10-28T09:40:53Z portal sshd: Failed password for admin from 203.0.113.7
```

Each line has a timestamp in UTC (the `Z`), the host, the program that logged it (`sshd`, the remote login service) and a message. Now the question that matters: which logins failed?

**Linux**

```bash
# Print every line that contains Failed
grep "Failed" portal.log
# Count (-c) the matching lines instead of printing them
grep -c "Failed" portal.log
```

```text
2026-10-28T09:40:51Z portal sshd: Failed password for admin from 203.0.113.7
2026-10-28T09:40:53Z portal sshd: Failed password for admin from 203.0.113.7
2026-10-28T09:40:55Z portal sshd: Failed password for root from 203.0.113.7
2026-10-28T10:05:44Z portal sshd: Failed password for maria from 10.20.0.15
2026-10-28T11:31:09Z portal sshd: Failed password for admin from 198.51.100.24
5
```

Five failures. Three came two seconds apart from one address, `203.0.113.7`, and one of them tried `root`. Is `root` mentioned anywhere else in this folder? Search every file, with line numbers:

**Linux**

```bash
# Search for root in every file under this directory (-r), showing the line number of each match (-n)
grep -rn "root" .
```

```text
./portal.log:4:2026-10-28T09:40:55Z portal sshd: Failed password for root from 203.0.113.7
```

Read each result as file name, line number, then the line itself, separated by colons: here the file is `./portal.log` and the line number is `4`. So `root` appears only once. Finally, find every summary report in the folder tree, wherever it's stored:

**Linux**

```bash
# Search this directory and everything under it for names that contain summary (* matches any characters)
find . -name "*summary*"
```

```text
./reports/old/q2-summary.txt
./reports/q3-summary.txt
```

`find` searched `reports/old` too, which `ls reports` alone wouldn't have shown you.

Two habits from this example. Check the size before reading a file. And when `grep` finds something interesting, search again for the same value (an address, a user name) to see everywhere else it appears.

### Check your understanding

4. A classmate uses `head` to find the latest log entries and wonders why they look old. Explain which command they want and why.
5. You want to count logins from the address `10.20.0.1`, so you run `grep -c "10.20.0.1" portal.log`. It prints `3`, but no line in the log has that address. What did `grep` count, and what habit would have caught it?
6. A colleague's `grep "failed" portal.log` finds nothing, though they know there were failed logins. Explain what went wrong and how to fix it.

## Pipes, quoting and exit status

### The problem

The analyst's real question wasn't "show me failed logins." It was "which addresses failed most?" No single command answers that. You need to connect commands, protect text from being misread by the shell, and know whether each command actually succeeded. Getting the last two wrong isn't just inconvenient: scripts that mishandle quoting or ignore failures are a well-known source of security bugs.

### Pipes

A **pipe**, written `|`, sends one command's output into the next command's input. A chain of commands joined by pipes is a **pipeline**. Each command does one small job:

- `wc -l` counts lines.
- `sort` puts lines in order; `sort -rn` sorts numbers from largest to smallest.
- `uniq -c` collapses identical neighboring lines and counts them, which is why it usually follows `sort`.
- `cut -d " " -f 7` keeps only field 7 of each line, splitting on spaces.
- `awk '{print $NF}'` prints the last field of each line. `awk` is a small text-processing language, and this one-line program is all of it you need today. It's in single quotes so the shell leaves `$NF` alone and `awk` receives it untouched. `awk` treats any run of spaces as one separator. `cut -d " "` counts every single space, so two spaces in a row make an empty field and shift the numbering.

### Redirection

A pipe sends output to another command. Redirection sends it to a file.

- `command > file` writes the command's output into `file`. If the file exists, its old contents are erased first.
- `command >> file` adds the output to the end of `file` and keeps what was there. Use `>>` when you're collecting notes or evidence, so one slip doesn't wipe earlier results.

Every command has two output channels. Normal results go to standard output; error messages go to standard error. Both show on your screen, but they're separate. [The kernel boundary](../02_How_computers_work/02-04_kernel-and-syscalls.md) (Lesson 2.4) introduced file descriptors, the numbers a process uses for its open files: standard output is file descriptor 1 and standard error is file descriptor 2. A pipe and a plain `>` carry only standard output. That's why, in a pipeline, an error message still appears on screen while the results flow on to the next command.

`2>` redirects standard error. Later lessons often put `2>/dev/null` at the end of a command. `/dev/null` is a device file that discards whatever is written to it, so `2>/dev/null` means "hide the error messages." It's handy when a search prints dozens of permission errors you don't care about. It's also risky: with the errors hidden, a command that failed completely looks the same on screen as one that found nothing. The exit status, below, still tells them apart.

### Quoting

Before running a command, the shell reads it and changes some of what you typed. Spaces split words into separate arguments. `$NAME` is replaced by the value of the variable `NAME`. A variable is a named value the shell remembers: you set one with `NAME=maria` (no spaces around the `=`) and read it back with `$NAME`. Words containing `*`, `?` or `[` are treated as patterns and replaced by the list of matching file names, so `*.txt` becomes every name in the current directory that ends in `.txt`. The command never sees the `*`; it only sees the names. **Quoting** controls this:

- **Double quotes** keep spaces together as one argument but still replace `$` variables.
- **Single quotes** keep everything literal. Nothing inside is changed.

That's why the `find` pattern was quoted: without quotes, the shell might expand `*summary*` against files in the current directory before `find` ever saw it.

"Might" is the trap. If nothing in the current directory matches, Bash leaves the pattern exactly as you typed it, and the unquoted command works by luck. In `~/shelldemo` nothing matches `*summary*` (the summaries are deeper, inside `reports`), so `find . -name *summary*` would have worked there. Run the same command inside `reports` and the shell first turns the pattern into `q3-summary.txt`. `find` then looks only for that exact name and silently misses `old/q2-summary.txt`.

Variables need the same care. After the shell replaces an unquoted `$NAME`, it splits the result at spaces and expands any patterns in it. Inside double quotes it does neither. So if `FILE` holds `my notes.txt`, `cat $FILE` asks for two files and `cat "$FILE"` asks for one. This is where the security bugs come from. A script that runs a delete or copy command on an unquoted variable can be steered by anyone who controls a file name: a file named `old *` makes such a script act on `old` and then on every file in the directory. The rule: write `"$NAME"`, in double quotes, every time.

### Exit status

Every command ends with an **exit status**, a number that tells the shell whether it worked. Zero means success; anything else means failure. The shell stores the last command's status in `$?`. `grep` uses three values: 0 when it found a match, 1 when it found none and 2 when something went wrong, such as a missing file.

You can act on exit status directly. In `a && b`, `b` runs only if `a` succeeded. In `a || b`, `b` runs only if `a` failed. One subtlety from the Bash manual: a pipeline's exit status is the status of its *last* command, so a failure earlier in the pipeline can be hidden unless you turn on the `pipefail` option with `set -o pipefail`. `set +o pipefail` turns it off again. The worked example ends with a hidden failure.

### Worked example: answering the analyst's question

Count the failures with a pipeline instead of `-c`:

**Linux**

```bash
# Keep the Failed lines and count them with wc -l; the pipe (|) hands one command's output to the next
grep "Failed" portal.log | wc -l
```

```text
5
```

Now rank the addresses. The address is the last field on each line:

**Linux**

```bash
# Keep the Failed lines, print the last field of each (awk $NF: the address), sort them, count repeats (uniq -c), then sort by count, highest first (-rn)
grep "Failed" portal.log | awk '{print $NF}' | sort | uniq -c | sort -rn
```

```text
      3 203.0.113.7
      1 198.51.100.24
      1 10.20.0.15
```

Each line is a count followed by an address; the top line shows 203.0.113.7 failed three times. The same idea with `cut` counts the targeted accounts. Count the space-separated fields on a failed line: the timestamp is 1, `portal` is 2, `sshd:` is 3, `Failed` is 4, `password` is 5, `for` is 6 and the account name is 7. This pipeline has no final `sort -rn`, so the result is in alphabetical order, not ranked:

**Linux**

```bash
# Keep the Failed lines, cut out field 7 (fields split at spaces: the user name), sort them and count repeats
grep "Failed" portal.log | cut -d " " -f 7 | sort | uniq -c
```

```text
      3 admin
      1 maria
      1 root
```

These field numbers belong to this practice log. A real `sshd` line carries more words: `port` and a number after the address, and `invalid user` in front of an account name that doesn't exist on the server. On such lines the address isn't the last field and the account isn't always field 7. Look at a few real lines and count again before you trust a field number. [Linux logging and auditing](03-05_linux-logging.md) (Lesson 3.5) works with real authentication logs.

Now quoting. The folder has a file named `my notes.txt`, with a space in its name. Without quotes, the shell splits it into two arguments. (`echo` prints its arguments, so `echo $?` prints the exit status of the command just before it.)

**Linux**

```bash
# Try the name without quotes: the space splits it into two names, so this fails
cat reports/my notes.txt
# Print the exit status of the last command (0 means it worked)
echo $?
# Now quote the name so the shell keeps it as one argument
cat "reports/my notes.txt"
# Print the exit status again
echo $?
```

```text
cat: reports/my: No such file or directory
cat: notes.txt: No such file or directory
1
0
```

The unquoted version looked for two files that don't exist and failed with status 1. The quoted version read the right file (it's empty, so nothing printed) and succeeded with 0. Single and double quotes differ on variables:

**Linux**

```bash
# Set the shell variable NAME (no spaces around =)
NAME=maria
# Inside double quotes, $NAME is replaced by its value
echo "User: $NAME"
# Inside single quotes nothing is replaced: $NAME prints as typed
echo 'User: $NAME'
```

```text
User: maria
User: $NAME
```

Finally, `grep`'s exit status, and using it to act. A semicolon separates two commands on one line; unlike `&&`, the second runs whatever the first one did:

**Linux**

```bash
# Search for a name that is not in the log, then print grep's exit status (1: no match)
grep "eve" portal.log; echo $?
# Search a file that does not exist, then print the status (2: an error)
grep "x" nosuchfile.log; echo $?
# Search quietly (-q prints nothing); only if root was found (&&), print the alert
grep -q "root" portal.log && echo "ALERT: root login attempt"
```

```text
1
grep: nosuchfile.log: No such file or directory
2
ALERT: root login attempt
```

Status 1 means "searched and found nothing"; status 2 means "couldn't search." Those are very different findings, and a script that treats them the same will report "no attacks" when the log file is actually missing. The last line printed an alert only because `grep -q` found a match and returned 0.

Now the pipeline trap. Run the counting pipeline against a file that doesn't exist:

**Linux**

```bash
# Search a missing file through a pipe, then print the status: it is wc's status, not grep's
grep "Failed" nosuchfile.log | wc -l; echo $?
```

```text
grep: nosuchfile.log: No such file or directory
0
0
```

`grep` failed, and its error message went to the screen through standard error. But `wc -l` ran anyway, counted the empty input and succeeded, and the pipeline's status is the status of `wc`. A script that looked only at the count or the status would report no failed logins from a log it never read. Turn on `pipefail` and run it again:

**Linux**

```bash
# Turn on pipefail: a pipeline now fails if any command in it fails
set -o pipefail
# Run the same failing pipeline and print its status again
grep "Failed" nosuchfile.log | wc -l; echo $?
# Turn pipefail back off for this terminal
set +o pipefail
```

```text
grep: nosuchfile.log: No such file or directory
0
2
```

The count is the same, but the status on the last line is now the failure from `grep` instead of the success from `wc`. The final command turns the option back off so the rest of your session behaves as before.

### Check your understanding

7. A classmate dropped `sort` from the ranking pipeline and now sees the same address counted several times. Explain why `sort` has to come before `uniq -c`.
8. A colleague's script reports "no failed logins" whenever `grep` exits with anything but 0. Explain the case where it lies and what it should check.
9. A classmate's `head -n 2 Q3 report.txt` fails with two errors. Explain why and how to fix the command.

## Common mistakes

**Running commands without checking where you are.** A relative path depends on the working directory. Run `pwd` before anything that writes, moves or deletes, and use absolute paths in anything important.

**Leaving spaces and patterns unquoted.** Unquoted names split at spaces, and unquoted patterns may be expanded by the shell before the command sees them. Quote file names and patterns. Use single quotes when you want text taken literally.

**Treating "no output" as "nothing found."** A missing file, a typo in the path or a permission error can also produce no matches, and if the error message was hidden with `2>/dev/null` or the command sat in the middle of a pipeline, nothing on screen tells you so. Check the exit status: for `grep`, 1 means no match and 2 means an error.

**Forgetting that grep is case-sensitive.** "failed" doesn't match "Failed." Use `-i` when you aren't sure how something was written.

**Reading a huge file with cat.** Printing a large log floods the terminal and hides the start. Check its size with `wc -l` and use `head`, `tail`, `less` or `grep` instead.

## Try it

This takes about 30 minutes and uses only this lesson. Work through the parts in order in your WSL2 Ubuntu terminal or your lab guest. Nothing here needs `sudo` or an install. Each part says why you're doing it, what to type, what you should see and what to do if you see something else. Answers are under "Check your answers."

**Part 1: Set up and move around**

Purpose: practice absolute and relative paths, and build the folder the other parts use.

Do:

**Linux**

```bash
# Make shellpractice and the archive folder inside it
mkdir -p ~/shellpractice/archive
# Move into shellpractice, using a path from your home folder (~)
cd ~/shellpractice
# Print where you are
pwd
# Move into archive, a path relative to where you are
cd archive
# Print where you are
pwd
# Move back up one level
cd ..
# Print where you are
pwd
```

Expected: three paths. The first and third end in `/shellpractice`; the second ends in `/shellpractice/archive`. Then decide: which of the three `cd` commands would have worked from any directory, and which depended on where you were?

If it differs: if `cd archive` reports `No such file or directory`, run `pwd`. You aren't in `~/shellpractice`; run the first two lines again.

**Part 2: Get the log without retyping it**

Purpose: reuse the file you built in the first worked example. Retyping eight log lines by hand invites typos, and one typo changes every later count.

Do: copy the file with `cp`, which takes the file to copy and then the place to put the copy. Then check its size.

**Linux**

```bash
# Copy the practice log into this folder under the same name
cp ~/shelldemo/portal.log portal.log
# Count its lines
wc -l portal.log
```

Expected: `8 portal.log`.

If it differs: if `cp` says the file doesn't exist, you haven't built `~/shelldemo` yet. Go to the first worked example and paste its block, from the `cat > portal.log <<'EOF'` line through the `EOF` line, here in `~/shellpractice`. If the count isn't 8, paste that block again; `>` replaces the file.

**Part 3: Check the layout on your own machine**

Purpose: connect the directory table to a real system.

Do: the `-d` option makes `ls` describe a directory itself instead of listing what's inside it.

**Linux**

```bash
# List the top of the file system
ls /
# Long-list /bin itself, not its contents (-d), to see where the link points
ls -ld /bin
# Try to list the superuser's home directory, then print the exit status
ls /root; echo $?
```

Expected: `ls /` shows the top-level names, among them `etc`, `home`, `proc`, `root`, `tmp`, `usr` and `var`. The `ls -ld /bin` line ends with an arrow showing where the link `/bin` points. `ls /root` prints a permission error and then a status that isn't 0: you're an ordinary user and the superuser's home is closed to you. [Users, groups and permissions](03-02_linux-permissions.md) (Lesson 3.2) explains why. Write down the directory you'd check for configuration, the one for logs, and what `/bin` is on this machine.

If it differs: if `ls /root` lists files and prints `0`, you're logged in as the superuser, which is normal in some browser labs. Note it and carry on, and take extra care with what you type.

**Part 4: Read the file three ways**

Purpose: practice `head`, `tail` and `less`.

Do: run the three commands. Inside `less`, type `/root` and press Enter, then press `q`.

**Linux**

```bash
# Print the first 2 lines of the log
head -n 2 portal.log
# Print the last 2 lines of the log
tail -n 2 portal.log
# Page through the log (type /root to search, q to quit)
less portal.log
```

Expected: `head` prints the entries stamped 09:12:03 and 09:40:51. `tail` prints the entries stamped 10:47:12 and 11:31:09. In `less`, the search marks the word `root` on the fourth line, and `q` brings back your prompt. Then decide: on a live log, which of these commands shows you the newest entries, and why?

If it differs: if the terminal seems stuck, you're probably still inside `less`; press `q`. In any other command that won't return, press Ctrl+C.

**Part 5: Search the log**

Purpose: practice `grep` with a count and with a pipe.

Do: work out the commands yourself, in `~/shellpractice`.

- How many log entries mention maria, and how many of those failed?
- Print only the successful logins ("Accepted").

Expected: two counts, then three lines. The file is only eight lines, so check each result against it by eye.

If it differs: if a count is 0, check your capital letters, because `grep` is case-sensitive. If `grep` reports that the file doesn't exist, run `pwd` and go back to Part 2.

**Part 6: Find files by name**

Purpose: practice `find -name` with a quoted pattern.

Do: create two more files, then search.

**Linux**

```bash
# Create two empty files in archive; the second name has a space, so it is quoted
touch archive/portal-old.log "archive/old notes.txt"
# Find every name ending in .log under this directory
find . -name "*.log"
```

Expected: two paths, `./portal.log` and `./archive/portal-old.log`, in either order. Before you run it, predict what `find . -name "*notes*"` prints. Then run it.

If it differs: if `find` prints nothing, check the dot after `find` and the quotes around the pattern.

**Part 7: Build a pipeline and save the result**

Purpose: practice pipes, `>` and `>>`.

Do:

- Write a pipeline that counts successful logins per user, using `cut` (the user is field 7).
- Run it again with ` > accepted.txt` added at the end, then run `cat accepted.txt`.
- Run `grep -c "Failed" portal.log >> accepted.txt`, then `cat accepted.txt` again.

Expected: the pipeline prints one line per user, each with a count in front. With `>` nothing appears on screen, because the output went into the file; `cat` shows the same lines. After the `>>` command the file has one more line at the end, the number of failed logins.

If it differs: if a name appears on more than one line, you left out `sort` before `uniq -c`. If the file holds only the number, you typed `>` where `>>` belongs; run the three steps again.

**Part 8: Quoting**

Purpose: see word splitting happen, first with a typed name and then with a variable.

Do:

**Linux**

```bash
# List the file without quotes (the space splits the name), then print the status
ls archive/old notes.txt; echo $?
# List it with quotes, then print the status
ls "archive/old notes.txt"; echo $?
# Store the name in the variable F
F="archive/old notes.txt"
# Use $F without quotes: the value is split at the space again
ls $F; echo $?
# Use "$F" in double quotes: the value stays one name
ls "$F"; echo $?
```

Expected: the first and fourth lines each print two errors about names that don't exist, then a status that isn't 0. The second and fifth lines each print the file's name, then `0`. Then explain: `F` was set using quotes, so why did `ls $F` still fail?

If it differs: if the third line reports that a command wasn't found, you put spaces around the `=`. Type it again without them.

**Part 9: Exit status**

Purpose: tell "found nothing" from "couldn't look," including when the error is hidden.

Do: first, use `grep -q` and `&&` to print "external failure" only if the log contains a failed login from the address `198.51.100.24`. Then run these three lines and, for each, write one sentence on what a script that trusted the result would conclude.

**Linux**

```bash
# Search a file that does not exist, then print grep's status
grep "Failed" nolog.txt; echo $?
# Do the same, sending the error message to /dev/null (2> redirects error output)
grep "Failed" nolog.txt 2>/dev/null; echo $?
# Search it through a pipe, then print the status (it is wc's, not grep's)
grep "Failed" nolog.txt | wc -l; echo $?
```

Expected: the first line prints an error and then `2`. The second prints only `2`. The third prints the error, a count from `wc` and then the status of `wc`, not of `grep`.

If it differs: if the first line prints `1` and no error, a file named `nolog.txt` exists in this folder. Use a name that doesn't exist.

Leave both practice folders in place when you finish.

**Part 10: Play OverTheWire Bandit levels 0 to 5 (optional, online)**

Purpose: Bandit is a free wargame that runs on someone else's Linux server. Its first levels need exactly this lesson's commands: `ls`, `cd`, `cat`, `file`, `find`, and quoting names the shell would otherwise misread.

**Before you do it:** no account, no payment and nothing to install: you connect with the `ssh` client your WSL2 Ubuntu already has. The Bandit pages, read December 14, 2026, mention no cost or sign-up. Each level page says what the next password is hidden in; it never gives the password. You are a guest on OverTheWire's server: stay inside the game.

Do:

1. Read the Level 0 page at `https://overthewire.org/wargames/bandit/bandit0.html`. Connect with `ssh -p 2220 bandit0@bandit.labs.overthewire.org`; the password is `bandit0`, as that page says. Answer `yes` if ssh asks whether to trust the host key.
2. Open the Level 0 to Level 1 page (`bandit1.html`). The password for the next level is in a file called `readme` in the home directory. Read it, type `exit`, and log in again as `bandit1` with that password.
3. Repeat for Levels 2 to 5 (`bandit2.html` to `bandit5.html`): a file named `-`, a file named `--spaces in this filename--`, a hidden file in the `inhere` directory, and the only human-readable file in `inhere`.
4. For each level, write the command that worked and one sentence on why the obvious command failed. Keep the passwords out of your notes: anyone could reuse them.

Expected: you log in as `bandit5`. Your notes have five commands and five reasons.

If it differs: `Connection refused` or a timeout means you left out `-p 2220`, or your network blocks outgoing SSH: try another network, or read the levels only. If your terminal shows garbage after you read the wrong file, type `reset`, as the Level 5 page suggests. If `cat -` seems to hang, it's waiting for you to type: press Ctrl+C.

**Part 11: TryHackMe Linux Fundamentals Part 1 (optional, online)**

Purpose: practice the same commands on a fresh machine with a guided checklist, and compare how another course teaches them.

**Before you do it:** TryHackMe's free-rooms page, read December 14, 2026, says hundreds of rooms are free with no credit card and no Premium subscription; its free learning-path article lists Linux Fundamentals Part 1 among the free rooms. A free TryHackMe account is enough. The room gives you an Ubuntu machine in your browser, so nothing runs on your PC.

Do:

1. Open `https://tryhackme.com/room/linuxfundamentalspart1` and sign in or create a free account.
2. Work through Tasks 1 to 5 (Introduction, Talking to Linux, Finding Your Way Around, Let the Machine Do the Searching, Shell Operators), starting the room's machine when Task 1 asks you to.
3. In Task 4, before using the room's command, find the flag in `access.log` with a pipeline from this lesson (`grep` with a pattern), and write down your command.
4. When you finish, terminate the machine from the room page.

Expected: the room marks Tasks 1 to 5 complete, and you have your own `grep` command for Task 4.

If it differs: if the room shows a Premium label or asks for payment, stop: it has moved out of the free list, and Part 10 covers the same skills.

## Summary

- The shell reads commands and runs them; on Linux servers it's the main tool for reading evidence, for defenders and attackers alike.
- Absolute paths start at `/`; relative paths start from the working directory. Check where you are with `pwd`.
- Know the layout: `/etc` for configuration, `/var/log` for logs, `/home` and `/root` for users, `/tmp` for temporary files anyone can write.
- `head`, `tail` and `less` read files; `grep` searches inside them; `find` finds the files themselves.
- Pipes chain small commands into answers, such as ranking addresses by failed logins. `>` and `>>` send output to a file, and `2>/dev/null` hides error messages.
- Quote file names and patterns; single quotes keep text literal, double quotes still expand variables.
- Exit status 0 means success; for `grep`, 1 means no match and 2 means an error. Check it before trusting "nothing found."

### Key terms

- **Shell:** A program that reads the commands you type and runs them; Bash is the default on Ubuntu.
- **Prompt:** The line the shell shows when it's ready for a command, usually ending in `$`.
- **Arguments:** The words after a command's name that tell it what to work on; those starting with a dash are usually called options.
- **File path:** A name for a place in the directory tree, usually just called a path.
- **Absolute path:** A path that starts at the root, `/`, and means the same thing from anywhere.
- **Relative path:** A path that starts from the current working directory.
- **Working directory:** The directory the shell is currently in, shown by `pwd`.
- **Pattern:** Text that `grep` or `find` matches against lines or file names.
- **Pipe:** The `|` symbol, which sends one command's output into the next command's input.
- **Pipeline:** A chain of commands joined by pipes.
- **Quoting:** Using quotes to control how the shell splits and expands what you type.
- **Double quotes:** Quotes that keep spaces together but still expand `$` variables.
- **Single quotes:** Quotes that keep everything inside them literal.
- **Exit status:** The number a command returns when it finishes; 0 means success, anything else means failure.

## Check your answers

1. **`/var/tmp`.** `..` goes up from `/var/log` to `/var`, and then `tmp` is inside it. It's not `/tmp`, which is a different directory.
2. **`/etc` and `/var/log`.** `/etc` holds the machine's configuration, so changed settings, new users and new services appear there. `/var/log` holds the logs, the main record of activity.
3. **Everyone can write to it.** Any user, including an attacker who has only a low-privilege account, can save files there, so it's a common place to drop tools. Unusual programs in `/tmp` deserve a look.
4. **`tail -n 20 logfile`.** Logs grow at the end, so the last lines are the newest.
5. **It counted the three lines from `10.20.0.15`.** `grep` matches anywhere in a line, and `10.20.0.1` is the start of `10.20.0.15`. A count hides that. Print the matching lines first, read them, and only then switch to `-c`. (Remember the other difference too: `grep` searches the text inside files, and `find` searches for the files themselves.)
6. **`grep` is case-sensitive, and the log says "Failed" with a capital F.** Use `grep -i "failed" portal.log` to ignore case.
7. **Because `uniq -c` only collapses neighboring identical lines.** Sorting first puts every copy of the same address next to each other, so each address is counted once with its full total.
8. **It treats an error the same as "no match."** If the log is missing or unreadable, `grep` returns 2, and the script falsely reports no failed logins. It should report "no failed logins" only for status 1 and raise an error for status 2.
9. **`head -n 2 "Q3 report.txt"`.** The quotes keep the name, space included, as one argument. Single quotes work too.

**Try it answers.**

1. The three paths are your home directory followed by `/shellpractice`, then `/shellpractice/archive`, then `/shellpractice` again. `cd ~/shellpractice` works from anywhere, because the shell replaces `~` with the absolute path of your home directory. `cd archive` and `cd ..` are relative: what they do depends on the working directory.
2. `wc -l portal.log` prints `8 portal.log`. Copying beats retyping because the copy can't contain a typo.
3. Configuration is in `/etc` and logs are in `/var/log`. `/bin` is a symbolic link to `usr/bin`, so both names lead to the same programs. `ls /root` fails for an ordinary user, and the non-zero status confirms that the command failed and didn't just find an empty directory.
4. **`tail`.** Logs grow at the end, so `tail -n 2 portal.log` shows the two newest entries, and `tail -f` keeps showing new ones as they arrive. `head` shows the oldest.
5. **Three entries, one failed.** `grep -c "maria" portal.log` prints `3`, and `grep "maria" portal.log | grep -c "Failed"` prints `1`. `grep "Accepted" portal.log` prints three lines: two for maria and one for devon. If the first count isn't 3, check the file with `wc -l portal.log` (it should print `8 portal.log`).
6. `find . -name "*notes*"` prints `./archive/old notes.txt`. The pattern matches any name with `notes` somewhere in it, and `find` looks in `archive` as well as the current directory.
7. `grep "Accepted" portal.log | cut -d " " -f 7 | sort | uniq -c` prints `1 devon` and `2 maria`, each with a count in front. After the `>>` command, `accepted.txt` holds those two lines and a third line, `5`. `>` would have replaced the two lines with the `5`.
8. **Because the quotes did their job only on the line where you typed them.** They put the whole name, space included, into `F`. On the `ls $F` line the shell replaced `$F` with the name and then split the result at the space, giving `ls` two names that don't exist. `"$F"` stops the split.
9. `grep -q "Failed password for .* from 198.51.100.24" portal.log && echo "external failure"` prints `external failure`. A simpler `grep -q "198.51.100.24" portal.log && echo "external failure"` also works here, because that address appears only on a failed line; the first version is more precise. For the three lines: the first shows an error and status `2`, so a careful script knows `grep` couldn't search at all, which is different from searching and finding nothing (status 1). The second hides the error, so the status `2` is the only sign of trouble left. The third hides even that: `wc` counts no lines and succeeds, so a script that trusted the count or the status would report zero failed logins from a log it never read.

**Part 10.** The tricks are this lesson's. A file named `-` must be read as `cat ./-`, because many programs read a lone `-` as "standard input". A name with spaces needs quotes or a path: `cat "./--spaces in this filename--"` (the leading `--` would otherwise look like an option). `ls -a` shows the hidden file, whose name starts with a dot. `file ./inhere/*` labels each file, and the one called `ASCII text` is the readable one.

**Part 11.** The room's answers are the room's: TryHackMe checks them. For Task 4, a command like `grep "THM" access.log` finds the line with the flag; the point is that the pattern you chose is narrow enough to return one line.

## Sources and further reading

Sources and facts checked as of October 29, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- Linux manual, [hier(7)](https://man7.org/linux/man-pages/man7/hier.7.html) (description of the filesystem hierarchy; references the Filesystem Hierarchy Standard 3.0), accessed October 29, 2026.
- Linux manual, [bash(1)](https://man7.org/linux/man-pages/man1/bash.1.html) (pipelines and their exit status, `pipefail`, single and double quotes, `&&` and `||` lists, exit status 0 meaning success, variable assignment, the history file `~/.bash_history`).
- GNU Bash Reference Manual, [Filename Expansion](https://www.gnu.org/software/bash/manual/html_node/Filename-Expansion.html) (the characters `*`, `?` and `[`; a pattern with no match is left unchanged), [Word Splitting](https://www.gnu.org/software/bash/manual/html_node/Word-Splitting.html) (unquoted expansions are split; quoted ones aren't) and [Redirections](https://www.gnu.org/software/bash/manual/html_node/Redirections.html) (`>`, `>>`, standard error as file descriptor 2, here-documents and a quoted delimiter), accessed November 12, 2026.
- Linux manual, [man(1)](https://man7.org/linux/man-pages/man1/man.1.html) (manual sections and the pager), [ls(1)](https://man7.org/linux/man-pages/man1/ls.1.html) (`-d` and exit statuses) and [null(4)](https://man7.org/linux/man-pages/man4/null.4.html) (data written to `/dev/null` is discarded), accessed November 12, 2026.
- GNU Coreutils manual, [Formatting the file names](https://www.gnu.org/software/coreutils/manual/html_node/Formatting-the-file-names.html) (`ls` quotes names for the shell when its output is a terminal and prints them literally otherwise), accessed November 12, 2026.
- systemd project, [The Case for the /usr Merge](https://systemd.io/THE_CASE_FOR_THE_USR_MERGE/) (`/bin` becomes a symbolic link to `/usr/bin`), accessed November 12, 2026.
- The Open Group, [awk](https://pubs.opengroup.org/onlinepubs/9699919799/utilities/awk.html) in POSIX.1-2017 (default field splitting on runs of blanks; `NF`), accessed November 12, 2026.
- OpenSSH, [auth.c](https://raw.githubusercontent.com/openssh/openssh-portable/master/auth.c) (the format of the `Failed` and `Accepted` log lines, including `invalid user`, `port` and `ssh2`), accessed November 12, 2026.
- Linux manual, [grep(1)](https://man7.org/linux/man-pages/man1/grep.1.html) (options `-i`, `-c`, `-n`, `-r`, `-R`, `-F`, `-q`; basic regular expressions as the default pattern syntax; exit statuses 0, 1 and 2).
- Linux manual, [find(1)](https://man7.org/linux/man-pages/man1/find.1.html) (`-name` and quoting patterns so the shell doesn't expand them).
- Further reading: [Filesystem Hierarchy Standard 3.0](https://refspecs.linuxfoundation.org/FHS_3.0/fhs/index.html) from the Linux Foundation, the full standard behind `hier(7)`.
- OverTheWire, [Bandit](https://overthewire.org/wargames/bandit/) and its Level 0 to Level 5 pages (`bandit0.html` to `bandit5.html`), read December 14, 2026: host `bandit.labs.overthewire.org`, port 2220, user and password `bandit0`, each level's goal and suggested commands; no cost or sign-up named. Used by Try it Part 10 (optional).
- TryHackMe, [Linux Fundamentals Part 1](https://tryhackme.com/room/linuxfundamentalspart1) (easy, Tasks 1 to 5, browser machine), [Free rooms](https://tryhackme.com/free-rooms) ("No credit card, no Premium subscription required") and [Free TryHackMe Training: The Ultimate Guide for Beginners](https://tryhackme.com/resources/blog/free_path) (lists the room as free), read December 14, 2026. Used by Try it Part 11 (optional).

---

[Module 3 overview](00_Module_overview.md)

Next: [Users, groups and permissions](03-02_linux-permissions.md) (Lesson 3.2)

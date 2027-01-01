# Lesson 2.4: The kernel boundary

Module 2: How computers work · about 120 minutes · status: reviewed · facts checked 2026-10-29

## Why this matters

When a Northstar researcher opens a file, a program decides nothing about whether she's allowed to. The program *asks*, and one piece of software answers: the operating system's kernel. That is where file permissions, memory protection and process isolation are actually enforced. Every security control on a computer that says "this user can't read that" ultimately depends on the kernel saying no.

There is a second, quieter question behind every program you start: *which* file actually runs? When someone types `python3`, the system searches a list of folders and runs the first match. Windows does something similar when a program loads a library. If an attacker can write to a folder that's searched early, they can get their file run instead of the real one. Security teams look for exactly that misconfiguration: a writable folder too early in a search order.

This lesson explains both: the boundary the kernel enforces, and the search rules that decide what code runs on either side of it.

## Before you start

- [Processes, threads and memory](02-03_processes-and-memory.md) (Lesson 2.3): a process is a running program with its own virtual memory, and the operating system keeps processes apart. This lesson shows the mechanism that makes that possible.
- You'll run a few commands in a Linux terminal: your everyday WSL2 Ubuntu terminal from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7), a Linux guest in that lab, or a free browser terminal. The outputs shown are from WSL2 Ubuntu 24.04; addresses and counts differ on other machines.
- The worked examples use `strace`, a free tool that prints the system calls a program makes. If `strace --version` prints a version, it's installed. Otherwise install it once on Ubuntu with the command below. `sudo` runs that one command as the administrator and asks for your password, and `apt install` fetches the tool from Ubuntu's own software archive (Module 3 covers both). If you can't use `sudo` on your machine, read the real traces in this lesson and use the fallback given in Try it. As used in this lesson, strace only watches the program you start from it (it can also attach to a process that is already running, with `-p`, which this lesson never does); it opens no ports and runs no service.

**Linux**
```
# Install strace
sudo apt install strace
```

## What you'll be able to do

- Explain the difference between user mode and kernel mode, and why programs must ask the kernel for anything that touches hardware or other processes.
- Trace the system calls a simple program makes and identify one the kernel refused.
- Explain how a shell uses PATH to decide which program runs, and what the environment is.
- Identify a risky PATH or library search order and say how to fix it.

## User mode, kernel mode and system calls

### The problem

Dozens of programs run on your computer at once: a browser, a music player, background updaters, maybe something you'd rather not be running. If any of them could write anywhere in memory or talk to the disk directly, one buggy or hostile program could read another's passwords or wipe the drive. Something has to sit in the middle and decide what each program is allowed to do.

### Two privilege levels

That something is the **kernel**: the core of the operating system, which manages memory, processes, files and hardware for everything else. To make its control stick, modern processors run code at different privilege levels.

- **Kernel mode** is the privileged level. Code running here can execute any processor instruction, touch any memory and talk directly to hardware. The kernel runs in kernel mode.
- **User mode** is the restricted level. Code here can only use its own memory and can't talk to hardware directly. Every ordinary program, including your browser and a program running as an administrator, runs in user mode.

The processor itself enforces the difference. If a user-mode program tries a privileged instruction or reaches into memory it doesn't own, the processor stops it and hands control to the kernel, which typically ends the program.

### System calls: the only door

A program in user mode still needs to read files, open network connections and start other programs. It does that by asking the kernel. A **system call** is that request: a defined way for a user-mode program to ask the kernel to do something on its behalf. The Linux manual describes the system call as the fundamental interface between an application and the Linux kernel.

You rarely make system calls directly. When a C program calls a library function such as `open()`, the C library (on most Linux systems, glibc) provides a thin wrapper: it places the arguments where the kernel expects them, switches into the kernel and reports the result. Python, PowerShell and every other language eventually reach the same doors.

The security point is that the kernel checks every request. When a program asks to open a file, the kernel compares the program's user identity with the file's permissions and answers yes or no. The program can't skip the check, because it has no other way to reach the disk.

The picture shows the two requests from the worked example below crossing that boundary.

![User-mode programs sit above a dashed line labeled system call interface; the kernel sits below it, in front of the disk, the network card and other processes' memory. cat asks the kernel to open note.txt and gets back file descriptor 3; cat asks to open /etc/shadow and gets back -1 EACCES, permission denied.](assets/02-04-kernel-boundary.svg)

### An analogy: the bank teller

Think of a bank. Customers (user-mode programs) can't walk into the vault. They go to the teller window (the system call interface) and fill in a request. The teller (the kernel) checks their identity and account, then either brings out what they asked for or says no.

The analogy shows why the window matters: every customer, however important, goes through it. It also has a limit: a real teller can be fooled by a convincing story. The kernel follows fixed rules instead, so the risks are different. Attackers either run code *as* a user who's allowed to do something, or find a bug in the kernel itself. That's why kernel updates are security updates.

### Worked example: watching a program talk to the kernel

`strace` is a free Linux tool that prints the system calls a program makes. Create a small file and trace `cat` while it reads the file.

**Linux**

```bash
# Write one line of text into a new file, note.txt
echo "hello from Northstar" > note.txt
# Run cat note.txt under strace, printing only the openat, read and write system calls; 2>&1 sends strace's error output into the pipe, and tail -n 6 keeps the last 6 lines
strace -e trace=openat,read,write cat note.txt 2>&1 | tail -n 6
```

`-e trace=openat,read,write` tells strace to print only those three system calls and skip the rest. The `|` is a pipe: it feeds the output of the command on its left into the command on its right. The full trace runs to about 35 lines while `cat` loads its libraries and language settings. strace writes its trace to standard error, the error output; `2>&1` sends that into the pipe along with the normal output, and `tail -n 6` keeps the last six lines, the ones for the file itself. A real run:

```text
openat(AT_FDCWD, "note.txt", O_RDONLY)  = 3
read(3, "hello from Northstar\n", 131072) = 21
write(1, "hello from Northstar\n", 21hello from Northstar
)  = 21
read(3, "", 131072)                     = 0
+++ exited with 0 +++
```

Read it line by line:

1. `openat(... "note.txt", O_RDONLY) = 3`: `cat` asked the kernel to open `note.txt` for reading (`O_RDONLY` means read-only). `AT_FDCWD` tells the kernel that a name with no folder in front of it is in the current folder. The kernel checked permissions, agreed, and returned `3`, a **file descriptor**: a small number the kernel gives a process to refer to an open file.
2. `read(3, ...) = 21`: `cat` asked to read up to 131072 bytes from descriptor 3. The last number in the brackets is the most `cat` will accept in one go, not the size of the file. The kernel returned 21 bytes, the text plus a newline.
3. `write(1, ...)`: `cat` asked the kernel to write those bytes to descriptor 1, standard output. The text appears in the middle of the trace line, and the result `= 21` lands on the next line, because both go to the same place.
4. `read(3, "", ...) = 0`: the next read returned 0 bytes, which means the end of the file. The last line says `cat` exited with status 0, success.

`cat` never touched the disk or the screen itself. It asked, and the kernel did the work.

Now ask for something you aren't allowed to read. On Linux, `/etc/shadow` holds password hashes, scrambled forms of each account's password that Module 9 explains, and only privileged accounts can read it.

**Linux**

```bash
# Trace only the openat calls while cat tries to read /etc/shadow (password hashes), and keep the last 3 lines
strace -e trace=openat cat /etc/shadow 2>&1 | tail -n 3
```

The last three lines of a real run:

```text
openat(AT_FDCWD, "/etc/shadow", O_RDONLY) = -1 EACCES (Permission denied)
cat: /etc/shadow: Permission denied
+++ exited with 1 +++
```

The kernel returned `-1` with the error `EACCES`, permission denied. `cat` then printed its usual message, `cat: /etc/shadow: Permission denied`, and exited with status 1. Any status other than 0 means the program is reporting a failure. The refusal didn't come from `cat` being polite. It came from the kernel, and `cat` had no other way in.

To see how many system calls even a tiny program makes, add `-c` for a summary. `> /dev/null` throws away `cat`'s normal output so it doesn't clutter the screen, `-o summary.txt` saves strace's report in a file, and `tail -n 1` shows its last line, the totals:

**Linux**

```bash
# Count the system calls cat makes (-c) and save that summary in summary.txt (-o); > /dev/null throws away cat's own output
strace -c -o summary.txt cat note.txt > /dev/null
# Show the last line of the summary: the totals
tail -n 1 summary.txt
```

The last line of a real run:

```text
100.00    0.001622          13       118        14 total
```

The first three numbers are time measurements. Read the fourth and fifth: the number of calls and the number of calls that failed. Printing one short file took 118 system calls on this machine, 14 of which returned errors. Most of the errors are normal: the program loader looks for files in several places and expects some to be missing. That's worth remembering when you read logs later in the course. An error isn't automatically suspicious.

### Check your understanding

1. A classmate thinks running a program as administrator lets it read any process's memory directly. Explain what actually stops it.
2. In the `/etc/shadow` trace, which part of the system made the decision to refuse, and how can you tell from the output?
3. A manager asks why kernel updates are treated as urgent security patches. Explain it to them.

## PATH, environment and dependencies

### The problem

You type `ls` and a program runs. But there's no program called `ls` in your current folder. Somewhere, a rule turned the word `ls` into a specific file, such as `/usr/bin/ls`. The same thing happens when a program needs a shared library. If you don't know the rule, you can't tell whether the file that ran is the one you meant.

### The environment

Every process carries a set of named text values called its **environment**, made of **environment variables**: name and value pairs such as `HOME=/home/analyst` or `LANG=C.UTF-8`. A process passes a copy of its environment to every program it starts. That's how settings flow from your login shell to everything you run, and also how a bad setting spreads.

You can list the environment with `env`, or print one variable with `echo $NAME`. The `$` in front of a name means "the value of this variable"; without it, `echo PATH` just prints the word PATH.

**Linux**

```bash
# Print the PATH variable: the list of folders the shell searches for commands
echo $PATH
```

You'll get one long line of folder names. The next section explains how to read it.

### PATH and command search

**PATH** is the environment variable that lists the folders a shell searches for commands, separated by colons on Linux and semicolons on Windows. When you type a command name with no slash in it, Bash checks three things before it looks at PATH. First it expands an alias if there is one: a nickname, set up by you or by your system's startup files, that stands for a longer command. Then it looks for a shell function with that name, and then for a builtin, a command that is part of Bash itself, such as `cd`. Only if none of those match does Bash look for a file. It checks a table of commands it has already found and, if the name isn't there, searches the PATH folders *in order* and runs the first executable file with that name. If none matches, you get "command not found."

Three consequences follow:

- **Order matters.** If two folders both contain a `python3`, the earlier folder wins.
- **The search is only as trustworthy as the folders.** If a folder early in PATH is writable by an ordinary user, anyone who can write there can put a file named `ls` or `sudo` in it and have it run in place of the real one. This is often called **PATH hijacking**, and defenders check for it by looking at the order and permissions of PATH folders.
- **An empty entry means the current folder.** Bash reads a colon at the very start of PATH, a colon at the very end, or two colons in a row as "the folder you're in right now". A single `.` as an entry means the same thing. Either one makes Bash search whatever folder you happen to be working in, including a downloads folder full of other people's files. Treat an empty entry or a `.` in PATH as a finding.

Use `type -a` in Bash to see every match in search order, including an alias or a builtin. The first line is what will run. In an everyday Ubuntu terminal, `type -a ls` may list an alias first; the file lines under it are the PATH matches.

### Libraries and the dynamic linker

Most programs don't contain all their own code. They use **shared libraries**: files of common code, such as the C library, that many programs load at run time. On Linux, a program called the **dynamic linker** (`ld.so`) finds and loads a program's libraries before it starts.

For a library named without a slash, the Linux manual gives this search order:

1. Folders built into the program (`DT_RPATH`) when it has no `DT_RUNPATH`.
2. The `LD_LIBRARY_PATH` environment variable.
3. Folders built into the program as `DT_RUNPATH`.
4. The cache file `/etc/ld.so.cache`, a prebuilt list of the libraries already found in the system's configured library folders.
5. The default folders `/lib` and `/usr/lib`.

The same rule applies here as for PATH: whoever controls an early folder controls what loads. Linux has one built-in protection worth knowing. For programs that run with more privilege than the user who starts them, such as set-user-ID programs (programs marked to run with the identity of the file's owner, often root, instead of the person who starts them; Module 3 covers this), the dynamic linker runs in a **secure-execution mode** that ignores `LD_LIBRARY_PATH`. Otherwise any user could make a privileged program load their library.

There is one more variable to know. `LD_PRELOAD` names libraries to load before all others, so code in them can stand in for functions the program expected to get from its normal libraries. Secure-execution mode restricts `LD_PRELOAD` too, but for an ordinary program anyone who can set that variable in the program's environment gets their code loaded into it. Defenders treat an unexpected `LD_PRELOAD` or `LD_LIBRARY_PATH` value as something that needs an explanation.

Windows has the same idea, called the **DLL search order**: the list of places Windows checks when a program loads a dynamic-link library (DLL) by name instead of full path. Microsoft's documentation lists the application's own folder early in the order and the PATH folders last, and it notes that if an attacker can write to any folder in the search, they can plant a malicious DLL there. Microsoft's separate security guidance for developers is to load DLLs by full path wherever possible. Windows also has a **Safe DLL search mode**, enabled by default, which moves the current folder later in the search so that a file sitting in whatever folder you're working in is less likely to be loaded.

You can list a Linux program's libraries with `ldd`:

**Linux**

```bash
# List the shared libraries /bin/ls loads, and where each one was found
ldd /bin/ls
```

Real output:

```text
	linux-vdso.so.1 (0x000071c0fd806000)
	libselinux.so.1 => /lib/x86_64-linux-gnu/libselinux.so.1 (0x000071c0fd7a4000)
	libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x000071c0fd400000)
	libpcre2-8.so.0 => /lib/x86_64-linux-gnu/libpcre2-8.so.0 (0x000071c0fd70a000)
	/lib64/ld-linux-x86-64.so.2 (0x000071c0fd808000)
```

Each line with `=>` is a library name and the file it was found in. The first line, `linux-vdso.so.1`, shows no file because it isn't loaded from the disk: it's a small library the kernel itself places in every program's memory. `libc.so.6` is the C library, `/lib64/ld-linux-x86-64.so.2` is the dynamic linker itself, and the numbers are memory addresses that change on every run. One caution from the `ldd` manual: some versions of `ldd` may run the program to get this list, so you should never use `ldd` on an untrusted file. For an unknown file, the manual suggests `objdump -p` instead.

### Worked example: auditing a PATH

A Northstar lab machine is acting strangely: `ls` sometimes prints an odd message. You check which `ls` runs. To show the problem safely, this example builds a harmless fake `ls` in `/tmp/demo` that only prints a message, then puts that folder first in PATH for a single command.

**Linux**

```bash
# Make the folder /tmp/demo (-p: no error if it already exists)
mkdir -p /tmp/demo
# Write a two-line script named ls into it that only prints a message
printf '#!/bin/sh\necho "this is NOT the real ls"\n' > /tmp/demo/ls
# Mark the fake ls as executable, so the shell will treat it as a command
chmod +x /tmp/demo/ls
# For this one command only, put /tmp/demo first in PATH and start a second Bash (bash -c) that lists every ls it can find (type -a), then runs ls
PATH="/tmp/demo:/usr/bin:/bin" bash -c 'type -a ls; ls'
```

Line by line: `mkdir -p` makes the folder. `printf ... > /tmp/demo/ls` writes a two-line script into a file named `ls`. The script's first line, `#!/bin/sh`, says which program should run the rest of the file, and its second line prints the message. `chmod +x` marks the file as executable, which the shell requires before it will treat a file as a command. In the last line, `PATH="..."` written in front of a command sets PATH for that one command only, so your real PATH never changes. `bash -c '...'` starts a second Bash that runs the commands inside the quotes and then exits, and the `;` separates the two commands.

Real output:

```text
ls is /tmp/demo/ls
ls is /usr/bin/ls
ls is /bin/ls
this is NOT the real ls
```

`type -a` lists three files named `ls`, in search order. Because `/tmp/demo` comes first, the fake one ran. Now put the same folder last:

**Linux**

```bash
# Now put /tmp/demo last in PATH and list the ls matches again
PATH="/usr/bin:/bin:/tmp/demo" bash -c 'type -a ls'
```

```text
ls is /usr/bin/ls
ls is /bin/ls
ls is /tmp/demo/ls
```

Same files, different order, and now the real `ls` wins.

The audit a defender runs is the same reasoning written down:

1. **List the PATH folders in order:** `echo "$PATH" | tr ':' '\n'`.
2. **Check who can write to each one:** `stat -c "%A %U %n" <folder>` prints the folder's permission string, its owner and its name. After a leading `d` for a folder, the string has three groups of three characters: what the owner may do, what the folder's group may do, and what everyone else may do. A `w` means "may write", which for a folder means "may add files". A `w` in the second or third group means people other than the owner can put files there. Module 3 covers permissions in full. System folders such as `/usr/bin` should be writable only by the administrator account (root on a normal install).
3. **Flag any folder that an ordinary user can write to and that comes before the system folders.** Personal script folders are fine at the *end* of PATH, never at the start. `/tmp`, which every user can write to, should never be in PATH at all.
4. **Fix it at the source:** find the startup file or setting that adds the folder, and change the order or remove it.

Here is step 2 on two folders, one that should be safe and one that never is:

**Linux**

```bash
# Print the permission string (%A), owner (%U) and name (%n) of /usr/bin and /tmp
stat -c "%A %U %n" /usr/bin /tmp
```

```text
drwxr-xr-x root /usr/bin
drwxrwxrwt root /tmp
```

Compare the two lines. `/usr/bin` should be owned by root with a `w` only in the first group. `/tmp` should show a `w` in all three groups, which is why it must never be in PATH. The `t` at the very end of its string is a separate setting that Module 3 explains.

Then clean up the demo with `rm -r /tmp/demo`. `rm -r` deletes a folder and everything in it without asking, so type the path exactly.

### Check your understanding

4. A colleague runs `backup` and gets an old version, though a newer one is installed in another PATH folder. Explain why, and how they can see which one runs.
5. Explain to a classmate what could go wrong if the dynamic linker honored `LD_LIBRARY_PATH` for set-user-ID programs.
6. A lab account's PATH starts with `.`, as in `.:/usr/local/bin:/usr/bin:/bin`. Explain to its owner how that could be abused and what to change.

## Common mistakes

**Thinking administrators run in kernel mode.** Running as root or Administrator gives a *user* more permission, but their programs still run in user mode and still ask the kernel through system calls. The kernel just says yes more often.

**Treating every failed system call as an attack.** In the `strace -c` example, a harmless `cat` produced 14 errors while looking for files that weren't there. Errors are often normal. Look at *which* call failed and on *what* before you raise an alarm.

**Putting a personal or writable folder first in PATH.** It's tempting to prepend a scripts folder so your tools win. If anyone else can write to that folder, their file wins instead. Put personal folders at the end, and keep writable folders like `/tmp` out entirely.

**Trusting the command name.** `ls` means "an alias or function named `ls` if there is one, otherwise the first `ls` in PATH," not "the real `ls`." When something behaves oddly, check with `type -a` (or `Get-Command` in Windows PowerShell) before trusting the output.

**Running `ldd` on untrusted files.** Its own manual warns it may execute the program. Use `objdump -p` for files you don't trust.

## Try it

This exercise takes about 70 minutes. Use your WSL2 terminal or a Linux guest in your lab. No part needs administrator rights, and no part changes your real PATH. Keep a notes file open as you go: Part 8 turns your notes into an evidence note.

**Part 1: List your PATH in order**

Purpose: order decides which file runs, so the first thing an audit needs is the folders in the order the shell searches them.

Do: run this. `tr ':' '\n'` swaps every colon for a line break.

**Linux**

```bash
# Print PATH with each : turned into a line break (tr), so you get one folder per line
echo "$PATH" | tr ':' '\n'
```

Expected: one folder per line, with Linux system folders such as `/usr/bin` near the top. On WSL2 you'll also see Windows folders under `/mnt/c/` after the Linux ones. Copy the list into your notes in order.

If it differs: an empty line in the output means PATH has an empty entry, and a line holding only `.` means the same thing: the current folder is being searched. Record its position as a finding. If everything prints on one line, the quotes or the backslash were mistyped; copy the command again.

**Part 2: Check who can write to each folder**

Purpose: a folder in PATH is only a problem if someone other than the administrator can put files in it. This finds those folders.

Do: run this. The `while read -r folder` loop takes the list from Part 1 one line at a time and runs `stat` on each folder.

**Linux**

```bash
# For each PATH folder, one per line, read its name into folder and print its permissions, owner and name with stat
echo "$PATH" | tr ':' '\n' | while read -r folder; do stat -c "%A %U %n" "$folder"; done
```

Expected: one line per folder showing the permission string, the owner and the name. Linux system folders should be owned by root with a `w` only in the first group of three. On WSL2 many `/mnt/c/` folders show `drwxrwxrwx`, because WSL shows your Windows account's rights for user, group and other. In your notes, mark every folder with a `w` in the second or third group, and write down whether it comes before or after the Linux system folders.

If it differs: an error line saying a file or folder doesn't exist means PATH names a folder that isn't there. Note it as clutter to remove. A line that starts with `l` in place of `d` is a link, a pointer to another folder; the link's own permissions aren't used, so check the folder it points to.

**Part 3: See what a command name really runs**

Purpose: confirm that the first match wins, and that not every command is a file.

Do:

**Linux**

```bash
# List every match for python3, in the order the shell finds them (the first one runs)
type -a python3
# Do the same for cd
type -a cd
```

Expected: for `python3`, one or more lines naming files, and the first line is the one that runs. For `cd`, a line that names no file at all. Record both and write one sentence on what's different about `cd`.

If it differs: if `python3` isn't found on your machine, use `type -a ls`. If the first line talks about an alias, that alias is what runs when you type the name, and the file lines under it are the PATH matches.

**Part 4: Prove the order rule with a controlled test**

Purpose: [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5) taught you to change one thing and watch the result. Here the one thing is the position of a folder in PATH. The fake command only prints a message.

Do: build a harmless fake `date` in a folder of your own, then run `date` with that folder first and with it last.

**Linux**

```bash
# Make a practice folder, pathlab, in your home folder
mkdir -p ~/pathlab
# Write a fake date script into it that only prints a message
printf '#!/bin/sh\necho "fake date from pathlab"\n' > ~/pathlab/date
# Make the fake date executable
chmod +x ~/pathlab/date
# With pathlab FIRST in PATH for this command only, list every date match and run date
PATH="$HOME/pathlab:$PATH" bash -c 'type -a date; date'
# With pathlab LAST in PATH, show only the first date match (head -n 1) and run date
PATH="$PATH:$HOME/pathlab" bash -c 'type -a date | head -n 1; date'
# Delete the practice folder and everything in it (-r)
rm -r ~/pathlab
```

Expected: with the folder first, `type -a` lists your `pathlab` file above the real ones and the fake message prints. With the folder last, the first match is the real `date` and you get the real date and time. The files never changed; only the order did.

If it differs: if the real date prints both times, the fake file wasn't created or isn't executable. Run the first three lines again and check for typing slips in the file name. If you stopped part way, run `rm -r ~/pathlab` so the folder isn't left behind, and run `echo "$PATH"` to confirm `pathlab` isn't in your real PATH.

**Part 5: Read a system call that succeeded**

Purpose: practice finding one request and its answer in a real trace.

Do:

**Linux**

```bash
# Trace only the openat calls while cat prints /etc/hostname
strace -e trace=openat cat /etc/hostname
```

Expected: several `openat` lines while the loader opens libraries, then one that names `/etc/hostname`, then your machine's name and the `exited` line. Write down the number after `=` on the `/etc/hostname` line.

If it differs: if the shell says the `strace` command isn't found, it isn't installed. Install it as shown in Before you start if you have administrator rights. If you don't, or if strace says it isn't allowed to trace (some browser terminals block it), answer parts 5 and 6 from the real traces in the first worked example and say in your note that you did.

**Part 6: Tell a refusal from an ordinary failure**

Purpose: both of these commands fail, but only one is the kernel saying "you may not". An analyst has to tell the two apart.

Do:

**Linux**

```bash
# Trace the openat call when cat tries to read /etc/shadow; keep the last 3 lines
strace -e trace=openat cat /etc/shadow 2>&1 | tail -n 3
# Trace the openat call for a file that does not exist; keep the last 3 lines
strace -e trace=openat cat /etc/northstar-missing 2>&1 | tail -n 3
```

Expected: each `openat` line ends in `-1` followed by an error name and a short description, and each command exits with a status other than 0. The two error names are different. Write down both names, and say which one is the kernel refusing you and which one is the kernel reporting that there's nothing to open.

If it differs: if the first command prints the contents of `/etc/shadow`, you're working as the administrator account. Close that terminal and repeat the exercise as an ordinary user.

**Part 7: Check the library search for the same weakness**

Purpose: libraries are found by a search order too, so the audit isn't finished until you've looked at it.

Do: run these. `${NAME:-not set}` prints the variable's value, or the words `not set` if the variable is empty or missing. The folder in the last line is the one where `ldd /bin/ls` found its libraries earlier in this lesson.

**Linux**

```bash
# Print LD_LIBRARY_PATH, or the words not set if it is empty or missing
echo "LD_LIBRARY_PATH=${LD_LIBRARY_PATH:-not set}"
# Print LD_PRELOAD the same way
echo "LD_PRELOAD=${LD_PRELOAD:-not set}"
# Print the permissions, owner and name of the folder ldd found the libraries in
stat -c "%A %U %n" /lib/x86_64-linux-gnu
```

Expected: on a fresh Ubuntu install both variables print `not set`, and the library folder is owned by root with a `w` only in the first group.

If it differs: a value in either variable isn't proof of an attack, because some software sets them on purpose. It does need an explanation: note the value, then run `stat -c "%A %U %n"` on each folder or file it names and record who can write there. If `stat` says the library folder doesn't exist, your machine isn't a 64-bit Intel or AMD one; run `ldd /bin/ls` and use the folder shown after `=>`.

**Part 8: Write the evidence note**

Purpose: an audit nobody can read or repeat didn't happen. This turns your notes into something a teammate could act on, in the form you learned in [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6).

Do: write five to eight lines. Give the date, time and time zone, the machine you checked, the commands you ran, what you observed in Parts 1, 2 and 7, what you conclude (is this PATH safe?), and the fix for each finding: move the folder to the end, or remove it.

Expected: a note that names each risky folder with its position and permission string, and that someone else could check by running the same commands.

If it differs: if you found nothing risky, say so and list what you checked. "No finding" backed by evidence is a valid result.

## Summary

- The kernel is the core of the operating system; it runs in kernel mode with full access, while every ordinary program runs in restricted user mode.
- Programs reach files, memory, devices and other processes only through system calls, and the kernel checks each one.
- `strace` shows the system calls a program makes; a refused request appears as an error such as `EACCES`.
- Every process has an environment of variables, passed to the programs it starts.
- PATH decides which program a command name runs: the first match, in folder order, wins.
- Shared libraries are found by search orders too: `ld.so` on Linux and the DLL search order on Windows.
- A writable folder early in any search order lets someone else's file run instead of the real one; defenders audit order and permissions.

### Key terms

- **Kernel:** The core of the operating system, which manages memory, processes, files and hardware for every other program.
- **Kernel mode:** The privileged processor level where code can run any instruction and access all memory and hardware.
- **User mode:** The restricted processor level where ordinary programs run, limited to their own memory and unable to touch hardware directly.
- **System call:** A defined request from a user-mode program asking the kernel to do something on its behalf.
- **File descriptor:** A small number the kernel gives a process to refer to an open file or other resource.
- **Environment:** The set of named text values a process carries and passes to the programs it starts.
- **Environment variables:** The name and value pairs that make up a process's environment.
- **PATH:** The environment variable listing the folders a shell searches, in order, for commands.
- **PATH hijacking:** Getting a malicious file run in place of a real command by placing it in a folder searched earlier in PATH.
- **Shared libraries:** Files of common code that many programs load when they run.
- **Dynamic linker:** The program (`ld.so` on Linux) that finds and loads a program's shared libraries before it runs.
- **Secure-execution mode:** A dynamic linker mode for programs with raised privileges that ignores risky settings such as `LD_LIBRARY_PATH`.
- **DLL search order:** The list of places Windows checks, in order, when a program loads a dynamic-link library by name.
- **Safe DLL search mode:** A Windows setting, on by default, that moves the current folder later in the DLL search order.

## Check your answers

1. **Because the processor enforces user mode.** Administrator is a permission level for the user, not a processor mode. The program still runs in user mode, so it can only reach other processes' memory by asking the kernel, which checks the request.
2. **The kernel.** The `openat` call returned `-1 EACCES (Permission denied)`. That return value comes from the kernel; `cat` only printed the message afterward.
3. **Because the kernel enforces every other control.** A bug in the kernel can let a program bypass permission checks entirely, so fixing kernel bugs closes holes beneath every other defense.
4. **The one in the folder that comes first in PATH.** Check with `type -a backup` in Bash; the first line is the one that runs.
5. **To stop users from making privileged programs load their own libraries.** Without it, anyone could point a set-user-ID program at a library they wrote and have it run with raised privileges.
6. **The `.` puts the current folder first in the search.** Any file named like a common command in whatever folder the user is working in, such as a shared or downloads folder, runs in place of the real one. Remove the `.` entry. To run a program from the current folder on purpose, type `./name`: a name with a slash in it is never searched for.

**Try it answers.**

1. Your list will vary. A typical safe PATH has system folders such as `/usr/local/bin`, `/usr/bin` and `/bin`, and any personal folder at the end. An empty line or a `.` is a finding wherever it appears, because it puts the current folder in the search.
2. On a normal install, system folders are owned by root and show `drwxr-xr-x`: only the owner can write. A folder showing `drwxrwxrwx` early in PATH is a finding. On WSL2 Ubuntu 24.04 the real run showed the ten Linux folders first, all owned by root and writable only by root (`/sbin` and `/bin` show `lrwxrwxrwx` because they are links to `/usr/sbin` and `/usr/bin`; a link's own permissions aren't used). Then came 33 Windows folders: 7 were `drwxrwxrwx` and 4 didn't exist. A writable folder at the end is lower risk than one at the start, because the Linux folders are searched first. Setting `appendWindowsPath=false` in `/etc/wsl.conf` removes the Windows folders.
3. The real run printed `python3 is /usr/bin/python3` and `python3 is /bin/python3` (one file found twice, because `/bin` links to `/usr/bin`), and `cd is a shell builtin`. `cd` isn't a file at all: Bash runs it itself, so no PATH folder can replace it.
4. With `pathlab` first, the fake file is the first match and its message prints in place of the date. With `pathlab` last, the first match is the real `date`. A real run of the two test lines:

    **Linux**

    ```bash
    # pathlab first: list every date match and run date
    PATH="$HOME/pathlab:$PATH" bash -c 'type -a date; date'
    # pathlab last: show only the first date match and run date
    PATH="$PATH:$HOME/pathlab" bash -c 'type -a date | head -n 1; date'
    ```

    ```text
    date is /home/learner/pathlab/date
    date is /usr/bin/date
    date is /bin/date
    fake date from pathlab
    date is /usr/bin/date
    Thu Nov 12 22:25:22 UTC 2026
    ```

    The last line of that output is the real date and time, so it differs on every run. The lesson for the audit: a folder you can write to is harmless at the end of PATH and dangerous at the start.
5. Look for a line like `openat(AT_FDCWD, "/etc/hostname", O_RDONLY) = 3`. The number after `=` is the file descriptor; 3 is common, because 0, 1 and 2 are already used for input, output and errors.
6. The `/etc/shadow` trace ends as it did in the worked example: `openat` returned `-1 EACCES (Permission denied)` and `cat` exited with 1. That one is the refusal: the file exists and the kernel checked your identity and said no. The missing file gives a different error name, `ENOENT`, which the manual describes as the named file not existing. Nothing was refused there, because there was nothing to open. A real run of the second command:

    **Linux**

    ```bash
    # Trace the openat call for a file that does not exist; keep the last 3 lines
    strace -e trace=openat cat /etc/northstar-missing 2>&1 | tail -n 3
    ```

    ```text
    openat(AT_FDCWD, "/etc/northstar-missing", O_RDONLY) = -1 ENOENT (No such file or directory)
    cat: /etc/northstar-missing: No such file or directory
    +++ exited with 1 +++
    ```

    When you read logs later, a burst of `EACCES` on sensitive files deserves a look. A scattering of `ENOENT` is usually a program looking in several places.
7. A real run:

    **Linux**

    ```bash
    # Print LD_LIBRARY_PATH, or not set if it is empty or missing
    echo "LD_LIBRARY_PATH=${LD_LIBRARY_PATH:-not set}"
    # Print LD_PRELOAD the same way
    echo "LD_PRELOAD=${LD_PRELOAD:-not set}"
    # Print the permissions, owner and name of the library folder
    stat -c "%A %U %n" /lib/x86_64-linux-gnu
    ```

    ```text
    LD_LIBRARY_PATH=not set
    LD_PRELOAD=not set
    drwxr-xr-x root /lib/x86_64-linux-gnu
    ```

    Neither variable set, and a library folder only root can write to, means the library search on this machine has no early folder an ordinary user controls. If either variable had a value, the finding would be the value, the file that sets it, and who can write to the places it names.
8. A strong note names each risky folder, its position and permissions, and the fix: move it to the end, or remove it from PATH. It also says when and where the check was done and which commands produced each observation, so a teammate can repeat it.

## Sources and further reading

Sources and facts checked as of October 29, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it. Every command in the teaching sections and the commands behind Try it answers 2, 3 and 5 were run on WSL2 Ubuntu 24.04 as the user `learner` on November 8, 2026; the outputs and figures are from that run. The `stat` output in the PATH audit example and the outputs in Try it answers 4, 6 and 7 are from a run on the same system on November 12, 2026. The WSL PATH setting is from Microsoft Learn, [Advanced settings configuration in WSL](https://learn.microsoft.com/en-us/windows/wsl/wsl-config) (`appendWindowsPath`, default true; accessed November 8, 2026).


- Linux man-pages, [syscalls(2)](https://man7.org/linux/man-pages/man2/syscalls.2.html) (system calls and C library wrappers), accessed October 29, 2026.
- Linux man-pages, [ld.so(8)](https://man7.org/linux/man-pages/man8/ld.so.8.html) (library search order, secure-execution mode), accessed October 29, 2026.
- Linux man-pages, [ldd(1)](https://man7.org/linux/man-pages/man1/ldd.1.html) (warning about untrusted executables), accessed October 29, 2026.
- GNU Bash Reference Manual, [Command Search and Execution](https://www.gnu.org/software/bash/manual/html_node/Command-Search-and-Execution.html), accessed October 29, 2026.
- Microsoft Learn, [Dynamic-link library search order](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order) (search order, safe DLL search mode), accessed October 29, 2026.
- Microsoft Learn, [Dynamic-Link Library Security](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-security) (guidance to give a fully qualified path wherever possible; safe DLL search mode on by default), accessed November 12, 2026.
- GNU Bash Reference Manual, [Bourne Shell Variables](https://www.gnu.org/software/bash/manual/html_node/Bourne-Shell-Variables.html) (PATH; an empty entry means the current folder), accessed November 12, 2026.
- GNU Bash Reference Manual, [Aliases](https://www.gnu.org/software/bash/manual/html_node/Aliases.html) (the first word of a command is checked for an alias), accessed November 12, 2026.
- Linux man-pages, [open(2)](https://man7.org/linux/man-pages/man2/open.2.html) (`AT_FDCWD`, `O_RDONLY`, file descriptor return value, `EACCES` and `ENOENT`), accessed November 12, 2026.
- Linux man-pages, [vdso(7)](https://man7.org/linux/man-pages/man7/vdso.7.html) (the library the kernel maps into every program), accessed November 12, 2026.
- Further reading: Linux man-pages, [strace(1)](https://man7.org/linux/man-pages/man1/strace.1.html).

---

Previous: [Processes, threads and memory](02-03_processes-and-memory.md) (Lesson 2.3)

[Module 2 overview](00_Module_overview.md)

Next: [Files and filesystems](02-05_filesystems.md) (Lesson 2.5)

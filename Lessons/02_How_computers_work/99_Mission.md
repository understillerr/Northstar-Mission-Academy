# Mission 2: Trace a program from a file on disk to a running process

Module 2: How computers work

## Briefing

Northstar's incident responders keep saying the same thing in handoffs: "We found a suspicious process. Where did it come from, and what is it touching?" Before you can answer that about something suspicious, you need to be able to answer it about something ordinary.

Your assignment: take one harmless program on your Linux system, trace it from the file on disk to the running process, and document every link in the chain with evidence. By the end, you'll have a reusable checklist for the question responders ask most often.

Plan for about two hours. You'll work in your WSL2 terminal from Mission 1 or in the Linux guest from your lab; the commands are the same in both.

## Before you start

This Mission uses only what Modules 1 and 2 taught. Reread these if anything below is unfamiliar:

- [How computers represent data](02-01_data-representation.md) (Lesson 2.1): hexadecimal and reading raw bytes.
- [Processes, threads and memory](02-03_processes-and-memory.md) (Lesson 2.3): process IDs, `/proc`, and memory maps.
- [The kernel boundary](02-04_kernel-and-syscalls.md) (Lesson 2.4): PATH, shared libraries and system calls.
- [Files and filesystems](02-05_filesystems.md) (Lesson 2.5): inodes, links and `stat`.
- [Boot and hardware trust](02-06_boot-trust.md) (Lesson 2.6): what the firmware and boot chain verify before any program runs.
- [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6): evidence notes and text diagrams.

This Mission runs no attack tools. Mission 1 left your VirtualBox guest on host-only, which has no internet. That's fine for every task here unless you need to install `strace` (task 5): then shut the guest down, switch Adapter 1 to NAT, the VirtualBox network setting that lets the guest reach the internet through your host, install it, and switch back to host-only afterward. Take a snapshot named `03-before-mission-2` first anyway: it's a good habit. WSL2 has no snapshots, and nothing here changes it beyond installing `strace`.

The program you'll trace is `sleep`, which does nothing except wait. That's the point: a quiet process you start yourself, so every observation is yours to explain.

## Your tasks

Record each command and its real output in your notes as you go, with the time and your time zone.

1. **Find the file.** Find out which file runs when you type `sleep`, and look at its metadata.

    **Linux**

    ```bash
    # List everything the shell could run under the name sleep, in the order it would try them
    type -a sleep
    # Long-list (-l) the sleep that really runs, with its inode number (-i); $(command -v sleep) pastes in its full path
    ls -li "$(command -v sleep)"
    # Show the inode details of that file: size, links, owner, permissions and timestamps
    stat "$(command -v sleep)"
    ```

    `type -a sleep` lists everything your shell could run under the name `sleep`, in the order it would try them. `command -v sleep` prints only the first, the one that really runs. Writing `"$(command -v sleep)"` tells the shell to run that command first and paste its answer into the line, so `ls` and `stat` receive the full path without you typing it. In `ls -li`, `-l` asks for the long listing and `-i` puts the inode number at the start of the line.

    Record the full path, the inode number, the owner, the permissions and the modification time. If `type -a` lists two paths, such as `/usr/bin/sleep` and `/bin/sleep`, run `ls -ld /bin` (`-d` lists the folder itself and not what's inside it) and explain the relationship using what [Files and filesystems](02-05_filesystems.md) (Lesson 2.5) taught about links.

    Expected: every line from `type -a` names a file path. The inode number at the start of the `ls -li` line equals the `Inode:` field in `stat`, and the owner is `root`. The `ls -ld /bin` line starts with the letter `l` and ends with the name `/bin` really leads to.

    If it differs: if the first line of `type -a` isn't a path under `/usr/bin` or `/bin`, stop and write down exactly what it says. Something earlier in your PATH answers to the name `sleep`. That's the PATH hijacking pattern from [The kernel boundary](02-04_kernel-and-syscalls.md) (Lesson 2.4), and it's a finding to explain, not a failure. If the two inode numbers differ, you ran `ls` and `stat` on different paths: run both again.
2. **Identify the file type from its bytes.** Look at the first 16 bytes in hexadecimal:

    **Linux**

    ```bash
    # Take the first 16 bytes of the sleep program file and show them as a hex dump (xxd)
    head -c 16 "$(command -v sleep)" | xxd
    ```

    `head -c 16` prints only the first 16 bytes of the file. The `|` between the two commands is a pipe: it hands those bytes to `xxd`, which prints them as a hex dump.

    Using what [How computers represent data](02-01_data-representation.md) (Lesson 2.1) taught about file signatures, say what kind of file this is and which bytes prove it.

    Expected: the first four bytes are `7f 45 4c 46`. The last three of those are the ASCII letters E, L and F, and `xxd` shows them in its right-hand column. This is the signature of ELF, the file format Linux uses for compiled programs and shared libraries. The fifth byte is `02` for a 64-bit program, and the sixth is `01` when the file stores its numbers little-endian ([How computers represent data](02-01_data-representation.md) (Lesson 2.1)).

    If it differs: if the dump starts `23 21`, the ASCII characters `#!`, the name leads to a text script and not a compiled program. Record the bytes you got and go back to task 1 to check which file you're reading.
3. **List its dependencies.** Find the shared libraries the program needs:

    **Linux**

    ```bash
    # List the shared libraries sleep loads and where each one was found
    ldd "$(command -v sleep)"
    ```

    Record each library and where it was found.

    Expected: one line per library. The `libc.so.6` line has `=>` followed by the file it was found in. Two lines have no file after `=>` or no `=>` at all, and your notes should say why. `linux-vdso.so.1` isn't a file: the kernel itself places this small library in the memory of every process, so there's nothing on disk to find. The line that is a full path ending in `ld-linux-x86-64.so.2` (`ld-linux-aarch64.so.1` on an ARM computer) is the dynamic linker from [The kernel boundary](02-04_kernel-and-syscalls.md) (Lesson 2.4), the program that loads the others. The hexadecimal number in brackets on each line is the address it was loaded at. ASLR ([Processes, threads and memory](02-03_processes-and-memory.md) (Lesson 2.3)) changes it on every run, so yours won't match anyone else's.

    If it differs: more libraries than these is fine; record them all. A line saying a library was not found isn't fine for a system program: record it and don't go on until you can explain it.

    `ldd` is safe here only because `sleep` is a trusted system file you just identified. For a process you didn't start, never run `ldd` on its file ([The kernel boundary](02-04_kernel-and-syscalls.md) (Lesson 2.4)): read the library lines from `/proc/PID/maps` (task 4), or use `objdump -p FILE | grep NEEDED` if the binutils package, which provides `objdump`, is installed. That command reads the list of needed libraries out of the file without running anything. It lists only the libraries the file names directly, not the ones those libraries need in turn, so it can show fewer lines than `ldd`.
4. **Start the process and find it.** Start `sleep` in the background and capture its process ID:

    **Linux**

    ```bash
    # Start sleep for one hour (3,600 seconds) in the background (&) so you get your prompt back
    sleep 3600 &
    # Print the process ID of that background job again ($!)
    echo $!
    ```

    `sleep 3600` waits for 3,600 seconds, which is one hour. That leaves you time to finish tasks 4 to 7 before the process ends by itself. The `&` at the end starts the program in the background, so you get your prompt back while it runs. The shell answers with a job number in square brackets and the new process ID. `echo $!` prints that process ID again: `$!` is the shell's name for the process ID of the last background command.

    Then, replacing `PID` with that number, inspect it:

    **Linux**

    ```bash
    # Show where /proc/PID/exe points: the program file this process runs (replace PID with the number)
    ls -l /proc/PID/exe
    # Print six fields from the process's status file (inside the quotes, | means "or")
    grep -E 'Name|State|PPid|Uid|Threads|VmRSS' /proc/PID/status
    # Print the memory map lines that mention sleep or a .so shared library (\. is a literal dot)
    grep -E "sleep|\.so" /proc/PID/maps
    ```

    `grep -E` prints only the lines that match a pattern. Inside the quotes, `|` means "or" (it isn't a pipe there), so the second command picks six fields out of the status file. In the third command, `\.so` means a literal dot followed by `so`, so it picks the map lines that mention `sleep` or a `.so` shared library file.

    Confirm that `/proc/PID/exe` points to the file from task 1. (If you check in the first instant after starting the process, it can briefly show your shell instead, because the shell hasn't finished replacing itself with the program yet. Wait a second and check again, and note what you saw.) Identify the process's parent, its user, its thread count and its memory use. In the memory map, find the lines that come from the program file and from each library in task 3.

    Expected: the `/proc/PID/exe` line ends with the path `command -v sleep` gave you in task 1. `Name` is `sleep`, `State` is `S (sleeping)` and `Threads` is 1. `PPid` is the process ID of the shell you typed the command into. `Uid` shows one number four times: the real, effective, saved and filesystem user IDs, which are all your own for a program you started the ordinary way. Check both claims:

    **Linux**

    ```bash
    # Print this shell's own process ID
    echo $$
    # Print your user ID number
    id -u
    ```

    ```text
    397
    1000
    ```

    `$$` is the shell's own process ID, and it should equal `PPid`. `id -u` prints your user ID number, and it should equal the `Uid` numbers. `id -un` prints the user name that goes with that number; put the name in your hand-in.

    In the memory map, several lines end in the path of the program file and several in each library file from task 3. In each group, one line has `x` in its permissions column: that region holds the instructions the CPU runs. The library paths here can start with `/usr/lib` where `ldd` printed `/lib` or `/lib64`. That's the same symbolic link pattern as `/bin` in task 1; match the lines by file name. `linux-vdso.so.1` is in the full map under the name `[vdso]`, which this `grep` doesn't match. Find it with `grep vdso /proc/PID/maps`.

    If it differs: an error saying there's no such file means you left the word `PID` in the command, mistyped the number, or the process has ended. Run `sleep 3600 &` again and use the new number. If `PPid` isn't your shell's process ID, record both numbers and say which window you started `sleep` from.
5. **Watch it cross the kernel boundary.** `strace` runs a program and prints every system call it makes. It's missing if the command below answers that `strace` was not found. In that case `sudo apt install strace` asks Ubuntu's package manager to download and install it with administrator rights, and it asks for your password first; Module 3 covers `sudo` and packages. If you can't install anything, or the account you use has no administrator rights, don't force it: use the task 5 route under "If your computer can't run a VM". Then trace a short run:

    **Linux**

    ```bash
    # Run sleep 1 under strace, showing only the execve, openat and clock_nanosleep system calls (-f also follows child processes)
    strace -f -e trace=execve,openat,clock_nanosleep sleep 1
    ```

    Each line of the trace is one system call: its name, its arguments in brackets, then `=` and the value the kernel returned. `-e trace=` limits the output to the calls you name. `-f` also follows any child processes; `sleep` starts none, so it changes nothing here.

    Find the `execve` call that starts the program, the `openat` calls that load its libraries, and the call where it actually waits. Match them to tasks 1, 3 and 4.

    Expected: the first line is `execve`, and its first argument is the full path from task 1. The `openat` lines come next, and not every one is a library. `/etc/ld.so.cache` is the index the dynamic linker reads to find where libraries are kept. The line whose path ends in `libc.so.6` is the library from task 3 being opened. Any later ones in a `locale` folder are language settings files, not code. A line ending `= -1 ENOENT` means the kernel answered that the file doesn't exist, which is normal when a program looks for an optional file. `clock_nanosleep` is the wait: the output stops at that line for one second. The last line reports that the process exited.

    You won't see an `openat` for the dynamic linker or for `linux-vdso.so.1`. The kernel loads the dynamic linker itself during `execve`, because the program file names it, and the vDSO never comes from a file. Write that in your hand-in next to those two libraries.

    This trace is of a second, one-second run of the same file, not of the process from task 4. Saying the task 4 process made the same calls is an inference ([Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5)), so label it as one.

    If it differs: if `strace` answers that it isn't permitted to trace, your environment blocks tracing. Treat that like a missing `strace` and record the message. If you see no `clock_nanosleep` line, check the spelling of the call names after `trace=`.
6. **Check what ran before your program.** Find out how your guest booted:

    **Linux**

    ```bash
    # Try to list /sys/firmware/efi, hiding any error (2>/dev/null); && prints "UEFI boot" if that worked, || prints the other message if not
    ls /sys/firmware/efi 2>/dev/null && echo "UEFI boot" || echo "No /sys/firmware/efi: this kernel did not boot through UEFI firmware it can see"
    ```

    `ls` tries to list the folder. `2>/dev/null` hides its error message if the folder is missing. `&&` runs the first `echo` only if `ls` succeeded, and `||` runs the second `echo` only if it didn't.

    Record the result, and explain in one sentence what that means for which parts of the boot chain could have been verified. A missing folder doesn't prove a legacy BIOS boot: in WSL2 and many VMs the kernel runs in a virtual machine without UEFI firmware, as [Boot and hardware trust](02-06_boot-trust.md) (Lesson 2.6) showed. In WSL2, also record the Windows host's BIOS Mode and Secure Boot State from `msinfo32`.

    Expected: in WSL2, the second message. In a VirtualBox guest either answer is possible, because it depends on whether EFI is switched on in that VM's settings: you get the folder's contents followed by `UEFI boot`, or the second message. Both are valid results to record.

    If it differs: if you see neither message, the line was mistyped; copy it again as one line. Don't try to change the result. This task records how the system booted; it doesn't ask you to change it.
7. **End it cleanly.** Stop the process and confirm it's gone:

    **Linux**

    ```bash
    # Ask the process to stop (with no option, kill sends the TERM signal)
    kill PID
    # List the process's /proc folder; 2>&1 keeps the error message with the output, as your evidence
    ls /proc/PID 2>&1
    ```

    `kill PID` asks the process to stop: with no other option it sends the TERM signal, the polite request to end. `2>&1` puts error messages in the same stream as ordinary output, so the error you're about to get is kept if you save the output.

    Expected: `kill` prints nothing. `ls` answers with an error saying there's no such file or directory, because a process that is gone has no folder under `/proc`. That error is your evidence, so paste it into your notes. The next time you press Enter, the shell also tells you the background job was terminated.

    If it differs: if `kill` itself answers that there's no such process, the process had already ended: the hour ran out, you closed the terminal it was started from, or you mistyped the number. Record which, and don't start a new one only to kill it. If `ls` still lists files, wait a second and run it again.

## What to hand in

Write these in the hand-in boxes that follow this list on the Mission page; the app saves them as you type, and **Save to course folder** writes them into your module folder in `My_Work` as `mission-02-hand-in.md`:

1. **An evidence chain table** with one row per link, each with the command you used and the key output:
    - the command name
    - the file path and inode
    - the file type, with the bytes that prove it
    - the libraries
    - the process ID, parent and user
    - the memory regions mapped from the file
    - the system calls that started it and made it wait
    - the boot mode
2. **A text diagram** of the chain, from firmware to running process, with an arrow for each step and a label naming the evidence for it. Mark one place where an attacker could insert something malicious, and which of your commands would reveal it.
3. **One evidence note** in the seven-field format for task 4, the running process.
4. **A reusable checklist** of five to eight steps titled "Where did this process come from?", written so a new analyst could follow it on a process they didn't start.
5. **What you don't know.** Three things your evidence doesn't prove. For example: whether the file on disk is the one the vendor shipped.
6. **A raw appendix** with the terminal output of every task, pasted unedited.

**Portfolio record.** Not ready for GitHub? Keep your files in this Mission's folder in `My_Work` and go on; you can export all write-ups later. Reading online, where there is no `My_Work`? Keep them in a folder of your own.

The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-02` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git, comes later.** You learn Git in *Git fundamentals* and commit Modules 1 to 8 together when you finish Module 8. Then copy your hand-in files to a folder named `module-02` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

- [ ] Every command in your notes has its real output, not what you expected.
- [ ] Your PID, PPID and inode numbers in the table match the raw appendix.
- [ ] The path in task 1 and the target of `/proc/PID/exe` in task 4 match. If they don't, you explain why.
- [ ] Your file type claim quotes the exact bytes.
- [ ] Each library from task 3 appears in the memory map or the `strace` output, or you say where it didn't and why.
- [ ] The diagram's arrows each carry a label naming the evidence for that step.
- [ ] Your checklist uses only commands from this Mission (with the task 3 substitute for files you don't trust), and works on a process you didn't start.
- [ ] Your "what you don't know" items are specific, and none of them is answered somewhere else in your hand-in.
- [ ] The process is stopped, and you restored or kept the snapshot deliberately (VirtualBox guest only).

## If your computer can't run a VM

Use a free Ubuntu playground on Killercoda or a GitHub Codespace, as in Mission 1. Every task works there, with three differences you should record honestly:

1. **Task 5:** if `strace` isn't installed and you can't install it, skip it and write in "What you don't know" which links of the chain you couldn't observe directly.
2. **Task 6:** browser labs are themselves virtual machines or containers, so the boot result describes the provider's environment, not a computer you control. Say so in your evidence note.
3. **Time limit:** a free Killercoda session ends after one hour and its files are deleted, and this Mission takes about two. Copy every output into notes kept outside the browser lab as you go. If a session ends before task 7, start a new one, run task 4's `sleep 3600 &` again and record the new process ID; your notes already hold the outputs of the earlier tasks.

Everything else, including the hand-in, is the same.

---

[Module 2 overview](00_Module_overview.md)

# Lesson 2.3: Processes, threads and memory

Module 2: How computers work · about 70 minutes · status: published · facts checked 2026-10-29

## Why this matters

At 2:10 a.m., Northstar Research's endpoint tool (software that watches each computer for suspicious activity) raises an alert on a lab workstation. The analyst on call opens it and sees a short list: a word processor is running, and underneath it, started by it, is a command shell (a program that runs typed commands) that is connecting to an address nobody recognizes.

Nothing in that alert mentions files or viruses. It is entirely about **processes**: what is running, what started it, and what it is doing. The analyst's first questions are process questions. Why would a word processor start a shell? Which user does the shell run as? What is in its memory right now that might disappear when the machine reboots?

Every security tool you'll use watches processes and memory, and many attacks are designed to hide in them. Process isolation is also one of the main walls the operating system puts between programs, so understanding it tells you what an attacker has to break. This lesson explains what a running program actually is, how the operating system shares one processor among many of them, and how each program gets its own private view of memory.

## Before you start

- From [CPU, memory and storage](02-02_hardware-basics.md) (Lesson 2.2): the CPU executes instructions one at a time per core, RAM holds the data and instructions in use, and storage keeps files when the power is off.
- From [How computers represent data](02-01_data-representation.md) (Lesson 2.1): memory addresses in this lesson are written in hexadecimal, such as `7fff4371a000`.

The commands in this lesson run in a Linux terminal: your everyday WSL2 Ubuntu terminal from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7), a Linux guest in that lab, or a free browser terminal. Run the blocks in order in one terminal window, because later blocks reuse a value the first one saves. You'll learn the shell properly in Module 3; here you only need to type each command exactly as shown. The outputs are from WSL2 Ubuntu 24.04; process IDs, addresses and memory sizes differ on every run.

## What you'll be able to do

- Explain the difference between a program, a process and a thread.
- Read a process's ID, parent, state and memory use from `ps` and `/proc`.
- Explain how virtual memory gives each process a private address space, and why that matters for security.
- Read a process's memory map and identify its code, heap and stack.
- Describe how the stack and the heap are used, and what goes wrong when a program misuses them.

## Processes, threads and scheduling

### The problem

A laptop might have eight processor cores and three hundred programs running. A server might handle thousands of requests at once. The operating system has to keep all of that work separate, decide what runs when, and keep one program's crash or compromise from taking down the rest. It does that with processes and threads.

### Programs and processes

A **program** is a file on disk containing instructions, such as `/usr/bin/sleep`. It does nothing on its own.

A **process** is a running instance of a program: the program's instructions loaded into memory, plus everything the operating system tracks about that run. The same program can run as many processes at once, each separate from the others. Open two terminal windows and you have two shell processes running the same program.

The operating system tracks each process with a few key facts:

- A **process ID (PID)**: a number that identifies the process while it runs.
- A **parent process ID (PPID)**: the PID of the process that started it. Every process except the very first one was started by another, so processes form a tree.
- The user it runs as, which decides what it is allowed to do.
- Its state, such as running or sleeping (waiting for something, like a timer or input).

### Threads

A **thread** is a single sequence of instructions running inside a process. Every process has at least one thread. A process can create more, and all threads in a process share its memory and open files, while each has its own place in the code and its own stack (more on stacks below). A web browser, for example, uses many threads so that one slow page doesn't freeze the whole window.

Sharing memory makes threads fast to coordinate, and it also means a bug in one thread can damage data every other thread in the process relies on. Separate processes don't have that problem, because they don't share memory by default.

### Scheduling

A core can run only one thread at a time. The **scheduler** is the part of the operating system kernel that decides which ready thread runs next on each core. The kernel is the core of the operating system, the part that controls the hardware and every process; [The kernel boundary](02-04_kernel-and-syscalls.md) (Lesson 2.4) covers it. On Linux, the scheduler works at the level of threads, not processes, and each thread has its own scheduling policy and priority. It switches between threads many times a second, so quickly that everything appears to run at once.

For security work, the takeaway is practical. A program that is "running" may spend most of its time sleeping until something happens, so a malicious process can sit quietly for hours, using almost no CPU, and still be there.

### Worked example: reading a process

Start a harmless program that just waits, then look at it.

**Linux**

```bash
# Start a process that does nothing for 300 seconds; & runs it in the background so you keep your prompt
sleep 300 &
# Save the new process's ID ($! is the PID of the last background job) in the variable PID
PID=$!
# Show that one process (-p) with the columns picked by -o: PID, parent PID, state, elapsed time and command
ps -o pid,ppid,stat,etime,cmd -p $PID
```

`sleep 300` does nothing for 300 seconds (five minutes) and then exits by itself. The `&` runs it in the background so you keep your prompt. The shell answers with a short line such as `[1] 454`: a job number in brackets, then the new process's PID. That line isn't shown below. About five minutes later, the next time you press Enter, the shell also prints a one-line notice that the job has finished. Both are normal. `$!` is the shell's shortcut for "the PID of the last background process", and `PID=$!` saves that number in a variable named `PID`, so later commands can write `$PID` instead of the number. In the `ps` command, `-o` chooses which columns to print (here the PID, the parent's PID, the state, the elapsed time and the command line), and `-p $PID` selects the one process with that PID. Real output:

```text
    PID    PPID STAT     ELAPSED CMD
    454     453 S          00:00 sleep 300
```

Line by line:

- `PID`: the first number is this run's process ID. Yours will differ, and it changes every time.
- `PPID`: the second number is the process that started it. That is the shell running your commands, so the tree runs shell, then `sleep`.
- `STAT S`: sleeping. It is waiting for its timer and using no CPU. The first letter is the state. The `ps` manual page lists the others: `R` is running or ready to run, `D` is a sleep that can't be interrupted (usually waiting on a disk), `T` is stopped, and `Z` is a "zombie", a process that has ended but whose parent hasn't collected its result yet. Extra characters can follow the letter, such as `s` (a session leader, which your shell usually is), `l` (the process has more than one thread) and `+` (it is in the foreground of your terminal). So `Ss` or `Sl` still means sleeping.
- `ELAPSED 00:00`: it has existed for under a second.
- `CMD sleep 300`: the command line it was started with.

Linux also shows every process's details as text files under `/proc`. This reads the status file for that PID. `grep` prints only the lines of a file that match a pattern. `-E` lets the pattern list alternatives separated by `|`, and the `^` means "at the start of a line", so the command prints just the seven lines whose names are listed:

**Linux**

```bash
# Print just the listed lines (^ means at the start of a line) from that process's status file under /proc
grep -E "^(Name|State|Pid|PPid|Threads|VmSize|VmRSS)" /proc/$PID/status
```

```text
Name:	sleep
State:	S (sleeping)
Pid:	454
PPid:	453
VmSize:	    3136 kB
VmRSS:	    1896 kB
Threads:	1
```

The same facts appear, plus `Threads: 1` (one thread) and two memory numbers you'll understand in the next section. `$PID` works only in the terminal window where you set it; in a new window, type the number instead.

Now see threads. This small Python script prints the process ID from its main thread, then starts a second thread that does the same. The block first saves the script: `cat > demo.py <<'EOF'` writes every line between it and the closing `EOF` into the file `demo.py`. The last line runs the script.

**Linux**

```bash
# Save a small Python script that prints the PID from the main thread, then from a second thread (lines up to EOF go into demo.py)
cat > demo.py <<'EOF'
import os, threading
def show():
    print("thread", threading.current_thread().name, "pid", os.getpid(), "native id", threading.get_native_id())
show()
t = threading.Thread(target=show, name="worker"); t.start(); t.join()
EOF
# Run the script
python3 demo.py
```

```text
thread MainThread pid 458 native id 458
thread worker pid 458 native id 459
```

Both threads report the same PID: they belong to one process. Each has its own native thread ID, because the scheduler runs them separately. On Linux the main thread's ID equals the PID, and the worker gets a new number.

Back to the 2:10 a.m. alert. The analyst's view is a process tree, exactly like the PID and PPID columns here. A word processor (parent) starting a shell (child) is unusual, and the tree is what shows it.

### Check your understanding

1. A classmate mixes up "program" and "process." Use running the same program twice to explain the difference to them.
2. Explain to a classmate why a bug can corrupt another copy's data when the copies are threads in one process, but not when they are separate processes.
3. A new responder skips the PPID column in `ps` output. Explain what it gives them during an investigation.

## Virtual memory

### The problem

If every process could read and write any part of RAM, any buggy or malicious program could read your passwords from your browser or overwrite the operating system itself. Programs also need a simple, predictable view of memory, without worrying where in physical RAM other programs happen to be. Virtual memory solves both problems.

### How it works

With **virtual memory**, each process sees its own private range of memory addresses, called its **address space**. The addresses a program uses are virtual: the CPU's memory management hardware translates each one into a real location in physical RAM, using tables the kernel maintains for that process.

Memory is managed in fixed-size blocks called **pages**. On the system used for this lesson, a page is 4,096 bytes (4 KB), which you can check with `getconf PAGESIZE`. The kernel maps each page of a process's virtual address space to a page of physical RAM, or marks it as not present. When RAM runs short, the kernel can also move pages that haven't been used for a while out to swap space on disk, and bring them back when they are needed.

Three consequences matter for security:

- **Isolation.** Process A's address `7fff4371a000` and process B's address `7fff4371a000` are different physical memory. A process can't simply read another's memory; it has to ask the kernel, which checks permissions. This is one of the strongest walls the operating system provides.
- **Permissions per page.** Each region of memory is marked readable, writable or executable. Code is normally executable but not writable, and data is writable but not executable, which makes it harder for an attacker to slip in new instructions.
- **Unpredictable layout.** Linux uses **address space layout randomization (ASLR)**, which places parts of a process's memory, such as the stack, the heap and shared libraries (files of ready-made code that many programs load; the next lesson covers them), at different addresses each run. Attacks that need to know where something sits in memory become much harder.

### Two memory numbers

In the status file earlier, `VmSize` was larger than `VmRSS`. **VmSize** is the total virtual memory the process has mapped. **VmRSS** (resident set size) is how much of it is actually in physical RAM right now. Virtual is usually much larger, because the kernel only provides physical pages when the process really uses them.

### Worked example: memory on demand

This script reserves 200 MB of virtual memory, then writes one byte into every 4 KB page of it, printing the resident size at each step. As before, the block saves the script with `cat > lazy.py <<'EOF'` and then runs it.

**Linux**

```bash
# Save a Python script that reserves 200 MB of memory, writes one byte per 4 KB page, and prints VmRSS (resident memory) after each step
cat > lazy.py <<'EOF'
import mmap, os
def rss():
    with open(f"/proc/{os.getpid()}/status") as f:
        return [l.split()[1] for l in f if l.startswith("VmRSS")][0]
print("start:          VmRSS", rss(), "kB")
m = mmap.mmap(-1, 200 * 1024 * 1024)   # reserve 200 MB of virtual memory
print("after reserving: VmRSS", rss(), "kB")
for i in range(0, len(m), 4096):        # write one byte to each 4 KB page
    m[i] = 1
print("after writing:   VmRSS", rss(), "kB")
EOF
# Run the script and compare the three VmRSS numbers
python3 lazy.py
```

```text
start:          VmRSS 10364 kB
after reserving: VmRSS 10364 kB
after writing:   VmRSS 215164 kB
```

Reading the result:

1. Reserving 200 MB didn't change the resident size at all. The process got 200 MB of *addresses*, not 200 MB of RAM.
2. Writing to each page forced the kernel to back it with real RAM, and the resident size grew by about 200 MB (about 204,800 kB): compare the first and last numbers.

This is why a process can look enormous in one column and small in another. It also explains a forensic point you'll meet later: what a process has *written* lives in physical RAM, and RAM is lost when the machine powers off. The exception is any page the kernel moved out to swap: that copy is on disk and can still be there after the power is off.

Now watch ASLR at work. `/proc/self` always means "the process that is reading this", so `/proc/self/maps` is the memory map of the `grep` that opens it (the next section reads a full map). `for i in 1 2 3; do ...; done` runs the command between `do` and `done` three times. Each `grep` is a new process, and each prints the one line of its own map marked `[stack]`; the backslashes tell `grep` to treat the square brackets as ordinary characters. The second command, `cat`, prints a file's contents, here the kernel's ASLR setting:

**Linux**

```bash
# Three times, start a new grep that prints the [stack] line of its own memory map (/proc/self/maps)
for i in 1 2 3; do grep "\[stack\]" /proc/self/maps; done
# Print the kernel's ASLR setting (2 randomizes the stack, libraries, heap and other regions)
cat /proc/sys/kernel/randomize_va_space
```

```text
7ffc5dd72000-7ffc5dd93000 rw-p 00000000 00:00 0                          [stack]
7ffdcd731000-7ffdcd752000 rw-p 00000000 00:00 0                          [stack]
7ffda5154000-7ffda5175000 rw-p 00000000 00:00 0                          [stack]
2
```

Look at the first column of each line: the start and end address of the stack, in hexadecimal. Three runs of the same program, three different stack addresses. The final `2` is the kernel's ASLR setting: the kernel documentation says 2 randomizes the stack, shared libraries and other regions, and adds randomization of the heap.

### Check your understanding

4. A classmate is surprised that two processes use the same virtual address `7fff4371a000`. Explain why they don't see each other's data.
5. A colleague sees VmSize 2 GB and VmRSS 50 MB and worries the process is eating 2 GB of RAM. Explain what the two numbers really mean.
6. Explain to a classmate what ASLR changes on each run and why that gets in an attacker's way.

## Stack, heap and allocation

### The problem

A running program constantly needs memory for new things: a function's local variables, a downloaded web page, a list that keeps growing. Some of that memory is needed only briefly and some for a long time. The two main areas a program uses for this, the stack and the heap, behave very differently, and most memory bugs come from misusing one of them.

### The stack

The **stack** is a region of memory each thread uses to keep track of function calls. A function is a named block of instructions that a program can run, or call, from many places, and its local variables are the values it needs only while it runs. When a function is called, the program pushes a block onto the stack holding the function's local variables and the address to return to when it finishes. When the function returns, that block is popped off and the memory is reused.

The stack is fast and automatic: nobody has to free that memory. But it is limited in size, and it mixes *data* (local variables) with *control information* (the return address). If a program writes more data into a local variable than the space set aside for it, the extra bytes can overwrite whatever sits next to it on the stack, including that return address. Writing past the end of the space set aside is called a buffer overflow. That class of bug is why the stack matters so much to security, and you'll study it properly in [Memory safety and memory corruption](../20_Secure_development_and_supply_chain/20-02_memory-safety.md) (Lesson 20.2).

### The heap

The **heap** is a region for memory a program requests while it runs and keeps for as long as it needs. Its size isn't known in advance: a buffer for a file of unknown length, a list of users, a cache. A request for heap memory is called **allocation**; in the C programming language, a program calls `malloc` to allocate and `free` to give memory back.

The heap is flexible but needs bookkeeping. If a program forgets to free memory, its usage grows forever (a memory leak). If it frees memory and keeps using it anyway (a use-after-free), the heap may already have handed that memory to another part of the program, so the stale use reads or overwrites data that now belongs to something else. If it frees the same memory twice (a double free), the heap's own bookkeeping can be corrupted. Both can become security bugs. Languages like Python, Java and Rust manage heap memory automatically or check it when the program is built (at compile time), which removes many of these mistakes.

### Worked example: finding the regions in a memory map

Linux shows every region of a process's address space in `/proc/<PID>/maps`. The `sleep 300` you started earlier exits by itself after five minutes, so it has probably gone by now, and reading its map would fail with an error saying the file doesn't exist. Start a fresh one first. These are the same two commands as before, and `$PID` now holds the new number:

**Linux**

```bash
# Start a fresh background sleep process, since the earlier one has probably exited
sleep 300 &
# Save its process ID in PID
PID=$!
```

Here are the lines for a `sleep` process that name its program file, heap and stack:

**Linux**

```bash
# Print the lines of that process's memory map that name its heap, its stack or its program file
grep -E "heap|stack|/sleep" /proc/$PID/maps
```

```text
634645ffc000-634645ffe000 r--p 00000000 08:30 1982                       /usr/bin/sleep
634645ffe000-634646002000 r-xp 00002000 08:30 1982                       /usr/bin/sleep
634646002000-634646003000 r--p 00006000 08:30 1982                       /usr/bin/sleep
634646003000-634646004000 r--p 00007000 08:30 1982                       /usr/bin/sleep
634646004000-634646005000 rw-p 00008000 08:30 1982                       /usr/bin/sleep
6346593bb000-6346593dc000 rw-p 00000000 00:00 0                          [heap]
7ffd49176000-7ffd49197000 rw-p 00000000 00:00 0                          [stack]
```

According to the `proc` manual page, each line is one region: its start and end address, its permissions, its offset in the backing file, the device and inode of that file, and the file's path. In the permissions, `r` is read, `w` is write, `x` is execute, and a `-` means that permission is switched off. The device and inode are numbers that identify the file on disk ([Files and filesystems](02-05_filesystems.md) (Lesson 2.5) covers them), and `00:00 0` means no file is behind the region. Reading this map:

1. **The program file** is mapped five times with different permissions. Only one region is `r-xp`, readable and executable: that is the code. The others are read-only data or `rw-p` writable data. No region of the program file is both writable and executable.
2. **The heap** (`[heap]`) is `rw-p`: readable and writable, not executable. It sits above the program's own regions, after a gap: with ASLR setting 2 the heap's starting address is randomized too.
3. **The stack** (`[stack]`) is also `rw-p`, at a much higher address. The manual page notes this is the stack of the main thread; other threads get their own stacks elsewhere.
4. The final `p` in every permission string means **private**: changes this process makes aren't shared with other processes.

The picture lays the same map out as a column, with the highest addresses at the top.

![One process's address space from the sleep map: the stack, rw-p, at the highest addresses and growing down; shared libraries such as libc.so.6 below it; unmapped gaps; the heap, rw-p, above the program's own regions and growing up; and the program file at the bottom, where only the code region is executable.](assets/02-03-process-memory.svg)

This one file shows all three ideas from this lesson together: a private address space (virtual memory), separate code, heap and stack regions, and permissions that keep data from being run as code. Incident responders read maps like this when hunting for code hiding in memory; a large region that is both writable and executable deserves a close look. It is a lead, not proof: some legitimate software, such as a browser that turns web scripts into machine code while it runs, also needs memory it can write and then run.

### Check your understanding

7. Explain to a classmate where a function's local variables live and why they're gone once the function returns.
8. A developer says writing to heap memory after freeing it is harmless if the program doesn't crash. Explain why it's still dangerous.
9. A colleague asks why you stopped on an `rwxp` region in a memory map. Explain what makes it worth a closer look.

## Common mistakes

**Calling a program and a process the same thing.** The program is the file; the process is one run of it. When an alert says "process 4412," the question is what that run is doing right now, not whether the file is bad.

**Assuming high virtual memory means high RAM use.** VmSize counts addresses reserved, not RAM used. Look at VmRSS before concluding a process is consuming memory, as the 200 MB example showed.

**Forgetting that threads share memory.** A bug or a compromise in one thread affects the whole process. Separate processes are the isolation boundary, not threads.

**Treating a sleeping process as harmless.** Processes spend most of their time waiting. A backdoor (a hidden way for an attacker to get back into a machine) that wakes once an hour shows a state of S and almost no CPU the rest of the time. Judge processes by what they are, who started them and what they connect to, not by how busy they look.

**Thinking ASLR or page permissions make memory bugs safe.** They make exploiting bugs harder, not impossible. The fix for a memory bug is still to fix the bug.

## Try it

This exercise takes about 30 minutes. Use your WSL2 terminal, a Linux terminal in your lab or a free browser terminal. Do the parts in order in one terminal window, because later parts reuse values that earlier parts save. Every command either reads information or starts a harmless program that just waits. Keep notes in a text file as you go, then compare them with "Try it answers" under Check your answers.

**Part 1: One program, two processes**

- **Purpose:** See the difference between a program and a process, and read a PID, a parent and a state from `ps`.
- **Do:** Start two runs of the same program and save each PID (in `A` and `B`), then list both. `-p $A,$B` selects two PIDs at once. `echo $$` prints the PID of the shell you are typing into.

**Linux**

```bash
# Start a background process that waits 900 seconds (15 minutes)
sleep 900 &
# Save its process ID in A
A=$!
# Start a second one from the same program
sleep 900 &
# Save its process ID in B
B=$!
# Show both processes: PID, parent PID, state, elapsed time and command
ps -o pid,ppid,stat,etime,cmd -p $A,$B
# Print the PID of this shell itself ($$), to compare with the PPID column
echo $$
```

- **Expected:** Two rows with different PIDs, the same PPID, a STAT that starts with `S` and the same CMD. The number `echo $$` prints is the same as the PPID.
- **If it differs:** If `ps` prints only its header line, the PIDs weren't saved: run the whole block again in the same window. If the PPID isn't the `echo $$` number, check that you typed every line in one terminal window.
- **Write down:** Both PIDs, the PPID, and one sentence answering: how many programs and how many processes are involved?

**Part 2: The status file and the two memory numbers**

- **Purpose:** Read state, parent, thread count and memory use from `/proc`, and explain VmSize and VmRSS.
- **Do:** Read the status file of the first `sleep`.

**Linux**

```bash
# Print the name, state, parent PID, thread count and the two memory lines from process A's status file
grep -E "^(Name|State|PPid|Threads|VmSize|VmRSS)" /proc/$A/status
```

- **Expected:** Six lines. Name is `sleep`, State is `S (sleeping)`, PPid matches Part 1, Threads is 1, and VmRSS is smaller than VmSize.
- **If it differs:** An error saying the file doesn't exist means the process has ended (`sleep 900` lasts 15 minutes) or `$A` is empty. Run the Part 1 block again, then this command.
- **Write down:** VmSize, VmRSS and one sentence explaining why they differ.

**Part 3: Several threads in one process**

- **Purpose:** See that threads live inside one process and share its PID.
- **Do:** Start one Python process that creates three extra threads and then waits. `sleep 1` gives it a second to start before you look. In the `ps` command, the `nlwp` column is the number of threads and `comm` is the program's name.

**Linux**

```bash
# Start one Python process in the background that creates three extra threads, then waits 600 seconds
python3 -c 'import threading, time
for n in range(3):
    threading.Thread(target=time.sleep, args=(600,), daemon=True).start()
time.sleep(600)' &
# Save its process ID in T
T=$!
# Wait one second so the threads have started
sleep 1
# Print the Pid and Threads lines from its status file
grep -E "^(Pid|Threads)" /proc/$T/status
# Show the same process with nlwp (number of threads) and comm (program name)
ps -o pid,nlwp,stat,comm -p $T
```

- **Expected:** One PID. The Threads line and the NLWP column show the same number, and it is more than 1. STAT starts with `S` and has an `l` after it.
- **If it differs:** If Threads is 1, the process hadn't finished starting: run the `grep` and `ps` lines again. If you get an error saying the file doesn't exist, the Python command failed: check the quotes and the four-space indents, then run the block again.
- **Write down:** The PID, the thread count, and one sentence on where that count comes from.

**Part 4: A memory map**

- **Purpose:** Read a memory map and pick out code, heap and stack.
- **Do:** Start a plain Python process, save its PID in `M`, wait a second, then print the map lines that are executable or that name the heap or the stack.

**Linux**

```bash
# Start a Python process in the background that only waits 600 seconds
python3 -c 'import time; time.sleep(600)' &
# Save its process ID in M
M=$!
# Give it one second to start
sleep 1
# Print the lines of its memory map for the heap, the stack and the executable (r-xp) regions
grep -E 'heap|stack|r-xp' /proc/$M/maps
```

- **Expected:** Several lines marked `r-xp`, one line ending in `[heap]` and one ending in `[stack]`.
- **If it differs:** No output or an error means the process isn't running: run the block again. The number of `r-xp` lines can differ between systems; that is fine.
- **Write down:** Which `r-xp` line is the Python program's own code, which belong to shared libraries, and how you can tell. Then the permissions of the heap and the stack, and what the missing `x` means.

**Part 5: ASLR**

- **Purpose:** See address space layout randomization and find the setting that controls it.
- **Do:** Print the stack line of three separate `grep` processes, then the kernel's ASLR setting.

**Linux**

```bash
# Print the [stack] line of this grep's own memory map (the backslashes make the brackets plain characters)
grep "\[stack\]" /proc/self/maps
# Run it again: a new process, so a new stack address
grep "\[stack\]" /proc/self/maps
# And a third time
grep "\[stack\]" /proc/self/maps
# Print the kernel's ASLR setting
cat /proc/sys/kernel/randomize_va_space
```

- **Expected:** Three lines whose address ranges all differ, then the number `2`.
- **If it differs:** If the three ranges are identical and the last line is `0`, ASLR is switched off on that system, which can happen in some browser terminals. Write that down and don't try to change it: the setting belongs to the administrator.
- **Write down:** Whether the addresses matched, the setting's value, and one sentence on why this makes some attacks harder.

**Part 6: Stack or heap?**

- **Purpose:** Practise describing how the stack and the heap are used and what goes wrong when a program misuses them. There are no commands in this part.
- **Do:** For each case, write which region is involved, what the bug is called, and what the danger is.
  - Case A: a function has a local variable with room for 16 characters, and the program copies 40 characters of user input into it.
  - Case B: a program asks for memory to hold a downloaded file, gives that memory back, and later writes to it again.
  - Case C: a service's VmRSS climbs every hour for days and never falls.
- **Expected:** Three short answers, each naming a region, a bug and a consequence.
- **If it differs:** If you can't name a bug, reread "The stack" and "The heap" above, then try again before you look at the answers.

**Part 7: Clean up**

- **Purpose:** Stop the four waiting processes you started and confirm they are gone.
- **Do:** `kill` asks a process to stop. The second command lists whichever of the four still exist.

**Linux**

```bash
# Stop the four processes started in this Try it
kill $A $B $T $M
# Check: only the header line should be printed if all four have ended
ps -p $A,$B,$T,$M
```

- **Expected:** The shell reports that each job has ended, and `ps` prints only its header line.
- **If it differs:** If `ps` still shows a row, run `kill` followed by the PID in that row, then run `ps` again. A message that there is no such process just means that one had already finished.

The files `demo.py` and `lazy.py` from the worked examples are small and harmless; Module 3 shows how to delete files.

Your result is checkable: your notes should show two PIDs for one program, a PPID that belongs to your shell, VmRSS smaller than VmSize, one PID with several threads, an `r-xp` code region, `rw-p` heap and stack regions, three different stack addresses, and three named memory bugs.

## Summary

- A program is a file; a process is a running instance of it, with a PID, a parent, a user and a state.
- Threads run inside a process and share its memory; the scheduler decides which thread runs on each core.
- Process trees (PID and PPID) are one of the first things an analyst checks during an incident.
- Virtual memory gives each process a private address space, mapped page by page onto physical RAM.
- VmSize is virtual memory mapped; VmRSS is what is actually in RAM.
- Page permissions and ASLR make memory attacks harder but don't fix memory bugs.
- The stack holds function calls and local variables; the heap holds memory allocated while the program runs.

### Key terms

- **Processes:** Running instances of programs, each with its own memory and an entry in the operating system's records.
- **Program:** A file on disk containing instructions.
- **Process ID (PID):** The number that identifies a process while it runs.
- **Parent process ID (PPID):** The PID of the process that started a given process.
- **Thread:** A single sequence of instructions running inside a process; threads in one process share its memory.
- **Scheduler:** The part of the kernel that decides which ready thread runs next on each core.
- **Virtual memory:** A system that gives each process its own private range of addresses, translated by hardware into physical RAM.
- **Address space:** The range of memory addresses one process can use.
- **Pages:** Fixed-size blocks of memory (4 KB on the lesson's system) that the kernel maps between virtual and physical memory.
- **Address space layout randomization (ASLR):** Placing memory regions at different addresses on each run, so attackers can't predict them.
- **VmSize:** The total virtual memory a Linux process has mapped.
- **VmRSS:** The resident set size: how much of a process's memory is in physical RAM right now.
- **Stack:** Per-thread memory that holds function calls, local variables and return addresses.
- **Heap:** Memory a program requests while running and keeps as long as it needs.
- **Allocation:** Requesting memory from the heap.
- **Private:** A mapping whose changes are not shared with other processes.

## Check your answers

1. **One program and two processes.** The file on disk is a single program. Each run is a separate process with its own PID and memory.
2. **The two threads.** Threads in one process share its memory, so one thread's bug can corrupt data the other uses. Separate processes have separate address spaces.
3. **Which process started this one.** That lets a responder build the process tree and spot unusual parents, such as a document editor starting a shell.
4. **No.** Each process has its own address space. The same virtual address is translated to different physical memory for each process.
5. **The process has reserved much more memory than it uses.** Only about 50 MB is in physical RAM; the rest is addresses it hasn't used yet or that aren't resident.
6. **Attackers often need to know where something is in memory.** ASLR moves the stack, heap and libraries on each run, so those addresses can't be predicted in advance.
7. **On the stack.** When the function returns, its block is popped and that memory is reused by later calls.
8. **The heap may have given that memory to something else.** Writing to it can corrupt other data or the heap's own bookkeeping, which can become a security bug.
9. **Writable and executable memory is unusual.** Normal programs keep code read-only and data non-executable. A region that is both is a place where injected code could be written and then run.

**Try it answers.**

1. One program (`/usr/bin/sleep`) and two processes. Both rows show the same PPID, and it is the number `echo $$` printed: the shell you typed into started both.
2. VmRSS will be much smaller than VmSize, because only the pages `sleep` actually uses are in RAM.
3. One PID, several threads. The thread count is the main thread plus the extra threads the script started, and the `l` in STAT means the process has more than one thread. The commands and the real run on WSL2 Ubuntu 24.04:

    **Linux**

    ```bash
    # Print the Pid and Threads lines from the Python process's status file
    grep -E "^(Pid|Threads)" /proc/$T/status
    # Show it with its thread count (nlwp), state and program name
    ps -o pid,nlwp,stat,comm -p $T
    ```

    ```text
    Pid:	404
    Threads:	4
        PID NLWP STAT COMMAND
        404    4 Sl   python3
    ```

4. On WSL2 Ubuntu 24.04 the real run printed nine lines. One `r-xp` line ends in `/usr/bin/python3.12`: that is the program's own code (`python3` is a link to that file). Other `r-xp` lines end in shared libraries such as `libc.so.6`, `libm.so.6` and `ld-linux-x86-64.so.2`, and one is `[vdso]`, a small library the kernel itself provides. The `[heap]` and `[stack]` lines are both `rw-p`. The path at the end of each line tells you which file a region came from. The missing `x` on the heap and the stack means data stored there can't be run as code.
5. The three addresses differ because ASLR is on. On most Linux systems `cat /proc/sys/kernel/randomize_va_space` prints `2`. An attack that needs to know where the stack, the heap or a library sits can't predict the address in advance.
6. Case A: the stack. Writing 40 characters into space for 16 is a buffer overflow, and the extra bytes can overwrite what sits next to the variable, including the return address. Case B: the heap. Using memory after freeing it is a use-after-free, and the heap may already have given that memory to something else. Case C: the heap. Memory that is allocated and never freed is a memory leak, and the process can end up using all the RAM available.
7. After `kill`, `ps -p $A,$B,$T,$M` prints only its header line, because none of the four processes exists any more.

## Sources and further reading

Sources and facts checked as of October 29, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- Linux manual pages at man7.org: [proc_pid_maps(5)](https://man7.org/linux/man-pages/man5/proc_pid_maps.5.html) (fields of the memory map, [heap] and [stack]), [proc_pid_status(5)](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html) (State, VmSize, VmRSS, VmSwap, Threads), [sched(7)](https://man7.org/linux/man-pages/man7/sched.7.html) (scheduling is per thread), [ps(1)](https://man7.org/linux/man-pages/man1/ps.1.html) (process state codes, `-o`, `-p`), [mmap(2)](https://man7.org/linux/man-pages/man2/mmap.2.html) and [malloc(3)](https://man7.org/linux/man-pages/man3/malloc.3.html), accessed October 29, 2026.
- The Linux kernel documentation, [Documentation for /proc/sys/kernel/: randomize_va_space](https://docs.kernel.org/admin-guide/sysctl/kernel.html) (ASLR settings 0, 1 and 2), accessed October 29, 2026.
- MITRE, [CWE-416: Use After Free](https://cwe.mitre.org/data/definitions/416.html) (freed memory may be allocated again, so the old reference points into memory that belongs to other code), accessed November 12, 2026.
- GNU Bash Reference Manual, [Job Control Basics](https://www.gnu.org/software/bash/manual/html_node/Job-Control-Basics.html) (the `[1] 25647` line printed for a background job, and when the shell reports that a job has finished), accessed November 12, 2026.
- Apple Developer Documentation, [Protecting code compiled just in time](https://developer.apple.com/documentation/browserenginekit/protecting-code-compiled-just-in-time) (a just-in-time compiler must write code into memory and then execute it), accessed November 12, 2026.
- All command output in this lesson was captured on WSL2 Ubuntu 24.04 (kernel 6.18.54.1-microsoft-standard-WSL2, Python 3.12) as the user `learner` on November 8, 2026, and the Try it commands were run there on November 12, 2026 (kernel 6.18.58.1-microsoft-standard-WSL2); the output in Try it answer 3 is from that run. Process IDs, addresses and memory sizes change on every run.
- Further reading: [Python threading documentation](https://docs.python.org/3/library/threading.html), for the thread functions used in the demo script.

---

Previous: [CPU, memory and storage](02-02_hardware-basics.md) (Lesson 2.2)

[Module 2 overview](00_Module_overview.md)

Next: [The kernel boundary](02-04_kernel-and-syscalls.md) (Lesson 2.4)

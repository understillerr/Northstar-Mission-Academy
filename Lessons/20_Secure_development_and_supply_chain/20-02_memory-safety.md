# Lesson 20.2: Memory safety and memory corruption

Module 20: Secure development and supply chain · about 210 minutes · status: reviewed · facts checked 2026-12-17

## Why this matters

In December 2022, Google's Android security team reported that annual memory-safety vulnerabilities in Android had fallen from 223 in 2019 to 85 in 2022. It connected the trend with a growing share of new code written in memory-safe languages. In November 2025 the team reported that memory-safety vulnerabilities had fallen below 20 percent of all Android vulnerabilities for the first time. That observation does not mean a language change eliminates every vulnerability. It does show why teams should consider preventing a class of defects instead of repeatedly repairing individual crashes.

Northstar's fictional portal work includes a tiny native helper that stores an export label. A successful ordinary input is not enough evidence to approve it. This lesson finds two different memory errors in local training programs, repairs them, and then shows why memory safety alone can't make a shared-state operation correct. The demonstrations use benign strings and counters, not a service or an exploit payload.

## Before you start

- Recap stack, heap, threads and ASLR from [Processes, threads and memory](../02_How_computers_work/02-03_processes-and-memory.md) (Lesson 2.3). Stack and heap describe storage; neither label guarantees that an access is valid.
- Recall race conditions and locks from [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6). We use those existing terms without redefining them.
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3, Clang and Clang's AddressSanitizer runtime (installed below). Tested on Kali 2026.2 with Clang 21.1.8 and Python 3.13.12, and re-run on Ubuntu 24.04 under WSL2 with Clang 18.1.3 and Python 3.12.3, with the same output.

Install Clang and its AddressSanitizer runtime once. This changes the system, so run it only in WSL2 or the lab guest; it needs internet, and `apt` asks for your sudo password.

**Linux**
```
# Install Clang and Clang's sanitizer runtime
sudo apt install clang libclang-rt-18-dev
```

On Ubuntu 24.04 the runtime package `libclang-rt-18-dev` is only a recommended package of Clang's common files, not a hard dependency, so a system set to skip recommended packages gets Clang without it. Naming it makes sure it's there. Without it every `-fsanitize=address` build stops with `cannot find ... libclang_rt.asan-x86_64.a`. Nothing in the lesson's blocks needs root or the network.

If you can't install Clang, you can still run the Python lost-update example and Try it Part 3, which need only Python. In each Clang block, your shell reports that `clang` isn't found (or, with Clang but no runtime, the linker error above), no program gets built, and the next `observe.py` line stops with a Python traceback ending in `FileNotFoundError` and `No such file or directory` for the program it tried to run. That traceback means "nothing was built", not a sanitizer result: read the captured output under each block instead.

Work only in `~/m20lab/memory`. All programs are small, made-up training examples. Their native processes intentionally fail under a sanitizer. No host protection is disabled. If you can't run the blocks, read the code and supplied observations and identify the invalid access and repair by hand; that analyzes the supplied output; it isn't your own run.

## What you'll be able to do

- Distinguish a bounds error from an object-lifetime error.
- Interpret a real AddressSanitizer finding without claiming demonstrated exploitation.
- Repair a string copy by accounting for both data and its terminator.
- Explain why correct memory access does not guarantee correct concurrent behavior.

## Memory corruption and mitigations

### The problem

A native program can compile successfully and still access storage outside an object's valid lifetime or bounds. The operating system's process isolation from [Processes, threads and memory](../02_How_computers_work/02-03_processes-and-memory.md) (Lesson 2.3) does not automatically enforce every object boundary inside that process. A bad access can therefore damage the program's own data even when it cannot directly access another process's address space.

### Bounds, lifetime and detection

**Memory safety** means that accesses respect the valid bounds and lifetime of memory objects. A **Use-after-free** occurs when code accesses an allocation after it has been released. The old pointer can still contain an address, but that address no longer grants valid access to the old object. Memory may later be reused for another purpose, making a seemingly harmless stale access dangerous.

**AddressSanitizer** instruments compiled code and uses a runtime library to detect several memory errors during execution. Each `clang` command below compiles a C file and links the program in one step. `-fsanitize=address` turns the sanitizer on: the compiler adds checking code around memory accesses (that's what instrumenting means) and links the sanitizer's runtime library. `-fno-omit-frame-pointer` keeps a register that marks each function's area of the stack, which gives the report a better call stack. `-O0` turns optimization off so the machine code follows the source closely, `-g` adds debug information that maps machine code back to source lines, and `-o lifetime` names the program it writes. The Clang documentation puts the typical slowdown at about 2x. A diagnostic is evidence about an executed access. An absence of diagnostics covers only the paths and conditions that actually ran.

The observation helper preserves complete raw stderr in a local file and prints just the diagnostic category, access direction, byte count and process exit status. Raw diagnostics include addresses and paths that vary between runs. Extracting stable fields makes comparison useful without pretending the raw trace was identical. You run it as `python3 observe.py NAME PROGRAM ARGUMENTS`: it runs the program, saves stderr to `NAME.stderr.txt` and searches it with two regular expressions, one for the `ERROR: AddressSanitizer:` category and one for the `READ of size` or `WRITE of size` line. It sets `ASAN_OPTIONS` to `detect_leaks=0:symbolize=0`, which turns off the leak checker (on by default on Linux) and leaves raw addresses instead of function names in the call stack; the two lines it extracts don't depend on either. If a process fails without the expected sanitizer report, the helper stops rather than inventing a classification. If the program doesn't exist because the build failed, Python stops first with a `FileNotFoundError` traceback. And if an older build is still in the folder, the helper runs that one, so read `clang`'s messages before you trust a result.

### Reading the C in this lesson

If you haven't written C before, here is just enough to read these programs. `#include <stdlib.h>` brings in declarations of library functions, a little like Python's `import`. `int main(void)` is where the program starts, and the number it returns becomes the process's exit status. `int *count` declares a pointer: a variable that holds the address of an `int` rather than an `int` itself. `malloc(sizeof *count)` asks the heap for enough bytes to hold one `int` (four bytes here) and returns their address, or a null pointer (address zero, meaning "no object") if it can't, which is what `if (!count)` checks. `*count = 7` writes through the pointer, and `*count` on its own reads the value at that address. `free(count)` gives the allocation back; it doesn't change the address still stored in `count`.

The later programs add a few more pieces. `char label[8]` reserves eight bytes on the stack for characters. `argc` counts the command-line arguments and `argv` holds them, with the program's own name first, so `argv[1]` is the first argument you type. A C string is a run of bytes ended by a zero byte, the terminator; nothing else records its length. `strlen` counts the bytes before the terminator. `strcpy(destination, source)` copies bytes up to and including the terminator, whatever the destination's size. `memcpy(destination, source, n)` copies exactly `n` bytes. `sizeof label` is the array's size in bytes, here 8. `printf` and `puts` print text. C checks none of these sizes for you. Reading or writing outside an object is undefined behavior: the C standard makes no promise at all about what the program does next.

### Worked example: reading an allocation after releasing it

**Linux**

```bash
# Make the lab folder and move into it (-p: no error if it already exists)
mkdir -p ~/m20lab/memory && cd ~/m20lab/memory
# Write lifetime.c: allocates a number, frees it, then reads it (a use after free)
cat > lifetime.c <<'C'
#include <stdlib.h>
int main(void) {
    int *count = malloc(sizeof *count);
    if (!count) return 2;
    *count = 7;
    free(count);
    return *count;
}
C
# Write observe.py: runs a program, saves its raw stderr as NAME.stderr.txt and prints the exit code and any AddressSanitizer error
cat > observe.py <<'PY'
"""Print only stable facts extracted from real diagnostics; retain raw stderr."""
import os, re, subprocess, sys
from pathlib import Path
env = dict(os.environ, ASAN_OPTIONS='detect_leaks=0:symbolize=0')
r = subprocess.run(sys.argv[2:], capture_output=True, text=True, env=env)
Path(sys.argv[1] + '.stderr.txt').write_text(r.stderr)
print('exit:', r.returncode)
match = re.search(r'ERROR: AddressSanitizer: ([a-z-]+)', r.stderr)
print('sanitizer:', match.group(1) if match else 'no AddressSanitizer error reported')
access = re.search(r'(READ|WRITE) of size (\d+)', r.stderr)
if access: print('access:', access.group(1), 'bytes:', access.group(2))
if r.stdout: print(r.stdout, end='')
if r.returncode and not match:
    raise SystemExit('Unexpected failure; inspect the saved raw stderr')
PY
# Compile with AddressSanitizer (-fsanitize=address), no optimization (-O0), debug info (-g), frame pointers kept for stack traces
clang -O0 -g -fsanitize=address -fno-omit-frame-pointer lifetime.c -o lifetime
# Run it through observe.py, saving its stderr as lifetime.stderr.txt
python3 observe.py lifetime ./lifetime
```
```text
exit: 1
sanitizer: heap-use-after-free
access: READ bytes: 4
```

The sanitizer reports a four-byte read from released heap storage and the process exits 1. That 1 comes from AddressSanitizer, which stops the program at the first error it finds and exits with a non-zero status; the program never got to return 7. The assignment of 7 happened before `free`; the later return expression is the invalid access. A repair must preserve any needed value while the object is still alive, then release it. Setting one pointer to null alone would not fix other aliases, nor would it make a later dereference valid.

### Prevention and mitigation serve different purposes

Prefer language and API designs that enforce object bounds and lifetimes for new work. Existing native code still needs clear ownership, checked sizes, review and testing. A memory-safe application can call unsafe native libraries, so inspect those boundaries instead of assuming the top-level language protects every dependency.

ASLR, already covered in [Processes, threads and memory](../02_How_computers_work/02-03_processes-and-memory.md) (Lesson 2.3), makes layouts less predictable; it does not make the released object valid again. Non-executable data pages and stack corruption checks can limit some consequences, but they do not correct the underlying bad access. This lab does not measure those mitigations or bypass them. Sanitizers are development evidence, not a substitute for production hardening or a guarantee of security. The Clang documentation says the AddressSanitizer runtime isn't meant to be linked into production programs, so ship a normal build and keep sanitizer builds for testing.

> **Case from 2026: a double free found by AI, then exploited.** On April 14, 2026, Microsoft fixed CVE-2026-33824, a double free (CWE-415) in the Windows IKE extension: the service could release the same allocation twice, a lifetime error like the one in this section. Microsoft rated it Critical, CVSS 9.8, reachable without a sign-in through crafted packets to any machine with IKEv2 enabled, and its post on MDASH, its AI-based discovery system, lists it among the bugs that system found. Microsoft's guide rated exploitation less likely, yet CISA added the CVE to its Known Exploited Vulnerabilities catalog on August 18, 2026, 126 days after the fix. Microsoft's stopgap for machines that can't update at once is a network rule (block UDP ports 500 and 4500 where IKE isn't used, allow them only from known peers where it is), and it says that reduces exposure without replacing the update. A mitigation around a memory error changes who can reach it; only the fix removes the error.

### Check your understanding

1. Why does the pointer's remaining address not make the final read valid?
2. What can a clean sanitizer run establish, and what can it not establish?

## Memory and concurrency safety

### The problem

Suppose two export workers increment a shared completed-job count. Each can read valid memory and still overwrite the other's update. A program that never accesses invalid storage can produce the wrong accounting result. Concurrency review therefore needs an operation-level question: which steps must be treated as one indivisible change?

### Separate different kinds of race

A **Data race** occurs when two threads access the same memory location, at least one access is a write, the accesses aren't both atomic (indivisible operations the language provides), and no synchronization orders one before the other. The rules that decide what counts as ordered are the language's memory model. In C and C++ a data race is undefined behavior: the standard makes no promise about what the whole program does next. A broader race condition can also occur when individually valid, synchronized operations are combined incorrectly. The order of operations then changes the outcome even without an invalid memory access.

The following Python example is a forced lost-update scenario, not a native-language data-race detector. Each worker reads the same initial value, waits until both have read it, then writes its incremented copy. `Barrier(2)` makes each thread that calls `barrier.wait()` stop there until two threads have arrived, then releases both. The barrier deliberately selects the troublesome interleaving. This avoids relying on a lucky scheduler to reveal the defect during a demonstration.

### Worked example: preserve the whole transaction

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/memory
# Write schedule.py: two real threads forced to interleave, first without a lock and then with one
cat > schedule.py <<'PY'
"""Real threads, forced interleaving: a logic-race demonstration, not a C data-race test."""
from threading import Barrier, Lock, Thread
barrier = Barrier(2)
count = 0
def unsafe():
    global count
    old = count
    barrier.wait()
    count = old + 1
threads = [Thread(target=unsafe) for _ in range(2)]
for t in threads: t.start()
for t in threads: t.join()
print('two increments, forced stale reads:', count)
count = 0
lock = Lock()
def safe():
    global count
    with lock:
        count += 1
threads = [Thread(target=safe) for _ in range(2)]
for t in threads: t.start()
for t in threads: t.join()
print('two increments, locked transaction:', count)
PY
# Run both versions and compare the counts
python3 schedule.py
```
```text
two increments, forced stale reads: 1
two increments, locked transaction: 2
```

Two requested increments leave the first count at 1. Both workers read zero before either wrote back, so both write one. With the lock around the complete read-modify-write operation, the result is 2. The printed result comes from actual threads, although the first schedule is deliberately constrained for teaching.

Moving the lock around only the final assignment would not protect the earlier read. Conversely, putting a barrier that waits for another worker inside a lock the other worker needs could prevent progress. Review the unit of work and waiting behavior together. Do not paste a lock into a function without deciding which shared state it protects and which callers must obey it.

For native systems, object lifetime can also cross threads: one worker releases an object while another still uses it. Choose a design with explicit ownership and synchronization rather than treating the observed crash as an isolated line of code. This example does not test native data races, deadlocks, distributed transactions or the business-logic races taught later. It establishes one reproducible lost update and one correction.

### Check your understanding

3. Why is the first result exactly 1 in this demonstration rather than a random result?
4. A developer locks only the write to the shared counter. Explain why the read needs the lock too.

## Buffer overflow walkthrough in a lab

### The problem

The helper reserves eight bytes for a C string and copies an argument into it. A short label appears to work. But the storage must hold the label's bytes and the terminating zero byte. A developer counting only visible characters can be off by one even before considering a much longer input.

### Count the destination capacity

A **Buffer overflow** occurs when data is written beyond a buffer's capacity. For a C string, a destination of eight bytes can hold at most seven single-byte characters plus its terminator. `strcpy` does not take the destination's capacity, so its caller must already have established that the entire copy fits. In CWE terms this lab's defect is CWE-121, Stack-based Buffer Overflow, a kind of CWE-787, Out-of-bounds Write; CWE-120, Buffer Copy without Checking Size of Input, names the unchecked-copy pattern behind it.

These examples use ASCII strings, making each visible character one byte. A production interface that accepts UTF-8 must reason about byte capacity and user-visible text separately. Truncating a byte sequence can break a character, and silently truncating a label can create ambiguous identifiers. The correction here rejects oversized labels rather than silently altering them.

### Worked example: observe the failing copy

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/memory
# Write label.c: copies its argument into an 8-byte buffer with strcpy, without checking the length
cat > label.c <<'C'
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    char label[8];
    strcpy(label, argv[1]);
    printf("label=%s\n", label);
    return 0;
}
C
# Compile it with AddressSanitizer, as before
clang -O0 -g -fsanitize=address -fno-omit-frame-pointer label.c -o label
# Run it with a short label (5 bytes plus terminator fit)
python3 observe.py short ./label north
# Run it with a label too long for the buffer
python3 observe.py overflow ./label northstar
```
```text
exit: 0
sanitizer: no AddressSanitizer error reported
label=north
exit: 1
sanitizer: stack-buffer-overflow
access: WRITE bytes: 10
```

`north` fits and prints normally. `northstar` is nine data bytes plus the terminator; the sanitizer reports a ten-byte write and a stack-buffer-overflow. That write size describes the intercepted copy operation, not ten bytes beyond the buffer. The test shows an invalid write. It does not establish control-flow takeover, code execution or a remotely reachable vulnerability.

The picture lays both labels over the eight bytes of `label`, with each terminator counted.

![The eight bytes of the stack buffer label, numbered 0 to 7, with two copies drawn over them. north is five data bytes plus the terminator, six bytes, and fits with two bytes to spare. northstar is nine data bytes plus the terminator, ten bytes: the first eight fill label and the last two, r and the terminator, land in bytes 8 and 9, past its end. AddressSanitizer reports a stack-buffer-overflow with WRITE of size 10: the size of the whole copy, not ten bytes beyond the buffer](assets/20-02-overflow.svg)

Read the saved `overflow.stderr.txt` in your own lab to inspect the full context. Its exact addresses are not important to the repair. The important evidence is the destination size, the source length, the operation and the diagnostic. Preserve the original failing input as a regression case so a future refactor can be checked against the same boundary.

### Worked example: reject before copying

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/memory
# Write label-fixed.c: measures the label first and rejects anything over 7 bytes plus terminator
cat > label-fixed.c <<'C'
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    char label[8];
    size_t length = strlen(argv[1]);
    if (length >= sizeof label) {
        puts("rejected: label needs at most 7 bytes plus terminator");
        return 0;
    }
    memcpy(label, argv[1], length + 1);
    printf("label=%s\n", label);
    return 0;
}
C
# Compile the fixed version with AddressSanitizer
clang -O0 -g -fsanitize=address -fno-omit-frame-pointer label-fixed.c -o label-fixed
# Run the fixed version with the short label
python3 observe.py fixed-short ./label-fixed north
# Run the fixed version with the long label
python3 observe.py fixed-long ./label-fixed northstar
```
```text
exit: 0
sanitizer: no AddressSanitizer error reported
label=north
exit: 0
sanitizer: no AddressSanitizer error reported
rejected: label needs at most 7 bytes plus terminator
```

The corrected helper first calculates the source length, then requires that length to be smaller than the destination capacity. Only then does it copy `length + 1` bytes, including the terminator. The short label still succeeds; the long label is rejected without an AddressSanitizer finding. This preserves ordinary behavior while removing the demonstrated invalid copy.

The rejection branch returns zero here because the training command handled the request and printed its result; that is an interface choice, not a general rule for command-line applications. A production API would define how callers distinguish acceptance from rejection. Similarly, `strlen` is safe here because the runtime supplies a terminated command-line string. For arbitrary network bytes, length and termination need separate handling.

Test both sides of the boundary. A repair that rejects everything would also avoid this overflow, but it would violate the feature requirement. The useful result combines a successful valid input, an explicit oversized rejection and no reported error on those executions. Keep the claim that narrow until broader tests and review support more.

### Check your understanding

5. A classmate stores eight visible ASCII characters in `char label[8]` and expects a valid C string. Explain why it doesn't fit.
6. Does the ten-byte write report mean ten bytes were written beyond the end?

## Common mistakes

**Equating compilation with correctness.** Compilers can generate a program containing invalid accesses. Exercise the relevant paths with appropriate checking.

**Removing the crash instead of repairing ownership.** Keep objects alive until their last valid use and inspect aliases, callers and concurrency.

**Forgetting the terminator.** Count all bytes copied, including metadata required by the representation.

**Treating memory safety as transaction safety.** A valid access can still participate in a lost update. Protect the entire shared-state operation.

**Overstating a sanitizer result.** A crash demonstrates a defect under the tested conditions, not a complete exploit or proof that every other path is safe.

## Try it

Allow 35 minutes. Work in `~/m20lab/memory`. Parts 1, 2 and 4 need the files the worked examples made: `observe.py`, `lifetime.c`, the `label` and `label-fixed` programs and the saved `overflow.stderr.txt`. If any is missing, rerun the worked examples' blocks in order; they overwrite their own files, so rerunning is safe. Part 3 needs only Python, and Part 5 is a writing task. Without Clang, read the captured outputs for Parts 1, 2 and 4 and do Parts 3 and 5 in full.

**Part 1: Find the exact boundary**

Purpose: show that the limit is seven characters plus the terminator, and that the repair handles the first failing length.

Do: run the original helper with seven and eight ASCII characters, then the corrected helper with eight.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/memory
# Try the original with exactly 7 bytes
python3 observe.py seven ./label 1234567
# Try the original with 8 bytes, which leaves no room for the terminator
python3 observe.py eight ./label 12345678
# Try the fixed version with 8 bytes
python3 observe.py fixed-eight ./label-fixed 12345678
```
```text
exit: 0
sanitizer: no AddressSanitizer error reported
label=1234567
exit: 1
sanitizer: stack-buffer-overflow
access: WRITE bytes: 9
exit: 0
sanitizer: no AddressSanitizer error reported
rejected: label needs at most 7 bytes plus terminator
```

Expected: seven characters print with exit 0. Eight characters give `stack-buffer-overflow` with a nine-byte write and exit 1. The corrected helper prints the rejection with exit 0 and no sanitizer error.

If it differs: a traceback ending in `FileNotFoundError` means a program wasn't built, so rerun the worked example's block and read `clang`'s messages. If eight characters print `label=12345678` with no sanitizer line, check that the `clang` line included `-fsanitize=address` and rebuild.

**Part 2: Repair the lifetime error**

Purpose: keep the value you need while the object is still alive, then release it.

Do: the Python step copies `lifetime.c` to `lifetime-fixed.c` with the read moved before `free`, then the block builds and observes it.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/memory
# Run the Python below: write lifetime-fixed.c, which saves the value before free (assert: stop unless the old lines are there once)
python3 - <<'PY'
from pathlib import Path
t = Path('lifetime.c').read_text()
old = '    free(count);\n    return *count;'
assert t.count(old) == 1
Path('lifetime-fixed.c').write_text(t.replace(old, '    int result = *count;\n    free(count);\n    return result == 7 ? 0 : 3;'))
PY
# Compile the repaired program with AddressSanitizer
clang -O0 -g -fsanitize=address -fno-omit-frame-pointer lifetime-fixed.c -o lifetime-fixed
# Run it through observe.py
python3 observe.py lifetime-fixed ./lifetime-fixed
```
```text
exit: 0
sanitizer: no AddressSanitizer error reported
```

Expected: exit 0 and no AddressSanitizer error. Rerunning is safe: it rewrites `lifetime-fixed.c` from `lifetime.c` each time.

If it differs: an `AssertionError` from the Python step means `lifetime.c` no longer matches the worked example, so rerun that block to recreate it. Exit 3 would mean the saved value wasn't 7.

**Part 3: Test a lock that covers only the write**

Purpose: check Question 4's claim with real threads. This part needs only Python.

Do: Question 4 claims that a lock around only the final assignment doesn't help. Test it: the block below keeps the barrier from the worked example but moves the lock so it covers only `count = old + 1`. Predict the count before you run it.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/memory
# Write partial-lock.py: the same forced interleaving, with the lock around the write only
cat > partial-lock.py <<'PY'
"""Lock around the write only, with the same forced interleaving as schedule.py."""
from threading import Barrier, Lock, Thread
barrier = Barrier(2)
lock = Lock()
count = 0
def write_locked():
    global count
    old = count
    barrier.wait()
    with lock:
        count = old + 1
threads = [Thread(target=write_locked) for _ in range(2)]
for t in threads: t.start()
for t in threads: t.join()
print('two increments, lock around the write only:', count)
PY
# Run it and compare the count
python3 partial-lock.py
```
```text
two increments, lock around the write only: 1
```

Expected: the count is 1, the same as the unlocked version.

If it differs: a 2 means the read `old = count` ended up after `barrier.wait()` or inside the lock, so compare your file with the block. If the script hangs, `Barrier(2)` and `range(2)` no longer match; press Ctrl+C and recreate the file from the block.

**Part 4: Read the raw report**

Purpose: find the lines in the saved raw stderr that support the reading "the copy was ten bytes, the object is eight".

Do: `grep -o` prints only the matching part of each line, and `grep -h` drops the file name in front of each match.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/memory
# Print only the matched text (-o): the size of the bad write in each saved report
grep -o 'WRITE of size [0-9]*' overflow.stderr.txt eight.stderr.txt
# Print the line naming the overflowed variable from each report, without file names (-h)
grep -h 'overflows this variable' overflow.stderr.txt eight.stderr.txt
```
```text
overflow.stderr.txt:WRITE of size 10
eight.stderr.txt:WRITE of size 9
    [32, 40) 'label' (line 5) <== Memory access at offset 40 overflows this variable
    [32, 40) 'label' (line 5) <== Memory access at offset 40 overflows this variable
```

Expected: one `WRITE of size` line per file, 10 for `northstar` and 9 for `12345678`, then one line per file describing `label`: a range of offsets eight bytes wide inside the stack frame, and a note that the access at the range's end offset overflows the variable.

If it differs: `No such file or directory` for `eight.stderr.txt` means you haven't run Part 1 yet. Offsets can differ with another Clang version; what matters is that the variable spans eight bytes and the reported access starts right after it.

**Part 5: Write the review comment**

Purpose: practice the reviewer's writing: turn the evidence into a comment a developer can act on.

Do: print the change as a unified diff. Lines starting with `-` were removed and lines starting with `+` were added; the two `--label` options put plain file names in the header instead of file dates. `diff` exits 1 when the files differ, which isn't an error here.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/memory
# Show the repair as a unified diff (-u), with the two file names as labels
diff -u --label label.c --label label-fixed.c label.c label-fixed.c
```
```text
--- label.c
+++ label-fixed.c
@@ -3,7 +3,12 @@
 int main(int argc, char **argv) {
     if (argc != 2) return 2;
     char label[8];
-    strcpy(label, argv[1]);
+    size_t length = strlen(argv[1]);
+    if (length >= sizeof label) {
+        puts("rejected: label needs at most 7 bytes plus terminator");
+        return 0;
+    }
+    memcpy(label, argv[1], length + 1);
     printf("label=%s\n", label);
     return 0;
 }
```

Then write a review comment of five to eight sentences in your notes. Say what is wrong in `label.c`, the boundary input that shows it, what the fix does, which inputs the fixed version was tested with, what the AddressSanitizer runs show and don't show, and which inputs to keep as regression tests.

Expected: a comment that names the eight-byte buffer, the unchecked `strcpy`, the eight-character boundary, the length check and `length + 1` copy, and the limits of the evidence, without claiming exploitation.

If it differs: compare yours with the model comment under Check your answers and add whatever it lacks, especially what the runs don't prove.

**Part 6: SEED Labs' Set-UID buffer-overflow lab (optional, online)**

Purpose: this lesson's parts found and fixed memory errors from the defender's side. The SEED Buffer-Overflow Attack Lab, from Syracuse University's free SEED project, has you exploit one on purpose, then turn the protections back on one by one and watch each stop you.

**Before you do it:** everything is free: the lab handout is licensed CC BY-NC-SA 4.0, and the SEED VM, a pre-built 64-bit Ubuntu 20.04 image, runs in VirtualBox, the course's only hypervisor. The SEED VM manual asks for the "Ubuntu (64-bit)" type, at least 1 GB of memory (2 GB recommended), VMSVGA graphics and NAT networking. The lab turns off address randomization and other protections, but only inside the SEED VM; never do that on your PC or your lab guests. The lab page plans about 2 hours supervised, or a week as a take-home project.

Do:

1. Set up the SEED VM by following the SEED VM manual linked from `https://seedsecuritylabs.org/labs.html`.
2. Open `https://seedsecuritylabs.org/Labs_20.04/Software/Buffer_Overflow_Setuid/`. Inside the VM, download `Labsetup.zip` and the handout, `Buffer_Overflow_Setuid.pdf`.
3. Do Task 1 (Getting Familiar with Shellcode), Task 2 (Understanding the Vulnerable Program) and Task 3 (Launching Attack on 32-bit Program, Level 1), following the handout.
4. Then do Task 9.a (Turn on the StackGuard Protection) and 9.b (Turn on the Non-executable Stack Protection), and write what each one changed.
5. Shut the SEED VM down. Keep it if you plan the later tasks; otherwise delete it in VirtualBox with **Remove** and **Delete all files**.

Expected: Task 3 gives you a root shell inside the SEED VM (`id` shows `euid=0`), and Tasks 9.a and 9.b each stop the same attack.

If it differs: if the attack crashes instead of giving a shell, check the handout's advice on the buffer's address and the return address first: the handout explains how to find both with `gdb`. If the VM won't start, recheck the manual's VirtualBox settings.

## Summary

- Memory accesses must respect both object bounds and lifetime.
- A stale pointer does not keep a released allocation alive.
- AddressSanitizer reports executed invalid accesses; clean runs have limited coverage.
- Mitigations can reduce consequences without repairing a memory defect.
- A lock must protect the complete shared-state operation that needs consistency.
- C string capacity includes the terminating byte.
- Keep the failing input and a valid input in the regression evidence.

### Key terms

- **Memory safety:** Respect for the valid bounds and lifetime of memory objects during access.
- **Use-after-free:** Access to an allocation after it has been released.
- **AddressSanitizer:** Compiler instrumentation and a runtime library that detect several kinds of memory error during execution.
- **Data race:** Accesses from two threads to the same memory location, at least one a write, that are not both atomic and not ordered by synchronization under the language memory model.
- **Buffer overflow:** A write beyond a buffer's capacity.

## Check your answers

1. **The object's lifetime ended.** Its former address remains in the pointer, but the program has released the allocation and cannot continue using that object.
2. **Only the executed cases were observed.** A run with no reported error is useful evidence for those runs only; unexecuted paths and unsupported defect classes remain outside it.
3. **The barrier forces both stale reads.** Both workers read zero before either writes, so both store one.
4. **The old value is part of the transaction.** Protecting only the write still allows two workers to compute from the same stale value.
5. **The terminator needs another byte.** Eight data bytes require at least nine bytes of destination space for this representation.
6. **No.** Ten is the total attempted copy size; the destination has eight bytes. The diagnostic does not claim ten overflow bytes.

**Try it answers.**

1. Seven characters printed normally. Eight triggered a stack-buffer-overflow with a nine-byte write. The corrected helper rejected eight characters and reported no AddressSanitizer error.
2. The corrected lifetime helper exited zero with no AddressSanitizer error reported. It copied the value while the allocation was alive and checked the saved value after freeing the allocation.
3. The real run printed `two increments, lock around the write only: 1`. **The lock arrived too late.** Both workers read 0 before the barrier released them, so each held a stale `old` when it took the lock, and the second write repeated the first. The lock made each assignment run alone; it didn't make the read and the write one transaction. That's the same result as the unlocked version, which is why the worked example puts the whole read-modify-write inside the lock.
4. **The size is the whole copy; the address is the first bad byte.** `WRITE of size 10` and `WRITE of size 9` are the full attempted copies, data plus terminator. The frame line shows `label` spanning eight bytes and says the access at the offset just past its end overflows it, so the report starts at the first byte outside `label` but counts the whole copy.
5. **A model comment.** "`strcpy(label, argv[1])` copies the whole argument into an eight-byte stack buffer with no size check, so any label of eight or more bytes writes past `label` (CWE-121). Boundary: `1234567` works; `12345678` needs nine bytes and AddressSanitizer reports a stack-buffer-overflow with a nine-byte write. The fix measures the argument with `strlen`, rejects it when the length is 8 or more, and copies `length + 1` bytes with `memcpy`. Under AddressSanitizer, `north` still prints, and `northstar` and `12345678` are rejected with no sanitizer error. Those runs cover only those inputs on this path; they say nothing about other code, non-ASCII input or exploitability. Please keep `1234567`, `12345678` and `northstar` as regression cases, add `1234567` to the fixed version's tests, and decide whether a rejection should exit non-zero."

**Part 6.** The handout grades nothing; your notes are the evidence. StackGuard places a canary value before the return address and checks it before the function returns: the overflow overwrites the canary, and the program stops with "stack smashing detected". The non-executable stack lets the overflow change the return address, but the shellcode on the stack can't run, so the program crashes instead. Neither fixes the bug: the safe answer is still this lesson's, a bounds-checked copy.

## Sources and further reading

Sources and facts checked as of November 6, 2026 (the Google 2025 post and the Ubuntu runtime note on November 8, 2026; the CWE-120 and CWE-121 entries, the data race definition, the AddressSanitizer production note and the Ubuntu package relationship on November 13, 2026). The labs are original local training examples.

- Google, [Memory Safe Languages in Android 13](https://security.googleblog.com/2022/12/memory-safe-languages-in-android-13.html) (December 1, 2022): historical Android vulnerability trend and language adoption.
- Google, [Rust in Android: move fast and fix things](https://blog.google/security/rust-in-android-move-fast-fix-things/) (Jeff Vander Stoep, November 13, 2025): memory-safety vulnerabilities below 20 percent of total Android vulnerabilities for the first time, for 2025 (close to final when published).
- Clang, [AddressSanitizer](https://clang.llvm.org/docs/AddressSanitizer.html): instrumentation, supported error categories and compile/link options.
- MITRE, [CWE-787: Out-of-bounds Write](https://cwe.mitre.org/data/definitions/787.html): bounds errors and consequences.
- MITRE, [CWE-121: Stack-based Buffer Overflow](https://cwe.mitre.org/data/definitions/121.html): the stack variant of an out-of-bounds write that the `label.c` lab shows.
- MITRE, [CWE-120: Buffer Copy without Checking Size of Input](https://cwe.mitre.org/data/definitions/120.html): copying input without checking it fits, the pattern behind `strcpy` misuse.
- MITRE, [CWE-416: Use After Free](https://cwe.mitre.org/data/definitions/416.html): lifetime errors and limitations of simple pointer cleanup.
- MITRE, [CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization](https://cwe.mitre.org/data/definitions/362.html): shared-resource synchronization defects.
- cppreference, [Memory model (C)](https://en.cppreference.com/w/c/language/memory_model): conflicting evaluations, the definition of a data race and that a data race is undefined behavior.
- Ubuntu, [libclang-common-18-dev in noble](https://packages.ubuntu.com/noble/libclang-common-18-dev): lists `libclang-rt-18-dev` as a recommended package, not a dependency.
- Microsoft, Security Update Guide, [CVE-2026-33824](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-33824) (read through the guide's public API, November 27, 2026): double free in the Windows IKE extension, Critical, CVSS 9.8, released April 14, 2026, the UDP 500 and 4500 mitigation.
- Microsoft Security, [Defense at AI speed](https://www.microsoft.com/en-us/security/blog/?p=147293) (May 2026): CVE-2026-33824 in ikeext.dll among the vulnerabilities MDASH found.
- CISA, [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (JSON feed version 2026.11.27): CVE-2026-33824 added August 18, 2026.
- MITRE, [CWE-415: Double Free](https://cwe.mitre.org/data/definitions/415.html) (CWE 5.0): freeing the same memory twice can corrupt the allocator's data and lead to code execution.
- SEED Labs (Syracuse University), [Buffer-Overflow Attack Lab (Set-UID Version)](https://seedsecuritylabs.org/Labs_20.04/Software/Buffer_Overflow_Setuid/) (Labsetup.zip, handout Buffer_Overflow_Setuid.pdf with Tasks 1 to 9, licensed CC BY-NC-SA 4.0; about 2 hours supervised), [SEED Labs 2.0](https://seedsecuritylabs.org/labs.html) (64-bit Ubuntu 20.04 VM) and the [SEED VM manual](https://github.com/seed-labs/seed-labs/blob/master/manuals/vm/seedvm-manual.md) (VirtualBox, Ubuntu (64-bit), 2 GB recommended, VMSVGA, NAT), read December 14, 2026. Used by Try it Part 6 (optional).

---

Previous: [The secure development lifecycle](20-01_secure-sdlc.md) (Lesson 20.1)

[Module 20 overview](00_Module_overview.md)

Next: [Security testing tools: SAST, DAST and SCA](20-03_sast-dast-sca.md) (Lesson 20.3)

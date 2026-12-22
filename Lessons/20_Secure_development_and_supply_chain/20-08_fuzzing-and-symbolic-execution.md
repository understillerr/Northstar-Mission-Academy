# Lesson 20.8: Fuzzing and symbolic execution

Module 20: Secure development and supply chain · about 110 minutes · status: reviewed · facts checked 2026-12-08

## Why this matters

[Memory safety and memory corruption](20-02_memory-safety.md) (Lesson 20.2) found two memory errors by running a program on inputs someone chose. Somebody has to think of the input that breaks the program, and the bugs that matter are usually the ones nobody thought of. Fuzzing turns that around: a program generates inputs by the hundred thousand, runs the code on each one, and keeps the ones that crash it. Symbolic execution goes the other way: instead of trying inputs, it works out which input reaches a given line.

Both are everyday tools for the people who write and ship code, and for the people who check it. In April 2014 a missing bounds check in OpenSSL's heartbeat code, Heartbleed, let anyone on the internet read memory from servers that used it. This lesson builds that kind of bug into a small parser written for the course, finds it with two fuzzers, fixes it and proves the fix by fuzzing again. Then it fuzzes a small network service, also written for the course, finds the requests that make it fail and reads what its log shows, and uses angr to pull a hidden code path out of a compiled program. Each tool's section ends with the fix it leads to, or with what a defender sees.

## Before you start

- Recall stack, heap and process memory from [Processes, threads and memory](../02_How_computers_work/02-03_processes-and-memory.md) (Lesson 2.3), and bounds errors, AddressSanitizer and reading the C in [Memory safety and memory corruption](20-02_memory-safety.md) (Lesson 20.2) from [Memory safety and memory corruption](20-02_memory-safety.md) (Lesson 20.2). This lesson's C is no harder than that lesson's.
- Recall static and dynamic testing, and why a tool finding nothing proves little, from [Security testing tools: SAST, DAST and SCA](20-03_sast-dast-sca.md) (Lesson 20.3).
- Recall network namespaces from [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1), and sockets and ports from [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4).
- Recall functions, exceptions and writing a tool in Python from [Python in depth: building a tested tool](../08_Scripting_automation_and_version_control/08-09_python-depth.md) (Lesson 8.9).
- Recall why you test only what you own or have written permission to test, from [Law, ethics and permission](../01_Security_orientation/01-04_law-and-ethics.md) (Lesson 1.4).

Everything runs in your WSL2 Ubuntu 24.04 terminal. You need Clang and its sanitizer runtime from [Memory safety and memory corruption](20-02_memory-safety.md) (Lesson 20.2)'s install line; the same package holds libFuzzer, so nothing more is needed for it. Install AFL++ once. Ubuntu 24.04 calls the package `afl++`; it changes the system, needs internet, and `apt` asks for your sudo password:

**Linux**

```
# Install AFL++
sudo apt install afl++
```

angr gets its own Python environment, pinned to the version the course ran. This changes only your home folder (about 520 MB) and needs internet but not sudo:

**Linux**

```
# Make a virtual environment and install the pinned angr version into it
python3 -m venv ~/m20angr-venv && ~/m20angr-venv/bin/pip install angr==10.0.8
```

**Work only on a system you administer.** Every program in this lesson is the course's own: a record parser, a small network service and a door-panel program, all written by the blocks. The network part adds one network namespace (`m20-fz`) with only its loopback interface, a folder (`/opt/m20fz`) and one server, and its fuzzer talks only to `127.0.0.1` inside that namespace, 20 cases a second. If you have to stop in between, run that section's cleanup block first. Pointing a fuzzer at a program or a server you don't own or have written permission to test is not a lab exercise: a crash on someone else's service is an outage you caused.

The course ran every block on December 8, 2026, in WSL2 Ubuntu 24.04 (kernel 6.18.58.1-microsoft-standard-WSL2) from a fresh home folder, with Clang 18.1.3, AFL++ 4.09c (which builds with its own Clang 17), Python 3.12.3, angr 10.0.8 and iproute2 6.1.0. The fuzzers run with a fixed seed, so your libFuzzer, protocol fuzzer and angr results should match; AFL++ is timed, so how many crashes it saves can differ, but the kinds it finds should not.

## What you'll be able to do

- Write a libFuzzer fuzz target for a C function, run it with a sanitizer, read the crash and keep the input as a regression test.
- Fuzz a program with AFL++, triage what it saved into distinct bugs, fix them and show the fix by fuzzing again.
- Write a small mutation fuzzer for a network service, read the failures in the service's log, and add the checks that turn them into logged refusals.
- Use angr to find an input that reaches a chosen line of a compiled program, and explain what that means for secrets and hidden paths in shipped code.
- Explain Heartbleed: the bug, the fix, and what a defender could and couldn't see.

## Coverage-guided fuzzing with libFuzzer

### The problem

The course's NSR format is one record: a type byte, a two-byte length, then that many bytes of payload. Type 1, ECHO, copies the payload into a reply; type 2, NAME, keeps a short name. `nsr.c` handles both, and it has two mistakes: the ECHO branch trusts the length the record declares instead of the bytes that arrived, and the NAME branch checks the copy against the input but not against the 16 bytes the name has. Ordinary inputs work fine. Which input breaks it, and how would you find it without reading every line?

### Fuzzing, and why coverage matters

Fuzzing means feeding a program a stream of generated inputs and watching for failures. Random bytes alone get nowhere: almost every random record fails the first check and the deep branches never run. **Coverage-guided fuzzing** fixes that: the compiler adds counters to every branch, the fuzzer mutates inputs it already has, and it keeps any new input that reached code no earlier input reached. Its collection of inputs, the corpus, grows toward the program's deep paths. LLVM's documentation calls libFuzzer an in-process, coverage-guided, evolutionary fuzzing engine.

In-process means libFuzzer doesn't start your program for each input; it calls one function of yours in a loop, many thousands of times a second. That function is the **fuzz target**: in the documentation's words, a function that accepts an array of bytes and does something interesting with them using the API under test. Its rules follow from the loop: it must not call `exit()`, must tolerate any input (empty, huge, malformed), and must be as deterministic and fast as it can be. A fuzzer only notices what makes a program fail loudly, so the target is built with AddressSanitizer too: an over-read that would quietly return stale bytes becomes a report and a stop.

Four options matter here. `-seed=1` fixes the random choices, so a run can be repeated (the default, 0, picks a new seed every time). `-runs=` stops after that many inputs. The first folder named gets every new input the fuzzer keeps; the later ones are only read, which is why the blocks give it an empty `work` folder first and the two seeds second. On a crash, libFuzzer stops and writes the input to a file named `crash-` and its SHA-1.

![The coverage-guided fuzzing loop: take an input from the corpus, mutate it, run the fuzz target built with counters and AddressSanitizer, and keep the input only if it reached new code. A loud failure stops libFuzzer and saves a crash file named by its SHA-1, and crash triage replays and groups crashes so each bug is fixed once.](assets/20-08-coverage-loop.svg)

### Worked example: fuzz the parser

**Linux**

```bash
# Make this lesson's folder and work in it
mkdir -p ~/m20lab/fuzz && cd ~/m20lab/fuzz
# Write nsr.c: the course's record parser, with two bounds mistakes in it
cat > nsr.c <<'C'
#include <stdint.h>
#include <stddef.h>
#include <string.h>
/* One NSR record: a type (1 byte), the payload's length (2 bytes, big-endian), then the payload. */
int nsr_handle(const uint8_t *data, size_t size, uint8_t *reply, size_t cap) {
    if (size < 3) return -1;
    size_t len = (size_t)data[1] << 8 | data[2];
    if (data[0] == 1) {                    /* ECHO: copy the payload into the reply */
        if (len > cap) return -1;
        memcpy(reply, data + 3, len);      /* trusts len, never checks size */
        return (int)len;
    }
    if (data[0] == 2) {                    /* NAME: keep a short name */
        char name[16];
        size_t n = len <= size - 3 ? len : size - 3;
        memcpy(name, data + 3, n);         /* checks the input, never the name's size */
        return n > 0 && name[0] == 'N';
    }
    return -1;
}
C
# Write fuzz_nsr.c: the fuzz target, the function libFuzzer calls with every input it makes
cat > fuzz_nsr.c <<'C'
#include <stdint.h>
#include <stddef.h>
int nsr_handle(const uint8_t *data, size_t size, uint8_t *reply, size_t cap);
static uint8_t reply[65536];
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    nsr_handle(data, size, reply, sizeof reply);
    return 0;
}
C
# Two seed inputs: an ECHO record carrying "hi" and a NAME record carrying "North"
mkdir -p seeds && printf '\x01\x00\x02hi' > seeds/echo && printf '\x02\x00\x05North' > seeds/name
# Build the target with libFuzzer and AddressSanitizer (-fsanitize=fuzzer,address), debug lines on (-g)
clang -g -O1 -fsanitize=fuzzer,address fuzz_nsr.c nsr.c -o fuzz_nsr
# Fuzz: a fixed seed, at most 100,000 inputs, new finds kept in work/, the seeds read from seeds/; the report goes to libfuzzer.log
rm -rf work && mkdir work && ./fuzz_nsr -seed=1 -runs=100000 work seeds 2> libfuzzer.log; echo "fuzz_nsr exit $?"
# What it found: the kind of error and the access
grep -o -m1 'AddressSanitizer: [a-z-]*' libfuzzer.log; grep -o -m1 '^[A-Z]* of size [0-9]*' libfuzzer.log
# The input that did it, saved by libFuzzer, byte by byte
ls crash-* && xxd crash-*
```

```text
fuzz_nsr exit 1
AddressSanitizer: heap-buffer-overflow
READ of size 153
crash-ec515dd5510381cad805502bceafd6ab0be84d9c
00000000: 0100 9902 68                             ....h
```

Read it as the parser's developer:

- **The input.** `01 00 99 02 68`: type 1 (ECHO), a declared length of `0x0099`, 153 bytes, and a payload of 2 bytes. The ECHO branch checked 153 against the reply's size, which is fine, and never against the 2 bytes that arrived.
- **The report.** AddressSanitizer stopped a 153-byte read that ran past the end of the heap buffer holding the 5-byte input. Without the sanitizer, a read like that doesn't have to crash at all: the copy can simply return whatever lies after the input in memory, which is exactly what made Heartbleed dangerous.
- **The exit status.** 1 is AddressSanitizer stopping the process, the same as in [Memory safety and memory corruption](20-02_memory-safety.md) (Lesson 20.2). libFuzzer ran no more inputs after the first crash.

The crash file is now worth keeping. Running `./fuzz_nsr` with a file name instead of a folder runs that one input, so the file is a ready-made regression test: once the bug is fixed, it should pass forever.

### Check your understanding

1. Why does a coverage-guided fuzzer reach the ECHO branch's copy so quickly, when random bytes would mostly fail the first checks?
2. What would the same 153-byte read have done in a build without AddressSanitizer, and why does that make the sanitizer part of the fuzzing setup?

## AFL++ and crash triage

### The problem

libFuzzer stops at the first crash, and it needs a fuzz target written for it. Much code is a program that reads a file or a socket, and a parser can hold more than one bug. How do you fuzz a whole program, keep going after the first crash, and then tell how many different bugs the saved crashes are?

### A fuzzer that runs the program

AFL++ starts the program again for each input and passes the input as a file: `@@` on its command line stands for that file's name. Coverage still guides it; its compiler, `afl-clang-fast`, adds the counters, and `AFL_USE_ASAN=1` adds AddressSanitizer too (its own documentation lists that variable as the switch for the address sanitizer). It keeps running until you stop it or until `-V`, which its help describes as fuzzing for a specified time and then terminating. `-s` uses a fixed seed. Everything it finds goes under the output folder: `crashes/` holds, in its documentation's words, unique test cases that cause the program to receive a fatal signal, and the `fuzzer_stats` file counts them as `saved_crashes`.

AFL++ decides what counts as a unique crash by the path through the code (its documentation calls this coverage-based grouping), so ten saved crashes can be one bug reached ten ways. **Crash triage** is the step after fuzzing: replay every saved crash in a build that explains it, group them by what actually went wrong, and fix each group once. The blocks replay them through a plain AddressSanitizer build and keep the kind of error and the direction of the access.

### Worked example: fuzz the program, then triage

`nsr_file.c` reads one record from a file into a buffer exactly as big as the bytes read, so a read past the record is a read past the buffer, and calls the same `nsr_handle`. The block builds it twice: once with AFL++'s compiler for fuzzing, once with plain Clang for triage. It then starts AFL++ once without help, to show you the first thing it checks on WSL2.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m20lab/fuzz
# Write nsr_file.c: a small program that reads one record from a file and hands it to nsr_handle
cat > nsr_file.c <<'C'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int nsr_handle(const uint8_t *data, size_t size, uint8_t *reply, size_t cap);
int main(int argc, char **argv) {
    static uint8_t buf[65536], reply[65536];
    if (argc != 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    size_t size = fread(buf, 1, sizeof buf, f);
    fclose(f);
    uint8_t *data = malloc(size ? size : 1);   /* exactly the bytes read, so a sanitizer sees any read past them */
    if (!data) return 2;
    memcpy(data, buf, size);
    printf("result %d\n", nsr_handle(data, size, reply, sizeof reply));
    free(data);
    return 0;
}
C
# Build it with AFL++'s compiler and AddressSanitizer (AFL_USE_ASAN=1): this copy is the one AFL++ runs
AFL_USE_ASAN=1 afl-clang-fast -g nsr_file.c nsr.c -o nsr_afl 2> afl-build.log
# Build it again with plain clang and AddressSanitizer: this copy is for reading crashes
clang -g -O0 -fsanitize=address nsr_file.c nsr.c -o nsr_asan
# Start AFL++ the plain way first: it checks where this system sends crash reports, and stops
AFL_NO_UI=1 afl-fuzz -i seeds -o out -V 20 -- ./nsr_afl @@ 2>&1 | sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' | grep -E 'Hmm, your system|PROGRAM ABORT'
# Fuzz for 20 seconds (-V 20) with a fixed seed (-s 1); AFL_NO_UI=1 prints plain lines instead of its status screen
rm -rf out && AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_NO_UI=1 afl-fuzz -i seeds -o out -V 20 -s 1 -- ./nsr_afl @@ > afl.log 2>&1; echo "afl-fuzz exit $?"
# Did it save any crash? (saved_crashes, in the stats file it keeps)
awk '$1 == "saved_crashes" { print ($3 > 0 ? "crashes saved: yes" : "crashes saved: none") }' out/default/fuzzer_stats
# Triage: run every saved crash through the AddressSanitizer copy, keep the kind of error and the access, and list each pair once
for c in out/default/crashes/id*; do ASAN_OPTIONS=detect_leaks=0 ./nsr_asan "$c" 2>&1 | sed -n -E 's/.*ERROR: AddressSanitizer: ([a-z-]+).*/\1/p; s/^(READ|WRITE) of size.*/\1/p' | paste -sd' '; done | sort -u
```

```text
[-] Hmm, your system is configured to send core dump notifications to an
[-] PROGRAM ABORT : Pipe at the beginning of 'core_pattern'
afl-fuzz exit 0
crashes saved: yes
heap-buffer-overflow READ
stack-buffer-overflow WRITE
```

What happened:

- **The first start stopped.** WSL2 sends crash reports to a helper program (`/proc/sys/kernel/core_pattern` begins with a pipe), and AFL++ refuses to start: a crash would reach it late, and could be counted as a timeout. Its own message offers two ways out: as root, change `core_pattern` for the whole system, or, if you're just testing, set `AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1`. The block takes the second, which changes nothing outside this one run. On a dedicated fuzzing machine you would take the first.
- **The 20-second run saved crashes.** The exact count changes from run to run, because AFL++ is timed and every machine runs at its own speed.
- **Triage found two kinds.** A heap-buffer-overflow on a READ, the ECHO bug libFuzzer found, and a stack-buffer-overflow on a WRITE: the NAME branch copying more than 16 bytes into `name`. Two bugs, however many files `crashes/` holds.

### Worked example: fix both, fuzz again, keep the crashes

The fix is two lines: the ECHO branch refuses a record whose declared length is more than the bytes that arrived, and the NAME branch refuses a copy bigger than `name`. Then both fuzzers run again on the fixed parser, and every input that ever crashed the old one is replayed through the new one.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m20lab/fuzz
# Write nsr_fixed.c from nsr.c: check the declared length against the bytes that arrived, and the copy against the name's size (assert: stop unless each old line is there once)
python3 - <<'PY'
from pathlib import Path
t = Path('nsr.c').read_text()
fixes = [('        memcpy(reply, data + 3, len);      /* trusts len, never checks size */\n',
          '        if (len > size - 3) return -1;     /* the length must match the bytes that came */\n'
          '        memcpy(reply, data + 3, len);\n'),
         ("        memcpy(name, data + 3, n);         /* checks the input, never the name's size */\n",
          '        if (n > sizeof name) return -1;    /* and the copy must fit where it goes */\n'
          '        memcpy(name, data + 3, n);\n')]
for old, new in fixes:
    assert t.count(old) == 1
    t = t.replace(old, new)
Path('nsr_fixed.c').write_text(t)
PY
# libFuzzer on the fixed parser: the same seed, twice as many inputs, a fresh work folder
clang -g -O1 -fsanitize=fuzzer,address fuzz_nsr.c nsr_fixed.c -o fuzz_fixed
# Run it; the report goes to libfuzzer-fixed.log
rm -rf work2 && mkdir work2 && ./fuzz_fixed -seed=1 -runs=200000 work2 seeds 2> libfuzzer-fixed.log; echo "fuzz_fixed exit $?"
# Its closing line, without the time it took
grep -o 'Done [0-9]* runs' libfuzzer-fixed.log
# AFL++ on the fixed parser: build, then 20 seconds as before
AFL_USE_ASAN=1 afl-clang-fast -g nsr_file.c nsr_fixed.c -o nsr_afl_fixed 2>> afl-build.log
# Run it into out2/
rm -rf out2 && AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_NO_UI=1 afl-fuzz -i seeds -o out2 -V 20 -s 1 -- ./nsr_afl_fixed @@ > afl-fixed.log 2>&1; echo "afl-fuzz exit $?"
# Its saved crashes this time
awk '$1 == "saved_crashes" { print ($3 > 0 ? "crashes saved: yes" : "crashes saved: none") }' out2/default/fuzzer_stats
# The old crashes become regression tests: every input that crashed the old parser, through an AddressSanitizer build of the fixed one
clang -g -O0 -fsanitize=address nsr_file.c nsr_fixed.c -o nsr_asan_fixed
# Each distinct result once (-1 is the parser's refusal)
for c in crash-* out/default/crashes/id*; do ASAN_OPTIONS=detect_leaks=0 ./nsr_asan_fixed "$c" 2>&1; done | sort -u
```

```text
fuzz_fixed exit 0
Done 200000 runs
afl-fuzz exit 0
crashes saved: none
result -1
```

libFuzzer ran all 200,000 inputs with the same seed and found nothing; AFL++ saved no crash in 20 seconds; and every old crash input now gets `result -1`, the parser's refusal, with no sanitizer report. That is the evidence a fix needs, and its limit: a fuzzer that finds nothing has not proved the code correct, only that these runs, with this target and these seeds, reached no failure. The saved crash inputs belong in the project's tests, so the same bug can't come back quietly.

### Check your understanding

3. AFL++ saved several crash files. Why is "how many files are in `crashes/`" the wrong answer to "how many bugs did it find"?
4. The fixed parser passed 200,000 libFuzzer inputs and 20 seconds of AFL++. What does that show, and what doesn't it?

## Fuzzing a network protocol

### The problem

Not every parser is a C function you can link a fuzzer to. A service that takes records over a socket can only be reached through the socket. The course's NSR service is a few lines of Python using the standard library's `socketserver`: one record per connection, one log line per record. Python can't read past the end of a buffer, so Heartbleed's mistake can't leak memory here. What can still go wrong, and what does the service's owner see when it does?

### Mutate, send, watch

A protocol fuzzer is the same idea one level up: take good records, change them (set a byte, flip a bit, cut the record short, add bytes), send each one, and watch for answers that aren't normal: no answer at all, or an echo shorter than it claimed to be. `fuzz.py` uses Python's `random.Random(1)`, a random generator with a fixed seed, so the same 200 cases come out every run, and it waits 0.05 seconds between cases. Nothing here would stop it pointing anywhere else, which is why it talks only to `127.0.0.1` inside a namespace that has no other network.

The service logs one line per record. `socketserver` calls `handle_error` when a request fails; its own help says the default is to print a traceback and continue. The course's service overrides it to log one line instead: who sent the request and the name of the exception.

### Worked example: the service and three records

The first block records what the lab will add, makes the namespace, writes the service, starts it as `nobody` and sends three records: a good ECHO, a good NAME and the Heartbleed shape, an ECHO that declares 200 bytes and carries 2.

**Linux**

```bash
# Make this section's folder and work in it
mkdir -p ~/m20lab/proto && cd ~/m20lab/proto
# Record what this lab will add, before it adds anything: namespaces, the service's folder, and any Python running
{ ip netns list; ls -d /opt/m20fz; pgrep -a python; } > before.txt 2>/dev/null
# One namespace, m20-fz, with only its loopback interface up: nothing inside it can reach another network
sudo ip netns add m20-fz && sudo ip -n m20-fz link set lo up
# Write nsr_server.py: the course's NSR service, one record per connection, one log line per record
cat > nsr_server.py <<'PY'
"""The course's NSR service: one record per connection, one log line per record. usage: nsr_server.py ADDRESS PORT"""
import socketserver
import sys


def echo(payload, length):
    return b'echo ' + payload[:length] + b'\n'


def name(payload, length):
    return b'hello ' + payload[:length].decode('ascii').encode() + b'\n'


HANDLERS = {1: echo, 2: name}


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request.recv(4096)
        rtype, length = data[0], int.from_bytes(data[1:3], 'big')
        reply = HANDLERS[rtype](data[3:], length)
        self.request.sendall(reply)
        print('OK type=%d declared=%d carried=%d from %s' % (rtype, length, len(data) - 3, self.client_address[0]), flush=True)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        # one line per failed request: who sent it and what went wrong
        print('ERROR from %s: %s' % (client_address[0], sys.exc_info()[0].__name__), flush=True)


Server((sys.argv[1], int(sys.argv[2])), Handler).serve_forever()
PY
# Put it where the service's account can read it
sudo install -d -o root -g root -m 0755 /opt/m20fz && sudo install -o root -g root -m 0644 nsr_server.py /opt/m20fz/nsr_server.py
# Start it as nobody inside the namespace, on 127.0.0.1 port 7000; its log goes to server.log
sudo ip netns exec m20-fz runuser -u nobody -- python3 -u /opt/m20fz/nsr_server.py 127.0.0.1 7000 > server.log 2>&1 &
# Wait until it listens
until sudo ip netns exec m20-fz ss -tlnH | grep -q ':7000 '; do sleep 1; done
# Write send.py: send one record, given in hex, and print the answer
cat > send.py <<'PY'
"""Send one NSR record given in hex to the course's service and print its answer. usage: send.py HEX"""
import socket
import sys

with socket.create_connection(('127.0.0.1', 7000), timeout=2) as s:
    s.sendall(bytes.fromhex(sys.argv[1]))
    s.shutdown(socket.SHUT_WR)
    print('answer:', s.recv(4096) or 'none')
PY
# An ECHO carrying "hi", a NAME carrying "North", and the Heartbleed shape: an ECHO that declares 200 bytes and carries 2
for r in 0100026869 0200054e6f727468 0100c86869; do sudo ip netns exec m20-fz runuser -u "$(id -un)" -- python3 send.py $r; done
# The service's log so far
cat server.log
```

```text
answer: b'echo hi\n'
answer: b'hello North\n'
answer: b'echo hi\n'
OK type=1 declared=2 carried=2 from 127.0.0.1
OK type=2 declared=5 carried=5 from 127.0.0.1
OK type=1 declared=200 carried=2 from 127.0.0.1
```

The Heartbleed-shaped record got `echo hi`: Python's slice `payload[:length]` stops at the end of the bytes that exist, so nothing leaked. The log still recorded a request that declared 200 bytes and carried 2, and the service answered it anyway.

### Worked example: 200 cases

**Linux**

```bash
# Work in this section's folder
cd ~/m20lab/proto
# Write fuzz.py: a mutation fuzzer for this service only, one record per connection, 20 a second, a fixed number of cases
cat > fuzz.py <<'PY'
"""Mutate two good NSR records and send each result to the course's service, one per connection, 20 a second.
Reports the cases that got no answer and the echoes shorter than they declared. usage: fuzz.py ADDRESS PORT CASES"""
import random
import socket
import sys
import time

host, port, cases = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
SEEDS = [b'\x01\x00\x02hi', b'\x02\x00\x05North']
rng = random.Random(1)


def mutate(record):
    b = bytearray(record)
    for _ in range(rng.randint(1, 3)):
        op = rng.choice(['set', 'flip', 'cut', 'add'])
        if op == 'set' and b:
            b[rng.randrange(len(b))] = rng.randrange(256)
        elif op == 'flip' and b:
            b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
        elif op == 'cut' and b:
            del b[rng.randrange(len(b)):]
        else:
            b += bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
    return bytes(b)


silent, short, answered = [], [], 0
for _ in range(cases):
    case = mutate(rng.choice(SEEDS))
    with socket.create_connection((host, port), timeout=2) as s:
        s.sendall(case)
        s.shutdown(socket.SHUT_WR)
        try:
            reply = s.recv(4096)
        except (ConnectionResetError, TimeoutError):
            reply = b''
    if not reply:
        silent.append(case)
    elif reply.startswith(b'echo ') and len(reply) - 6 < int.from_bytes(case[1:3], 'big'):
        short.append(case)
    else:
        answered += 1
    # The rate limit: 20 cases a second
    time.sleep(0.05)
print('cases %d | answered %d | no answer %d | echo shorter than declared %d' % (cases, answered, len(silent), len(short)))
for c in silent[:3]:
    print('no answer:', c.hex(' ') or '(empty)')
for c in short[:2]:
    print('short echo:', c.hex(' '))
PY
# Run 200 cases from inside the namespace, as you
sudo ip netns exec m20-fz runuser -u "$(id -un)" -- python3 fuzz.py 127.0.0.1 7000 200
# The service's side: its log lines grouped by what happened (the three earlier lines included)
sed -E 's/ declared=.*//' server.log | sort | uniq -c | sort -rn
```

```text
cases 200 | answered 108 | no answer 65 | echo shorter than declared 27
no answer: 82 00 02 68 e4 f1 c2 6b 30 f9 0e c7 dd
no answer: a2 c3 02 68 0d
no answer: (empty)
short echo: 01 00 02
short echo: 01 00 71
     71 OK type=2
     67 OK type=1
     41 ERROR from 127.0.0.1: KeyError
     19 ERROR from 127.0.0.1: UnicodeDecodeError
      5 ERROR from 127.0.0.1: IndexError
```

Read both sides:

- **The fuzzer.** 65 cases got no answer, and 27 echoes came back shorter than they declared. The first record it lists starts with `82`, a type the service doesn't know; the third is an empty record.
- **The service.** Exactly 65 `ERROR` lines, one for each case that got no answer: `KeyError` 41 times (a type byte that isn't 1 or 2, the handler table lookup failing), `UnicodeDecodeError` 19 times (a NAME whose bytes aren't ASCII), and `IndexError` 5 times (an empty record, no type byte to read). Each one ended a request with no reply.
- **What a defender sees.** A burst of failed requests from one address, in seconds, with three kinds of error, is what fuzzing looks like in a service's log, whoever is doing it. A count of errors per source address, alerting above a threshold, would catch it. Here every line says `127.0.0.1`, because the fuzzer ran inside the namespace.

### Worked example: check every record, then fuzz again

The fix is a `check` function that runs before any handler: a record shorter than 3 bytes, an unknown type, a declared length that doesn't match the bytes that arrived, or a NAME that isn't ASCII gets `ERR` and the reason, and the service logs `REJECT` with the reason and the sender. The block swaps the fixed service in, sends the Heartbleed shape again, and reruns the same 200 cases.

**Linux**

```bash
# Work in this section's folder
cd ~/m20lab/proto
# Write nsr_server_fixed.py from nsr_server.py: check every record before handling it; a bad one gets ERR and a REJECT line (assert: stop unless each old part is there once)
python3 - <<'PY'
from pathlib import Path
t = Path('nsr_server.py').read_text()
check = '''def check(data):
    """Return why a record is refused, or None if it is well formed."""
    if len(data) < 3:
        return 'short'
    if data[0] not in HANDLERS:
        return 'type'
    if int.from_bytes(data[1:3], 'big') != len(data) - 3:
        return 'length'
    if data[0] == 2 and not data[3:].isascii():
        return 'name'
    return None


HANDLERS = {1: echo, 2: name}
'''
guard = '''        data = self.request.recv(4096)
        problem = check(data)
        if problem:
            self.request.sendall(b'ERR ' + problem.encode() + b'\\n')
            print('REJECT %s from %s' % (problem, self.client_address[0]), flush=True)
            return
'''
for old, new in [('HANDLERS = {1: echo, 2: name}\n', check), ('        data = self.request.recv(4096)\n', guard)]:
    assert t.count(old) == 1
    t = t.replace(old, new)
Path('nsr_server_fixed.py').write_text(t)
PY
# Stop the old service: every program in the namespace
sudo ip netns pids m20-fz | xargs -r sudo kill
# Wait until none is left
while sudo ip netns pids m20-fz | grep -q .; do sleep 1; done
# Put the fixed service in its place
sudo install -o root -g root -m 0644 nsr_server_fixed.py /opt/m20fz/nsr_server.py
# Start it as before; its log goes to server-fixed.log
sudo ip netns exec m20-fz runuser -u nobody -- python3 -u /opt/m20fz/nsr_server.py 127.0.0.1 7000 > server-fixed.log 2>&1 &
# Wait until it listens
until sudo ip netns exec m20-fz ss -tlnH | grep -q ':7000 '; do sleep 1; done
# The Heartbleed-shaped record again
sudo ip netns exec m20-fz runuser -u "$(id -un)" -- python3 send.py 0100c86869
# The same 200 cases (the same seed, so the same records)
sudo ip netns exec m20-fz runuser -u "$(id -un)" -- python3 fuzz.py 127.0.0.1 7000 200
# The fixed service's log, grouped the same way
sed -E 's/ declared=.*//' server-fixed.log | sort | uniq -c | sort -rn
```

```text
answer: b'ERR length\n'
cases 200 | answered 200 | no answer 0 | echo shorter than declared 0
    117 REJECT length from 127.0.0.1
     34 REJECT short from 127.0.0.1
     30 REJECT type from 127.0.0.1
      9 OK type=1
      6 REJECT name from 127.0.0.1
      5 OK type=2
```

Every case got an answer. The Heartbleed shape now gets `ERR length`, and the log has no `ERROR` at all: 117 refusals for the length (one of them for the Heartbleed record sent first), 34 for records too short, 30 for unknown types, 6 for names that aren't ASCII, and 14 well-formed records handled. The failures became refusals with reasons, which is better for the service and for its defenders: a `REJECT` line names what was wrong and who sent it, and a count of them per source is an alert you can write.

### Worked example: remove it all and compare

**Linux**

```bash
# Work in this section's folder
cd ~/m20lab/proto
# Stop the service: every program in the namespace
sudo ip netns pids m20-fz | xargs -r sudo kill
# Wait until none is left
while sudo ip netns pids m20-fz | grep -q .; do sleep 1; done
# Delete the namespace and the service's folder
sudo ip netns del m20-fz && sudo rm -r /opt/m20fz
# Record the same list as before.txt
{ ip netns list; ls -d /opt/m20fz; pgrep -a python; } > after.txt 2>/dev/null
# Compare the two byte for byte
cmp before.txt after.txt && echo "after.txt and before.txt are identical"
```

```text
after.txt and before.txt are identical
```

The namespace, the service's folder and the service are gone, and the list matches the one taken before the lab started. The files in `~/m20lab` stay for Try it.

### Check your understanding

5. The service is written in Python. Why did the Heartbleed-shaped record leak nothing, and why is it still worth refusing?
6. The fuzzer saw 65 cases with no answer and the service logged 65 `ERROR` lines. Why do the numbers match, and which of the two would a defender of a real service have?

## Symbolic execution with angr

### The problem

The course's door-panel program reads an 8-character code and prints `ACCEPTED` or `DENIED`. The code isn't in the program as text: `strings` finds the messages and nothing else. There is also a third message, `MAINTENANCE MODE`, that no manual mentions. A fuzzer could run for a very long time before it guessed eight right characters. Is there a way to ask the program which input reaches a given line?

### Inputs as unknowns

**Symbolic execution** runs a program with its inputs as unknowns instead of values. Each branch the program takes on an input adds a condition, such as "byte 0 XOR 0x5a equals 0x14", and the conditions along a path describe exactly the inputs that follow it. A solver then picks one input that satisfies them all, or shows there is none. angr is a Python framework that does this on compiled programs, with no source code. Its help describes `angr.Project` as the class that holds a program and runs analyses on it, symbolic by default; `entry_state` returns a state for the program at its entry point; and a simulation manager steps states forward. Its `explore` method keeps stepping until it finds a state that matches what you asked for, which can be an address or a function that takes a state and says yes or no.

`solve.py` makes standard input an unknown of 8 bytes, each limited to printable characters (`0x21` to `0x7e`), and asks for a state whose output contains the text you name. `auto_load_libs=False`, an option angr passes to its loader, leaves the C library's own code out; angr puts its own short models, which its help calls SimProcedures, in place of functions such as `read` and `puts`. That is faster and enough for a program this size. angr prints an error at import about an optional engine it can't load and can do without, so the script turns its log down to real failures.

### Worked example: find the door code

**Linux**

```bash
# Make this section's folder and work in it
mkdir -p ~/m20lab/angr && cd ~/m20lab/angr
# Write gate.c: the course's door-panel program, which reads an 8-character code on standard input
cat > gate.c <<'C'
#include <stdio.h>
#include <unistd.h>
/* Northstar door panel: reads an 8-character code on standard input. */
static const unsigned char want[8] = {0x14, 0x09, 0x1e, 0x15, 0x15, 0x08, 0x68, 0x6c};
int main(void) {
    unsigned char code[8];
    if (read(0, code, 8) != 8) { puts("DENIED"); return 1; }
    unsigned h = 0;
    for (int i = 0; i < 8; i++) h = h * 31 + code[i];
    if (h == 0x2b6c3f1du) { puts("MAINTENANCE MODE"); return 0; }
    for (int i = 0; i < 8; i++)
        if ((code[i] ^ 0x5a) != want[i]) { puts("DENIED"); return 1; }
    puts("ACCEPTED");
    return 0;
}
C
# Build it without debug information, the way a vendor ships a program
clang -O0 -o gate gate.c
# A guess
printf 'guess123' | ./gate
# What strings finds in the program: the messages, but no code
strings gate | grep -E 'ACCEPTED|DENIED|MAINTENANCE'
# Write solve.py: ask angr for a printable 8-character input that makes a program print some text
cat > solve.py <<'PY'
"""Ask angr for a printable 8-character standard input that makes PROGRAM print TEXT; save it to found.txt.
usage: solve.py PROGRAM TEXT"""
import logging
import sys

# angr warns at import about an optional engine it can do without; keep its log to real failures
logging.getLogger('angr').setLevel(logging.CRITICAL)
import angr

claripy = angr.claripy
program, text = sys.argv[1], sys.argv[2].encode()
project = angr.Project(program, auto_load_libs=False)
code = claripy.BVS('code', 8 * 8)
state = project.factory.entry_state(stdin=angr.SimFileStream(name='stdin', content=code, has_end=True))
for byte in code.chop(8):
    state.solver.add(byte >= 0x21, byte <= 0x7e)
sim = project.factory.simulation_manager(state)
sim.explore(find=lambda s: text in s.posix.dumps(1))
print('paths that print %s: %d' % (sys.argv[2], len(sim.found)))
if sim.found:
    found = sim.found[0].solver.eval(code, cast_to=bytes)
    open('found.txt', 'wb').write(found)
    print('input:', found.decode())
PY
# Ask for the input that prints ACCEPTED
~/m20angr-venv/bin/python solve.py ./gate ACCEPTED
# Give the program what angr found
./gate < found.txt
```

```text
DENIED
DENIED
MAINTENANCE MODE
ACCEPTED
paths that print ACCEPTED: 1
input: NSDOOR26
ACCEPTED
```

The guess was denied, `strings` showed the three messages and no code, and angr found the one input that prints `ACCEPTED`: `NSDOOR26`. The program accepted it. angr didn't guess: the XOR comparisons gave one condition per byte, and each had one answer.

### Worked example: reach the undocumented path

**Linux**

```bash
# Work in this section's folder
cd ~/m20lab/angr
# Ask for an input that reaches the other message, the one nobody documented
~/m20angr-venv/bin/python solve.py ./gate 'MAINTENANCE MODE'
# Give the program what angr found
./gate < found.txt
```

```text
paths that print MAINTENANCE MODE: 1
input: ",'`;b@3
MAINTENANCE MODE
```

The maintenance branch checks a hash of the 8 bytes, so many inputs reach it; the solver produced one printable one, and the program printed `MAINTENANCE MODE`. A path like that, put in for service staff and never documented, is what a reviewer looking at a vendor's program wants to find, and symbolic execution finds it without the source.

### Worked example: remove the branch, ask again

**Linux**

```bash
# Work in this section's folder
cd ~/m20lab/angr
# Write gate_fixed.c from gate.c: the maintenance branch removed (assert: stop unless the old lines are there once)
python3 - <<'PY'
from pathlib import Path
t = Path('gate.c').read_text()
old = '''    unsigned h = 0;
    for (int i = 0; i < 8; i++) h = h * 31 + code[i];
    if (h == 0x2b6c3f1du) { puts("MAINTENANCE MODE"); return 0; }
'''
assert t.count(old) == 1
Path('gate_fixed.c').write_text(t.replace(old, ''))
PY
# Build the fixed program the same way
clang -O0 -o gate_fixed gate_fixed.c
# Ask angr again for the maintenance message, then for ACCEPTED
~/m20angr-venv/bin/python solve.py ./gate_fixed 'MAINTENANCE MODE'; ~/m20angr-venv/bin/python solve.py ./gate_fixed ACCEPTED
```

```text
paths that print MAINTENANCE MODE: 0
paths that print ACCEPTED: 1
input: NSDOOR26
```

With the branch removed, no path prints `MAINTENANCE MODE`: the rerun is the check that the fix took. But `ACCEPTED` is still one solver call away. No change to the program fixes that, because the program has to hold what it compares against. A door code that matters belongs where the person at the door can't read it: on a server or a secure element that only answers yes or no, with a limit on tries.

Symbolic execution has limits too. Every branch can split a state in two, so loops over input and long programs multiply the paths until the run never finishes; angr's models of library functions are simplifications; and "no path found" holds only within what angr modeled. On real software it is used on small pieces, often together with a fuzzer: the fuzzer covers the easy branches fast, and the solver gets past the comparisons a fuzzer can't guess.

### Check your understanding

7. Why did angr find `NSDOOR26` quickly when a fuzzer guessing 8 characters probably wouldn't?
8. After the fix, angr found no path to `MAINTENANCE MODE` but still found the door code. What fixes the second problem?

## The Heartbleed case

### The problem

The ECHO bug in this lesson's parser is not made up. TLS, the protocol under HTTPS, has a heartbeat extension (RFC 6520, February 2012): one side sends a heartbeat request with a payload and its length, and the other side sends the same payload back. What happens when the length a request declares is bigger than the payload it carries?

### The bug and the fix

RFC 6520 answers the question itself: if the `payload_length` of a received heartbeat message is too large, the message must be discarded silently. OpenSSL's code didn't check. It copied as many bytes as the request declared, starting at the payload, into its reply, so a request that declared up to 64 KB and carried almost nothing got back that much of the server's memory. OpenSSL's advisory of April 7, 2014 calls it a TLS heartbeat read overrun, CVE-2014-0160: a missing bounds check that could reveal up to 64k of memory to a connected client or server. Versions 1.0.1 through 1.0.1f were affected, and 1.0.1g fixed it.

The fix is the check the RFC asked for: one test before the copy. For anyone who couldn't upgrade at once, the advisory's workaround was to rebuild OpenSSL with `-DOPENSSL_NO_HEARTBEATS`, removing the feature.

### Worked example: put the two fixes side by side

The first two lines are the test OpenSSL's fix commit added in its heartbeat handler, `tls1_process_heartbeat`; the third is the line this lesson added to the ECHO branch of `nsr.c`.

```text
if (1 + 2 + payload + 16 > s->s3->rrec.length)
        return 0; /* silently discard per RFC 6520 sec. 4 */
if (len > size - 3) return -1;     /* the length must match the bytes that came */
```

Read them the same way:

- **What the record claims.** `payload` in OpenSSL and `len` in `nsr.c` are the lengths the request declared.
- **What actually arrived.** `s->s3->rrec.length` is the size of the TLS record received; `size` is the size of the NSR record.
- **The fixed parts.** OpenSSL counts 1 byte of type, 2 bytes of length and the 16 bytes of padding RFC 6520 requires; NSR has only its 3 header bytes, so `size - 3` is the payload that came.
- **On failure.** Both return before the copy. OpenSSL answers nothing, as the RFC asks; NSR returns -1, its refusal.

One comparison, in the right place, is the whole fix in both. Finding where it was missing is the hard part, and that is what the fuzzers were for.

### What defenders could see

Neel Mehta of Google Security found the bug and reported it first; a team at Codenomicon found it independently while improving a feature of the company's security testing tools. The site the Codenomicon team set up (heartbleed.com) lists what the memory could hold: private keys of certificates, user names and passwords, and the content of whatever the server handled. Its notes for defenders are the uncomfortable part: reading memory this way left no abnormal trace in logs; network intrusion detection could spot it by comparing the size of heartbeat requests and replies, but couldn't block it without blocking heartbeats. After patching, owners had to assume the keys were gone: revoke and reissue certificates, invalidate sessions, and have users change passwords once the new certificates were in place.

Three lessons carry over to any code. A length field is input, and only the bytes that arrived can be trusted. A memory-safe language or a sanitizer turns an over-read into a short answer or a crash, instead of a silent leak. And a bug that leaks without crashing is exactly the kind a fuzzer misses unless the build includes a sanitizer.

### Check your understanding

9. What exactly did OpenSSL fail to compare in the heartbeat code, and what does the fix compare?
10. Heartbleed left no abnormal trace in server logs. Where could a defender see it, and what did owners have to do after patching?

## Common mistakes

**Fuzzing without a sanitizer.** An over-read that returns stale bytes doesn't crash, and a fuzzer only sees crashes. Build the target with AddressSanitizer, as both fuzzers here did.

**Counting crash files as bugs.** AFL++ saved several files for two bugs. Triage them by what went wrong before you report a number.

**Calling a clean fuzzing run proof.** 200,000 inputs that find nothing show only that those inputs found nothing. Keep the fuzzer running in your tests and keep every old crash as a regression input.

**Hiding a secret in a shipped program.** `strings` didn't show the door code; angr took seconds. If the program has to compare against a secret, anyone holding the program can recover it.

**Fuzzing what you don't own.** The protocol fuzzer sent 200 malformed records in 10 seconds and made the old service fail 65 times. Against someone else's server that is an outage, whatever you meant by it.

## Try it

This exercise takes about 20 minutes. Part 1 needs the files that the worked examples left in `~/m20lab/fuzz` and `~/m20lab/proto`; Parts 2 and 3 are written answers.

**Part 1: What the files say**

Purpose: read what the fuzzers and the service left behind, without the lab.

Do: the block counts the inputs libFuzzer kept in `work/` during the first run, replays each one and both seeds through the fixed parser's AddressSanitizer build, and counts the old service's `ERROR` lines. Before you run it, guess the first number and the last.

**Linux**

```bash
# Work in the fuzzing section's folder
cd ~/m20lab/fuzz
# Part 1a: how many inputs libFuzzer kept in work/ while it searched
ls work | wc -l
# Part 1b: every kept input and both seeds, through the fixed parser's AddressSanitizer build; each result with its count
for f in work/* seeds/*; do ASAN_OPTIONS=detect_leaks=0 ./nsr_asan_fixed "$f" 2>&1; done | sort | uniq -c
# Part 1c: the old service's failed requests, all kinds together
grep -c '^ERROR' ~/m20lab/proto/server.log
```

```text
3
      1 result -1
      2 result 0
      1 result 1
      1 result 2
65
```

Expected: compare with your guesses. Which result belongs to each seed?

If it differs: `No such file or directory` means a worked example hasn't been run in that folder yet: run it, then rerun this block. A different number of kept inputs is normal if you fuzzed for longer.

**Part 2: A fuzzer's blind spot**

Purpose: see why a fuzzer needs a way to notice the bug.

Do: without a block, say what libFuzzer would have reported for the ECHO bug if `fuzz_nsr` had been built with `-fsanitize=fuzzer` only, and how the bug could still have shown up.

Expected: an answer that names the missing crash. Compare with the course's answer under Check your answers.

**Part 3: A NAME that really is too long**

Purpose: decide what a fix should do with input that is valid but too big.

Do: without a block, describe what the fixed `nsr.c` does with a NAME record that declares and carries 20 ASCII bytes, and whether the protocol should say anything about it.

Expected: an answer that names the refusal and the protocol's missing limit.

## Summary

- Coverage-guided fuzzing keeps the mutated inputs that reach new code. libFuzzer calls a fuzz target in-process; with `-seed` and `-runs` it is repeatable, and a crash leaves a `crash-` file that becomes a regression test.
- AFL++ runs a whole program on each input (`@@`), keeps going after crashes, and stops at `-V`. Crash triage replays the saved crashes in a sanitizer build and groups them into bugs: here two, an over-read and a stack overflow.
- A fix is shown by fuzzing again and replaying the old crashes; a clean run is evidence, not proof.
- A protocol fuzzer mutates good records and watches for missing or wrong answers. The service's log is where a defender sees it: a burst of failures from one address. Checking every record turns failures into logged refusals with reasons.
- Symbolic execution treats input as unknowns and solves for a path. angr found the door code and an undocumented maintenance path in a compiled program; removing the path fixed one problem, and only moving the secret out of the program fixes the other.
- Heartbleed was a declared length trusted over the bytes that arrived. The fix was one comparison; the response was new keys, new certificates and new passwords, because the leak left no log.

### Key terms

- **Coverage-guided fuzzing:** Fuzzing that measures which code each input reaches and keeps the inputs that reach new code, so the corpus grows toward the program's deep paths.
- **Fuzz target:** The function a fuzzer such as libFuzzer calls with each generated input; it passes the bytes to the code under test and must handle any input without exiting.
- **Crash triage:** Replaying the crashes a fuzzer saved, grouping them by the bug behind each one, and deciding which to fix first.
- **Symbolic execution:** Running a program with its inputs as unknowns, collecting the conditions along each path and solving them for an input that reaches a chosen point.

## Check your answers

1. **Because it keeps inputs that reach new code and mutates those.** The seeds were already a valid ECHO and NAME, so changing the length byte of the ECHO seed reached the copy at once; random bytes would mostly stop at the type check.
2. **Most likely nothing visible: the copy would have returned whatever lay after the input.** A fuzzer only notices a failure, so the sanitizer is what turns a silent over-read into one.
3. **Because AFL++ saves a crash for each new path to it.** Triage showed two kinds, the ECHO over-read and the NAME overflow, however many files there were.
4. **That those runs reached no failure in the fixed parser.** It doesn't prove the parser correct: other inputs, longer runs or other targets could still find something.
5. **Python's slice stops at the end of the bytes that exist, so there was nothing to over-read.** It is still a record that lies about its length; answering it hides a broken or hostile client, and refusing it gives the log a reason.
6. **Every request that raised an error ended without a reply, so each one is a case with no answer.** The fuzzer's count is the tester's view; a real service's defender has only the log, with the address the errors came from.
7. **Its conditions were one comparison per byte, each with one answer, and the solver works them out instead of guessing.** A fuzzer would have to hit eight right bytes by mutation.
8. **Taking the secret out of the program.** The check should run where the code can't be read, such as a server or a secure element that only answers yes or no and limits tries.
9. **The declared payload length against the size of the record that arrived.** The fix returns without answering when 1 + 2 + the payload length + 16 is more than the record.
10. **On the network, by comparing the size of heartbeat requests and replies.** Owners had to patch, revoke and reissue certificates, invalidate sessions and have users change passwords.

**Try it answers.**

1. The course's run kept **3** inputs in `work/`, and the old service logged **65** `ERROR` lines, the same 65 cases that got no answer. The seed ECHO "hi" gives `result 2` (two bytes echoed) and the seed NAME "North" gives `result 1` (a name starting with N); the fixed parser refused one kept input (`-1`) and answered two with `0`.
2. **No crash and no report: the 153-byte copy would have read past the input without stopping anything, and libFuzzer would have kept going.** It could still show up as a wrong answer if the target checked the reply, or in a different build with a sanitizer, which is why fuzzing builds include one.
3. **It refuses it (`-1`): 20 bytes don't fit in `name`.** That is safe, but the NAME record's limit exists only in the code; the protocol should state the maximum length so a client can know it before sending.

## Sources and further reading

Sources and facts checked as of December 8, 2026.

- WSL2 Ubuntu 24.04, read on December 8, 2026: `afl-fuzz -h` and `afl-cc -h` of AFL++ 4.09c (`-V`, `-s`, `@@`, the LLVM mode), its message about `core_pattern`, and the documents Ubuntu ships in `afl++-doc` (`env_variables.md` on `AFL_USE_ASAN`, `AFL_NO_UI` and `AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES`; `afl-fuzz_approach.md` on `crashes/` and `saved_crashes`; `fuzzing_in_depth.md` on sanitizers and coverage-based grouping of crashes); libFuzzer's `-help=1` (`seed`, `runs`); the manual pages of `strings(1)`, `xxd(1)`, `ip-netns(8)` and `runuser(1)`; the built-in help (pydoc) of angr 10.0.8 (`Project`, `SimulationManager.explore`, `SimFileStream`, `entry_state`) and of Python 3.12.3 (`socketserver.BaseServer.handle_error`, `random.Random`).
- [LLVM, libFuzzer: a library for coverage-guided fuzz testing](https://llvm.org/docs/LibFuzzer.html) (read December 21, 2026): an in-process, coverage-guided, evolutionary fuzzing engine; the fuzz target and its rules; new inputs written to the first corpus folder; `-seed`, `-runs`; the `crash-` file; and the note that its original authors have stopped active work on it, which still gets bug fixes.
- [RFC 6520, TLS and DTLS Heartbeat Extension](https://www.rfc-editor.org/rfc/rfc6520.html) (read December 21, 2026): `payload_length`, at least 16 bytes of padding, and an oversized `payload_length` discarded silently.
- [OpenSSL Security Advisory, April 7, 2014](https://openssl-library.org/news/secadv/20140407.txt) (read December 21, 2026): "TLS heartbeat read overrun (CVE-2014-0160)", up to 64k of memory, affected and fixed versions, credit, and the `-DOPENSSL_NO_HEARTBEATS` workaround.
- [OpenSSL commit 96db902, the heartbeat bounds check](https://github.com/openssl/openssl/commit/96db9023b881d7cd9f379b0c154650d6c108e9a3) (read December 21, 2026): the `1 + 2 + payload + 16` check and its comment citing RFC 6520 section 4.
- [heartbleed.com](https://heartbleed.com/) (read December 21, 2026): affected and fixed versions, who found it, what could leak, no abnormal trace in logs, detection by comparing request and reply sizes, and what to do after patching.
- The course's own runs, December 8, 2026: every output in this lesson, including the 153-byte read, the two kinds of crash, the clean reruns, the 65 failed requests and their exceptions, the refusals by reason, the door code and the maintenance input, is what the blocks showed, not a statement from the sources above.
- [Law, ethics and permission](../01_Security_orientation/01-04_law-and-ethics.md) (Lesson 1.4), [Processes, threads and memory](../02_How_computers_work/02-03_processes-and-memory.md) (Lesson 2.3), [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1), [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4), [Python in depth: building a tested tool](../08_Scripting_automation_and_version_control/08-09_python-depth.md) (Lesson 8.9), [Memory safety and memory corruption](20-02_memory-safety.md) (Lesson 20.2) and [Security testing tools: SAST, DAST and SCA](20-03_sast-dast-sca.md) (Lesson 20.3) of this course. [Content discovery and fuzzing](../21_Web_and_API_security/21-19_content-discovery-and-fuzzing.md) (Lesson 21.19) uses a fuzzer on web paths and parameters.

---

Previous: [Releasing safely](20-07_safe-releases.md) (Lesson 20.7)

[Module 20 overview](00_Module_overview.md)

Next: [Mission 20](99_Mission.md)

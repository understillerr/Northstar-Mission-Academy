# Lesson 8.6: Writing reliable tools

Module 8: Scripting, automation and version control · about 185 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

On July 19, 2024 at 04:09 UTC (late on July 18 in the western United States), CrowdStrike pushed a routine content update to its Falcon sensor, an endpoint security tool that runs inside the Windows kernel. Microsoft estimated that the update affected 8.5 million Windows devices, which crashed. CrowdStrike's own root cause analysis explains why its checks missed the problem: the new content defined 21 input fields, the sensor code supplied only 20, and the validator that should have caught the mismatch had a logic error. Its automated tests used a fixed set of 12 test cases that never exercised the 21st field. Its fixes went beyond the tests: a check that every template supplies as many inputs as it defines, a bounds check in the sensor so a missing input can't make it read past the end of its data, tests that put a real value (not a wildcard that matches anything) in every field, testing each new piece of content before release, and staged rollouts that reach a few machines before all of them. Most of those are about testing.

Security tools are code, and a broken security tool fails in one of two bad ways. It crashes the systems it protects, or it quietly reports nothing while an attacker works. The scripts you write to review logs, collect evidence or block addresses have the same problem on a smaller scale. A log counter that silently misses one message format tells an analyst "no password guessing today" when there was plenty. This lesson is about making your own tools trustworthy: tests that catch the missed case, runs that give the same answer twice, dependencies and secrets that don't open a back door, and a clear interface for the people and scripts that call them.

## Before you start

This lesson has no required earlier lessons, but it uses ideas from several:

- A thread is a single sequence of instructions inside a process, and threads in one process share its memory ([Processes, threads and memory](../02_How_computers_work/02-03_processes-and-memory.md) (Lesson 2.3)).
- The exit status is the number a program returns when it finishes; 0 means success ([The shell and the filesystem](../03_Linux_fundamentals/03-01_linux-shell.md) (Lesson 3.1)).
- A supply-chain attack compromises software before it reaches you, so a trusted source delivers malicious code ([Software and package trust](../03_Linux_fundamentals/03-03_linux-packages.md) (Lesson 3.3)).
- Regular expressions, exceptions and exit codes from Python are taught in [Working with data: CSV, JSON, regex and SQL](08-03_data-formats.md) (Lesson 8.3). Here you only need to know that `re.compile()` builds a pattern and `.search()` returns a match or `None`.
- You need a Linux terminal with Python 3: your WSL2 Ubuntu 24.04 terminal from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7), or the Ubuntu lab guest. Everything here uses only the standard library. Run the blocks in order in one terminal; the first one creates and enters the lesson folder, `~/m8lab/reliable-tools`. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3) in November 2026.

## What you'll be able to do

- Write unit tests with `unittest`, including a regression test for a real bug, and use `pdb` and `logging` to find why code misbehaves.
- Explain a race condition, reproduce one, fix it with a lock, and make a tool idempotent with an atomic write.
- Create a virtual environment, explain dependency pinning, keep a secret out of code and command-line arguments, and give a tool a clear command-line interface with meaningful exit codes.
- Choose between Bash, Python, PowerShell and a compiled language for a given security task, and justify the choice.

## Testing and debugging

### The problem

Northstar's analysts read the portal server's SSH log every morning. You've been asked to automate the first step: count failed password attempts per source address. The first version of the counter looks right and gives plausible numbers. The question is how you'd know if it was wrong.

### Unit tests

A **unit test** is a small piece of code that runs one part of your program with a known input and checks the result. Python's built-in `unittest` module provides the framework. Its documentation defines a **test case** as the individual unit of testing: it checks a specific response to a particular set of inputs. You write one by subclassing `unittest.TestCase`, and every method whose name begins with `test` is run as a test. Inside a test you make an **assertion**, a statement that must be true for the test to pass, such as `self.assertEqual(actual, expected)`.

Tests are worth more than reading code because they check what the code *does*, not what you meant it to do. They also stay behind: next month, when someone "improves" the regular expression, the tests run again and catch a change that breaks an old case.

### Worked example: a test that finds a real bug

This block creates the lesson folder and three days of the portal's SSH log for the full tool to read later:

**Linux**

```bash
# Make the lesson folder with a logs subfolder and move into the lesson folder
mkdir -p ~/m8lab/reliable-tools/logs && cd ~/m8lab/reliable-tools
# Write Monday's sample SSH log (data: leave as is)
cat > logs/auth-mon.log <<'EOF'
Oct 26 02:31:05 ns-portal sshd[2210]: Failed password for invalid user admin from 203.0.113.45 port 51122 ssh2
Oct 26 02:31:09 ns-portal sshd[2212]: Failed password for invalid user oracle from 203.0.113.45 port 51130 ssh2
Oct 26 07:58:52 ns-portal sshd[2303]: Accepted password for jlee from 10.20.30.70 port 50490 ssh2
Oct 26 09:12:33 ns-portal sshd[2340]: Failed password for jlee from 198.51.100.23 port 40022 ssh2
Oct 26 09:12:41 ns-portal sshd[2340]: Connection closed by 198.51.100.23 port 40100 [preauth]
Oct 26 11:40:17 ns-portal sshd[2398]: Failed password for mgarcia from 10.20.30.88 port 41810 ssh2
EOF
# Write Tuesday's sample log
cat > logs/auth-tue.log <<'EOF'
Oct 27 03:02:44 ns-portal sshd[3105]: Failed password for invalid user test from 203.0.113.45 port 52210 ssh2
Oct 27 03:02:48 ns-portal sshd[3107]: Failed password for invalid user guest from 203.0.113.45 port 52218 ssh2
Oct 27 03:02:53 ns-portal sshd[3109]: Failed password for root from 203.0.113.45 port 52226 ssh2
Oct 27 08:05:10 ns-portal sshd[3150]: Accepted password for mgarcia from 10.20.30.88 port 42002 ssh2
Oct 27 14:22:37 ns-portal sshd[3201]: Failed password for jlee from 192.0.2.77 port 60114 ssh2
EOF
# Write Wednesday's sample log
cat > logs/auth-wed.log <<'EOF'
Oct 28 01:15:20 ns-portal sshd[4010]: Failed password for invalid user deploy from 203.0.113.45 port 53300 ssh2
Oct 28 07:59:03 ns-portal sshd[4055]: Accepted password for jlee from 10.20.30.70 port 50712 ssh2
Oct 28 16:47:29 ns-portal sshd[4120]: Failed password for jlee from 198.51.100.23 port 40388 ssh2
EOF
```

Here is the first version of `failcount.py`. It looks for "Failed password for USER from ADDRESS port" and counts each address. This block creates it:

**Linux**

```bash
# Write the first failcount.py: count_failures() counts failed password attempts per source address with a regex
cat > failcount.py <<'PY'
"""Count failed SSH password attempts per source address."""
import re

FAILED = re.compile(r"Failed password for (\w+) from (\S+) port")


def count_failures(lines):
    counts = {}
    for line in lines:
        match = FAILED.search(line)
        if match:
            source = match.group(2)
            counts[source] = counts.get(source, 0) + 1
    return counts
PY
```

The tests go in `test_failcount.py`, which the next block creates. Each test feeds one real log line from the portal and states the answer you expect. The third test uses the kind of line an attacker produces when guessing account names that don't exist ([Linux logging and auditing](../03_Linux_fundamentals/03-05_linux-logging.md) (Lesson 3.5) showed these lines).

**Linux**

```bash
# Write test_failcount.py: unittest tests that feed real log lines and state the expected counts
cat > test_failcount.py <<'PY'
import unittest

from failcount import count_failures


class CountFailuresTest(unittest.TestCase):
    def test_counts_known_user(self):
        lines = ["Oct 26 09:12:33 ns-portal sshd[2340]: Failed password for jlee from 198.51.100.23 port 40022 ssh2"]
        self.assertEqual(count_failures(lines), {"198.51.100.23": 1})

    def test_ignores_accepted_logins(self):
        lines = ["Oct 26 07:58:52 ns-portal sshd[2303]: Accepted password for jlee from 10.20.30.70 port 50490 ssh2"]
        self.assertEqual(count_failures(lines), {})

    def test_counts_invalid_user(self):
        lines = ["Oct 26 02:31:05 ns-portal sshd[2210]: Failed password for invalid user admin from 203.0.113.45 port 51122 ssh2"]
        self.assertEqual(count_failures(lines), {"203.0.113.45": 1})


if __name__ == "__main__":
    unittest.main()
PY
```

A few pieces of that file are new. `class CountFailuresTest(unittest.TestCase):` makes your class a subclass of `TestCase`: it inherits everything `TestCase` can do, including `assertEqual`, so you only write the tests. Each test method takes `self`, the instance the test runs on, which is why you write `self.assertEqual`. The last two lines are a common Python idiom. `__name__` holds `"__main__"` only when you run the file directly (`python3 test_failcount.py`), not when another file imports it, so `unittest.main()` runs the tests in the first case and stays quiet in the second.

Run them. `python3 -m unittest` runs the `unittest` module as a program (`-m` means "run this module"), and it finds the tests in the module you name. `-v` prints each test's name and result. The tests run in alphabetical order of their method names, not the order you wrote them, which is why the invalid-user test comes first.

**Linux**

```bash
# Run the tests with Python's unittest module, one line per test (-v)
python3 -m unittest -v test_failcount
```

Output:

```text
test_counts_invalid_user (test_failcount.CountFailuresTest.test_counts_invalid_user) ... FAIL
test_counts_known_user (test_failcount.CountFailuresTest.test_counts_known_user) ... ok
test_ignores_accepted_logins (test_failcount.CountFailuresTest.test_ignores_accepted_logins) ... ok

======================================================================
FAIL: test_counts_invalid_user (test_failcount.CountFailuresTest.test_counts_invalid_user)
----------------------------------------------------------------------
Traceback (most recent call last):
  File "/home/analyst/m8lab/reliable-tools/test_failcount.py", line 17, in test_counts_invalid_user
    self.assertEqual(count_failures(lines), {"203.0.113.45": 1})
AssertionError: {} != {'203.0.113.45': 1}
- {}
+ {'203.0.113.45': 1}

----------------------------------------------------------------------
Ran 3 tests in 0.000s

FAILED (failures=1)
```

Read it from the bottom up. Three tests ran and one failed. The failing assertion expected one failure from 203.0.113.45 and got an empty dictionary: the counter didn't see the line at all. That is the worst possible miss. Password guessing against accounts that don't exist is exactly what the analysts are looking for, and the tool would have reported nothing.

### Debugging with pdb

You know *that* it's wrong; now find *why*. A **debugger** lets you pause a running program and inspect it. Python's is `pdb`. A **breakpoint** is a place where the debugger pauses. You can set one from the `pdb` prompt with `break FILE:LINE`, or put `breakpoint()` in your code, which drops into `pdb` at that line. Remove any `breakpoint()` before the tool runs unattended: a forgotten one stops the run at a prompt nobody is there to answer.

This block creates `debug_one.py`, a small script that runs the counter on the one failing line:

**Linux**

```bash
# Write debug_one.py: calls count_failures on the one line that fails, so the debugger can stop inside
cat > debug_one.py <<'PY'
from failcount import count_failures

line = "Oct 26 02:31:05 ns-portal sshd[2210]: Failed password for invalid user admin from 203.0.113.45 port 51122 ssh2"
print(count_failures([line]))
PY
```

Normally you'd run `python3 -m pdb debug_one.py` and type commands at each `(Pdb)` prompt. The ones you'll use most are `break FILE:LINE` (set a breakpoint), `continue` or `c` (run until the next breakpoint), `p EXPRESSION` (print a value), `n` (run the current line and stop at the next one), `s` (like `n`, but step into a function the line calls), `l` (list the source around where you are) and `quit` or `q`. Here `printf` feeds commands in, one per line: break at line 11 (just after the search), continue to it, print three values, quit. The third value, `line[38:80]`, is a slice: the characters of `line` from position 38 up to, but not including, position 80, counting from 0. It shows the part of the line the pattern should have matched.

**Linux**

```bash
# Feed the debugger (python3 -m pdb) its commands on standard input: stop at line 11, continue, print three values, quit
printf 'break failcount.py:11\ncontinue\np match\np FAILED.pattern\np line[38:80]\nquit\n' | python3 -m pdb debug_one.py
```

Output:

```text
> /home/analyst/m8lab/reliable-tools/debug_one.py(1)<module>()
-> from failcount import count_failures
(Pdb) Breakpoint 1 at /home/analyst/m8lab/reliable-tools/failcount.py:11
(Pdb) > /home/analyst/m8lab/reliable-tools/failcount.py(11)count_failures()
-> if match:
(Pdb) None
(Pdb) 'Failed password for (\\w+) from (\\S+) port'
(Pdb) 'Failed password for invalid user admin fro'
(Pdb) 
```

Piped commands aren't echoed, so each `(Pdb)` line holds the answer to the next command in the list. `match` is `None`, so the pattern didn't match. Compare the pattern with the text. The pattern expects one word (`\w+`) between "for" and "from". The line has three: "invalid user admin". The fix is to allow an optional "invalid user " before the name. While you're there, widen the name itself from `\w+` to `\S+` (any run of non-space characters), because `\w` doesn't match characters such as `.` or `-` that some account names contain:

```python
FAILED = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+) port")
```

`(?: ... )?` is an optional group that isn't captured, so `group(2)` is still the address. This block rewrites `failcount.py` with that one line changed:

**Linux**

```bash
# Rewrite failcount.py with the fixed regex
cat > failcount.py <<'PY'
"""Count failed SSH password attempts per source address."""
import re

FAILED = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+) port")


def count_failures(lines):
    counts = {}
    for line in lines:
        match = FAILED.search(line)
        if match:
            source = match.group(2)
            counts[source] = counts.get(source, 0) + 1
    return counts
PY
```

Run the tests again:

**Linux**

```bash
# Run the tests again
python3 -m unittest -v test_failcount
```

Output:

```text
test_counts_invalid_user (test_failcount.CountFailuresTest.test_counts_invalid_user) ... ok
test_counts_known_user (test_failcount.CountFailuresTest.test_counts_known_user) ... ok
test_ignores_accepted_logins (test_failcount.CountFailuresTest.test_ignores_accepted_logins) ... ok

----------------------------------------------------------------------
Ran 3 tests in 0.000s

OK
```

`test_counts_invalid_user` is now a **regression test**: a test written for a bug you fixed, kept so the bug can't quietly come back. Notice the order. You wrote the test first, saw it fail for the right reason, then fixed the code. A test you've never seen fail might not be testing anything.

### Logging instead of print

An unattended tool can't sit in a debugger. Python's `logging` module writes messages with a **log level**, a label for how important the message is. The standard levels, from least to most severe, are DEBUG, INFO, WARNING, ERROR and CRITICAL. The default level is WARNING, so DEBUG and INFO messages are hidden until you ask for them, and by default messages go to standard error, not standard output. That separation matters: the report goes to its file or standard output, and diagnostics never mix into it. You'll see the tool's `--verbose` switch turn on DEBUG messages in the next section.

### Check your understanding

1. A colleague's new test for the counter passed the first time, before any code change. Explain why that should make them a little suspicious and what to do.
2. In the `pdb` session, why did printing `match` tell you the problem was in the pattern and not in the counting code below it?
3. Why does a tool that runs unattended use `logging` to standard error instead of `print` to standard output for its progress messages?

## Concurrency and idempotence

### The problem

The counter works on one file. The portal keeps a log per day, and Northstar has several servers, so the morning review means dozens of files. Reading them one after another is slow when each one sits on a network share. Reading them at the same time is faster, but doing several things at once creates a new kind of bug. And because the tool runs every morning, sometimes twice when someone reruns it after a hiccup, running it again must never make things worse.

### Concurrency and race conditions

**Concurrency** means a program has several tasks in progress at the same time. In Python, the simplest way to get it is a thread pool: `concurrent.futures.ThreadPoolExecutor` runs a function on several inputs using a few worker threads, and its `map()` returns the results in input order even though the calls may run out of order.

The danger is shared data. A **race condition** is a bug where the result depends on the timing of threads that touch the same data. The line `counts[source] = counts.get(source, 0) + 1` looks like one step, but it's three: read the old value, add one, write it back. If two threads both read 5, both write 6, and one failure disappears. An operation is atomic when it happens as one indivisible step that no other thread can interrupt halfway. Python's own FAQ, writing `D` for a dictionary and `x` for a key, lists `D[x] = D[x] + 1` as an operation that is *not* atomic, and its advice is short: when in doubt, use a mutex.

The picture slows that down: two threads doing the three steps at once, then the same work with a lock.

![Why adding one to a shared count loses updates between threads. The update is three steps: read, add one, write. Without a lock, thread A reads 5, thread B reads 5, A writes 6, B writes 6: two failures counted, one recorded. With a lock, B must wait until A has read, added and written 6, so B reads 6 and writes 7.](assets/08-06-lost-update.svg)

A **lock** (also called a mutex, short for "mutual exclusion") is an object only one thread can hold at a time. Code inside `with lock:` runs in one thread at a time, so the read-add-write can't be interrupted by another thread doing the same.

### Worked example: a race you can see

This block creates `race.py`, which has four threads each add 500,000 to one shared counter, three times without a lock and three times with one.

**Linux**

```bash
# Write race.py: several threads add to one counter, without a lock and then with one
cat > race.py <<'PY'
import threading
from concurrent.futures import ThreadPoolExecutor

counts = {}
lock = threading.Lock()


def unsafe(n):
    for _ in range(n):
        counts["203.0.113.45"] = counts.get("203.0.113.45", 0) + 1


def safe(n):
    for _ in range(n):
        with lock:
            counts["203.0.113.45"] = counts.get("203.0.113.45", 0) + 1


for worker in (unsafe, safe):
    for attempt in range(3):
        counts.clear()
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(worker, [500_000] * 4))
        print(worker.__name__, "expected 2000000, got", counts["203.0.113.45"])
PY
```

How it works: `threading.Lock()` creates the lock, and `with lock:` holds it for the indented line and releases it afterward, even if that line raises an error. `for _ in range(n)` repeats the body `n` times; `_` is the conventional name for a loop variable you don't use. `500_000` is just 500000 (Python allows underscores in numbers for readability), and `[500_000] * 4` is a list of four copies of it, so `pool.map` calls the function four times, one call per worker thread. `map()` hands back results one at a time as you ask for them, so `list(...)` makes the program collect all four, and leaving the `with ThreadPoolExecutor(...)` block also waits for every thread to finish. `worker.__name__` is the function's name, `unsafe` or `safe`, used in the printed line.

Run it. It can take a few minutes: the locked runs make four threads take turns at one lock two million times, and that waiting is slow on some machines. On a 16-processor WSL2 machine in November 2026 the whole script took 2 minutes 32 seconds.

**Linux**

```bash
# Run it (the unsafe count changes from run to run)
python3 race.py
```

Output (from one run; the unsafe counts change every time):

```text
unsafe expected 2000000, got 1184259
unsafe expected 2000000, got 1035395
unsafe expected 2000000, got 1645230
safe expected 2000000, got 2000000
safe expected 2000000, got 2000000
safe expected 2000000, got 2000000
```

Without the lock, increments usually vanish, by a different amount each run, so your numbers won't match these. That's the signature of a race: wrong, and not even wrong consistently. An unsafe run can even come out exact by luck, which looks like proof the code is fine. With the lock, every run is exact.

The real tool avoids the problem by design instead of with a lock. Each thread counts its own file into its *own* dictionary, and only the main thread merges the results after the pool finishes. Nothing is shared while threads run, so there's nothing to race on. When you can arrange work that way, do; locks are for when you can't.

This block replaces `failcount.py` with the full tool; `count_failures` is unchanged, so the tests still apply. The argument handling at the bottom is explained in the next section.

**Linux**

```bash
# Rewrite failcount.py as a full command-line tool: argparse options, exit codes, progress on stderr, atomic JSON report (explained below)
cat > failcount.py <<'PY'
"""Count failed SSH password attempts per source address."""
import argparse
import json
import logging
import os
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
import re

FAILED = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+) port")
log = logging.getLogger("failcount")


def count_failures(lines):
    counts = {}
    for line in lines:
        match = FAILED.search(line)
        if match:
            source = match.group(2)
            counts[source] = counts.get(source, 0) + 1
    return counts


def count_file(path):
    log.debug("reading %s", path)
    with open(path, encoding="utf-8") as f:
        counts = count_failures(f)
    log.info("%s: %d sources", path, len(counts))
    return counts


def merge(results):
    total = {}
    for counts in results:
        for source, n in counts.items():
            total[source] = total.get(source, 0) + n
    return total


def write_atomic(path, text):
    folder = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".failcount-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Count failed SSH password attempts per source address.")
    parser.add_argument("logs", nargs="+", help="auth log files to read")
    parser.add_argument("-o", "--output", required=True, help="where to write the JSON report")
    parser.add_argument("-t", "--threshold", type=int, default=3,
                        help="flag sources with at least this many failures (default 3)")
    parser.add_argument("-v", "--verbose", action="store_true", help="log progress to stderr")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s")
    try:
        with ThreadPoolExecutor(max_workers=4) as pool:
            total = merge(pool.map(count_file, args.logs))
    except OSError as err:
        log.error("cannot read input: %s", err)
        return 2
    flagged = sorted(s for s, n in total.items() if n >= args.threshold)
    report = {"threshold": args.threshold,
              "failures": dict(sorted(total.items())),
              "flagged": flagged}
    write_atomic(args.output, json.dumps(report, indent=2) + "\n")
    return 1 if flagged else 0


if __name__ == "__main__":
    sys.exit(main())
PY
```

The new parts, from top to bottom:

- `log = logging.getLogger("failcount")` creates a logger named `failcount`. `log.debug("reading %s", path)` logs at DEBUG level and fills `path` into `%s` only if the message is actually shown.
- In `main`, `logging.basicConfig(...)` sets up logging once for the whole program: the lowest level to show (DEBUG with `--verbose`, WARNING otherwise) and a `format` in which `%(levelname)s`, `%(name)s` and `%(message)s` stand for the level, the logger's name and the message. That's why lines read `DEBUG failcount: ...`.
- `tempfile.mkstemp()` creates a new, uniquely named empty file and returns two things: an open file descriptor and the file's path. `os.fdopen(fd, "w", ...)` turns that descriptor into an ordinary Python file object you can write to. The next subsection explains why the file goes in the same folder and then gets renamed.
- `except BaseException:` catches every kind of exception, including the one raised when you press Ctrl+C, so the cleanup runs whatever went wrong. `raise` on its own then passes the same error on.
- `sorted(s for s, n in total.items() if n >= args.threshold)` builds, in one line, the sorted list of every source whose count reaches the threshold. `dict(sorted(total.items()))` makes a copy of the dictionary with its keys in sorted order.
- `return 1 if flagged else 0` returns 1 when the `flagged` list isn't empty and 0 when it is.
- `main(argv=None)` and `sys.exit(main())` belong to the interface, covered in the next section.

Run it with `--verbose` on the three days of logs:

**Linux**

```bash
# Run it on every log (-v: progress messages, -o: report file)
python3 failcount.py -v logs/auth-*.log -o report.json
# Show its exit status
echo "exit status: $?"
```

Output:

```text
DEBUG failcount: reading logs/auth-mon.log
DEBUG failcount: reading logs/auth-tue.log
INFO failcount: logs/auth-mon.log: 3 sources
DEBUG failcount: reading logs/auth-wed.log
INFO failcount: logs/auth-wed.log: 2 sources
INFO failcount: logs/auth-tue.log: 2 sources
exit status: 1
```

The order of these lines depends on thread timing. Even with files this small they interleave: in this run the Tuesday file was opened before the Monday file's INFO line appeared, and Wednesday finished before Tuesday. Your order may differ. The report is correct either way, because the merge waits for every file and `map()` hands results back in input order.

### Idempotence and atomic writes

An operation is **idempotent** when doing it twice has the same effect as doing it once. For a reporting tool, that means rerunning it on the same input produces the same report, not a report with every count doubled because it appended to yesterday's file. Idempotence is what makes "just run it again" a safe answer after a failure. (HTTP has the same idea for request methods; [Talking to APIs](08-04_apis.md) (Lesson 8.4) covers which methods are safe to retry.)

**Linux**

```bash
# Run it and print the report's SHA-256 hash
python3 failcount.py logs/auth-*.log -o report.json; sha256sum report.json
# Run it again: the same hash means the same bytes
python3 failcount.py logs/auth-*.log -o report.json; sha256sum report.json
```

Output:

```text
b1110cc5a703e01edf439688854f9270d1bb2459e5678bfe6c9b0beaaad41d9b  report.json
b1110cc5a703e01edf439688854f9270d1bb2459e5678bfe6c9b0beaaad41d9b  report.json
```

`sha256sum` prints a fingerprint of a file's contents (Module 9 explains how). Identical fingerprints mean byte-identical reports. Two choices make that true: the tool overwrites instead of appending, and it sorts its output, so dictionary order or thread timing can't change the bytes.

The second risk is a half-written file. If the tool crashes, or the disk fills, halfway through writing `report.json`, the next reader finds a truncated file.

An **atomic write** avoids that: write the whole report to a temporary file in the same folder, then rename it over the old one with `os.replace()`. On Linux, rename(2) guarantees that if the new name already exists, it is replaced atomically, with no moment when another process finds it missing. Readers see the old report or the new one, never half of one.

That protects you when the tool crashes. Surviving a power cut or a system crash as well takes one more step, calling `os.fsync()` on the file before the rename: until then the new data may still be sitting in memory, and fsync(2) forces it out to the disk. The temporary file must be in the same folder because rename doesn't work across filesystems; that's why `write_atomic` passes `dir=folder` to `mkstemp`. If the write or rename fails, the `except` branch deletes the temporary file and re-raises the error, so no stray `.failcount-` file is left.

One side effect: `mkstemp` creates its file readable and writable only by you, and the rename keeps those permissions, so `report.json` ends up as `rw-------`. That's a safe default for a report full of addresses; use `chmod` if colleagues need to read it.

### Check your understanding

4. In `race.py`, the unsafe runs lost a different number of increments each time. Why does that make race conditions especially dangerous in a security tool?
5. A reviewer worries that the final tool uses threads with no lock. Explain the design choice that makes it safe.
6. A tool appends each morning's counts to `weekly.json`. An analyst reruns it after a network error. What goes wrong, and which property was missing?

## Dependencies, secrets and interfaces

### The problem

A tool lives longer than the afternoon you wrote it. It gets installed elsewhere, run by colleagues, called from scheduled jobs and handed a credential so it can send alerts. Three habits cover most of the risk: control what code your tool pulls in, keep secrets where they can't be read by accident, and give the tool an interface that people and scripts can rely on.

### Virtual environments and pinned dependencies

`failcount.py` uses only Python's standard library, which is a real advantage: nothing to install, nothing to trust beyond Python itself. Most tools eventually need a third-party package from the Python Package Index (PyPI), installed with `pip`. `pip` is Python's package installer. Install packages system-wide and two tools on one machine end up fighting over versions. Ubuntu 24.04 blocks that anyway: its Python is marked as externally managed (PEP 668), so a `pip install` outside a virtual environment stops with an error that points you to a virtual environment, instead of mixing pip's packages with the ones APT manages.

A **virtual environment** is a self-contained Python setup, built on top of an existing installation, with its own folder for packages. Python's documentation says that by default it is isolated from the base environment's packages, so only what you explicitly install in it is available. It is not a security boundary: code inside it runs with your user's full rights. It only keeps packages separate. This block creates one in the lesson folder, as `.venv`:

**Linux**

```bash
# Create a virtual environment in .venv (a private Python with its own packages)
python3 -m venv .venv
# Show which pip the venv uses
.venv/bin/python -m pip --version
# List the packages installed in the venv (none yet)
.venv/bin/python -m pip freeze
```

Output:

```text
pip 24.0 from /home/analyst/m8lab/reliable-tools/.venv/lib/python3.12/site-packages/pip (python 3.12)
```

`pip --version` confirms this `pip` belongs to the new environment, not the system. `pip freeze` lists every installed package with its exact version, and here it printed nothing at all, because a fresh environment holds no third-party packages. This lesson calls the environment's Python by its path, `.venv/bin/python`, which needs no setup. The other way is to activate it: `source .venv/bin/activate` puts `.venv/bin` first in your `PATH` for the rest of that terminal session, so plain `python` and `pip` mean the environment's copies, and `deactivate` puts `PATH` back. If `python3 -m venv` instead prints that "the virtual environment was not created successfully because ensurepip is not available", the `python3-venv` package is missing; a fresh Ubuntu 24.04 install may not have it.

This command installs software and changes the system: run it only in WSL2 or the lab guest.

**Linux**
```
# Install the Python venv module
sudo apt install python3-venv
```

Then delete the half-made folder with `rm -rf .venv` and run the three commands above again. If you can't install software, read on using the output shown here; only one Try it part uses the `.venv` folder. Python's documentation also says a virtual environment should not be checked into version control: you recreate it from a list instead.

That list is a **requirements file**, `requirements.txt`, conventionally made from `pip freeze` once you've installed what you need. A **pinned dependency** is one listed with an exact version (`examplepkg==1.0.0`) instead of "whatever is newest." Pinning makes installs repeatable, and it's a supply-chain defense: if a malicious new release of a package appears, a pinned install doesn't pick it up silently. pip goes further with hash-checking mode. Each line carries `--hash=sha256:...` digests of the exact files you approved, and pip refuses a download whose digest doesn't match. Its documentation shows the format:

```text
examplepkg==1.0.0 \
    --hash=sha256:<digest-of-first-file> \
    --hash=sha256:<digest-of-second-file>
```

You'd install with `.venv/bin/python -m pip install --require-hashes -r requirements.txt`, using the environment's own pip. This lesson doesn't install anything from PyPI, so that command isn't shown with output; run it once you have a real package to install. Pinning has a cost: pinned versions don't receive security fixes until you update the pin, so schedule updates instead of pinning forever.

### Worked example: keeping a token out of code and arguments

A **secret** is any value that grants access: a password, an API token, a private key. Northstar wants `failcount` to post its report to an alerting service using a token. There are three tempting places to put it, and two are bad.

**In the code.** Anyone who can read the file, or any copy of it, has the token. Once the file is committed to version control, the token lives in its history even after you delete the line. ([Git fundamentals](08-07_git.md) (Lesson 8.7) shows how to check a change for secrets before it's committed.)

**On the command line.** MITRE catalogs this as CWE-214, "Invocation of Process Using Visible Sensitive Information": a process started with sensitive command-line arguments, environment variables or other details that other processes on the machine can see. Command-line arguments are the easiest case to see. You can prove it. This block creates `fake_upload.py`, a stand-in uploader that takes `--token` and just waits a few seconds:

**Linux**

```bash
# Write fake_upload.py: takes --token, sends nothing, and waits so you can look at it
cat > fake_upload.py <<'PY'
"""Stand-in uploader: accepts --token, sends nothing, waits so you can inspect it."""
import argparse
import time

parser = argparse.ArgumentParser()
parser.add_argument("--token", required=True)
parser.parse_args()
time.sleep(3)
PY
```

The next block starts it in the background with a token on its command line, then looks at it the way any other user could. A trailing `&` starts a command in the background, so the shell carries on without waiting, and `$!` holds the PID of that background process; the block saves it in `pid`. `sleep 1` gives Python a moment to start. `ps -o args= -p "$pid"` prints only that one process's command line, `stat -c '%A %n'` prints each file's permission string and name, and `wait` pauses until the background job ends.

**Linux**

```bash
# Start it in the background (&) with a token on its command line
python3 fake_upload.py --token ns-demo-token-not-a-secret &
# Save its process ID
pid=$!
# Give it a second to start
sleep 1
# Show its full command line as any user can see it (args= prints only that column, no header)
ps -o args= -p "$pid"
# Show who may read the process's command line and its environment (%A permissions, %n name)
stat -c '%A %n' /proc/$pid/cmdline /proc/$pid/environ
# Wait for the background job to finish
wait
```

Output:

```text
python3 fake_upload.py --token ns-demo-token-not-a-secret
-r--r--r-- /proc/926/cmdline
-r-------- /proc/926/environ
```

In an interactive terminal you'll also see job-control lines such as `[1] 2345`, and the process number changes every run. `ps` read the token straight out of the process's command line. The permissions explain why that's a leak: `/proc/PID/cmdline` is readable by everyone (`r--r--r--`), while `/proc/PID/environ`, which holds the process's environment variables, is readable only by its owner (`r--------`).

**In an environment variable or a secrets manager.** The tool reads the token at run time and never prints it. This block creates `token_demo.py`, which does just that. `os.environ` holds the process's environment variables, and `.get()` returns `None` when a variable isn't set, which the `if not token:` test catches:

**Linux**

```bash
# Write token_demo.py: reads the token from the NS_ALERT_TOKEN environment variable and refuses to run without it
cat > token_demo.py <<'PY'
import os
import sys

token = os.environ.get("NS_ALERT_TOKEN")
if not token:
    print("error: set NS_ALERT_TOKEN first", file=sys.stderr)
    sys.exit(2)
print("token loaded, length", len(token))
PY
```

Run it without the variable, then with it set for that one command:

**Linux**

```bash
# Run it without the variable and show the exit status
python3 token_demo.py; echo "exit status: $?"
# Set the variable for this one command only, run it, and show the exit status
NS_ALERT_TOKEN=ns-demo-token-not-a-secret python3 token_demo.py; echo "exit status: $?"
```

Output:

```text
error: set NS_ALERT_TOKEN first
exit status: 2
token loaded, length 26
exit status: 0
```

Be honest about the limits. `/proc/PID/environ` is closed to other users, but any process running as you can read it, and so can root. Every child process the tool starts inherits a copy of its environment, token included. The OWASP Secrets Management Cheat Sheet adds that environment variables may be included in logs or system dumps, and recommends them only when better methods, such as a secrets manager, aren't possible. An environment variable is much better than code or arguments, not perfect. Also note what the script prints: the token's length, never the token. One more catch: typing a real token on the command line, even as `NS_ALERT_TOKEN=... python3 ...`, puts it in your shell history, because Bash stores each command you type and copies the list to a history file when the shell exits. The demo token is fake, so that's fine here. For a token a person types in, Python's `getpass.getpass()` prompts for it without showing what's typed.

### A clear command-line interface

A **command-line interface (CLI)** is the contract between your tool and whoever runs it: the arguments it accepts, what it writes where, and the exit status it returns. Python's `argparse` builds most of it from a few lines, including help text:

**Linux**

```bash
# Show the help text argparse built
python3 failcount.py --help
```

Output:

```text
usage: failcount.py [-h] -o OUTPUT [-t THRESHOLD] [-v] logs [logs ...]

Count failed SSH password attempts per source address.

positional arguments:
  logs                  auth log files to read

options:
  -h, --help            show this help message and exit
  -o OUTPUT, --output OUTPUT
                        where to write the JSON report
  -t THRESHOLD, --threshold THRESHOLD
                        flag sources with at least this many failures (default
                        3)
  -v, --verbose         log progress to stderr
```

Compare the help with the code that built it. `add_argument("logs", nargs="+", ...)` declares a positional argument (one without a leading dash) that takes one or more values, collected into a list. `-o/--output` has `required=True`, so leaving it out is an error. `type=int` converts the threshold text to a whole number and rejects anything else, such as `-t many`. `action="store_true"` makes `-v` a switch that is `False` unless you give it. `parser.parse_args(argv)` reads the real command line when `argv` is `None`, the default; passing a list of strings instead lets a test call `main` without a real command line. Finally, `sys.exit(main())` turns `main`'s return value into the process's exit status.

The exit status is part of the interface, because scripts and schedulers read it without reading any output. `failcount` uses three values: 0 means nothing crossed the threshold, 1 means at least one source was flagged, and 2 means the tool couldn't do its job. Its `--help` doesn't mention them yet; passing `epilog="exit status: 0 nothing flagged, 1 sources flagged, 2 error"` to `ArgumentParser` would print that text after the option list. Here are two failures:

**Linux**

```bash
# A log file that doesn't exist: show the exit status
python3 failcount.py logs/auth-thu.log -o report.json; echo "exit status: $?"
# No -o option: show the exit status
python3 failcount.py logs/auth-mon.log; echo "exit status: $?"
```

Output:

```text
ERROR failcount: cannot read input: [Errno 2] No such file or directory: 'logs/auth-thu.log'
exit status: 2
usage: failcount.py [-h] -o OUTPUT [-t THRESHOLD] [-v] logs [logs ...]
failcount.py: error: the following arguments are required: -o/--output
exit status: 2
```

The second error came from `argparse` itself, which exits with 2 on bad arguments; the tool chose 2 for unreadable input to match. Distinguishing "found something" (1) from "broken" (2) matters: a scheduler that treats every nonzero status as "alert" would page someone at 3 a.m. for a missing file, and one that ignores nonzero statuses would hide a broken tool. Either way, document the codes in the tool's help or README.

### Check your understanding

7. A colleague wants to commit the `.venv` folder so others don't have to create it. What do you suggest instead, and why?
8. Why is `--token` on the command line worse than an environment variable on a shared server? Name the file that shows the difference.
9. A scheduled job runs `failcount` and emails the team whenever the exit status isn't 0. What does the team receive when a log file is missing, and is that what they want?

## Language choices

### The problem

You could have counted failed logins with a Bash one-liner, a Python script or a PowerShell function. Security teams use all of them. The useful question is which one fits this task, on these machines, for the people who will maintain it.

### Matching the language to the job

No language is the most secure in general. Each makes some mistakes easier and others harder. This table is a starting point, not a rule:

| Language | Good fit | Weak spots |
| --- | --- | --- |
| Bash | Gluing existing commands together on Linux; short jobs that mostly run other programs and move files | Quoting and word-splitting bugs; weak error handling unless you add it; awkward with structured data such as JSON; hard to unit test |
| Python | Parsing logs and structured data, calling APIs, anything with real logic or tests; a large standard library | Must be installed (usually is on Linux); third-party packages bring dependency management; slower than compiled code for very large inputs |
| PowerShell | Windows administration and anything that needs Windows objects such as services, the registry and event logs | Less common on Linux servers, though PowerShell 7 is supported on Ubuntu (Microsoft lists 22.04, 24.04 and 26.04 as of August 2026) |
| Compiled languages such as Go or Rust | Tools you distribute to many machines, long-running services, performance-critical parsing | Longer to write and change; a build step; more than a beginner needs for a morning log review |

Three questions usually settle it. **Where will it run?** A tool for Windows hosts that reads event logs belongs in PowerShell; one for Linux servers can be Bash or Python. **What does it mostly do?** If it mostly runs other commands, Bash is natural. If it parses, counts, decides or talks to an API, Python's data structures and tests pay off quickly. **Who maintains it?** A tool only you understand becomes a liability when you're on leave. Write in what your team can read and review.

### Worked example: choosing for Northstar

Three requests land on your desk.

1. *"Every night, copy the portal's logs to the archive server and compress anything older than a week."* This is mostly running existing commands (`find`, `gzip`, `rsync`) in order. **Bash**, written carefully with the safety habits from [Bash scripting](08-02_bash-scripting.md) (Lesson 8.2).
2. *"Count failed logins across all servers, flag sources over a threshold, write JSON, and post an alert to the ticketing API."* Parsing, counting, JSON and an API call, plus logic that needs tests. **Python**, which is what `failcount.py` became.
3. *"List services on every Windows workstation that run from an unquoted path."* Windows objects and Windows hosts. **PowerShell**, as in [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4).

The first version of request 2 was probably a Bash one-liner, and that was fine until it needed tests and JSON. Rewriting a tool that outgrows its first language is normal, not a failure.

### Check your understanding

10. A teammate wants to rewrite `failcount.py` in Rust because it's more secure. Explain what you'd want to know before agreeing.
11. A classmate plans to write a Python program that stops a service, rotates its log and starts it again on Ubuntu. Explain which language you'd pick for that and why.

## Common mistakes

**Testing only the happy path.** Tests that feed the counter only the most common line format pass while real attacks go uncounted, which is the CrowdStrike lesson in miniature. Collect one real example of every message format you rely on and give each a test.

**Fixing a bug without a regression test.** If you change the regular expression and move on, the next person to "simplify" it can bring the bug back unnoticed. Write the failing test first, watch it fail, then fix the code.

**Sharing data between threads without thinking.** `counts[x] = counts.get(x, 0) + 1` looks atomic and isn't. Give each thread its own data and merge afterward, or protect shared data with a lock.

**Appending where you should overwrite.** A rerun that appends doubles every count and makes "run it again" dangerous. Write the whole result, sorted, with an atomic write.

**Passing secrets as arguments or printing them in logs.** Command lines are visible to every user on the machine through `/proc/PID/cmdline` and `ps`, unless an administrator has mounted `/proc` with the `hidepid` option. Read secrets from the environment or a secrets manager, and log at most that a secret was loaded.

## Try it

This takes about 45 minutes and uses only what this lesson taught. Work in `~/m8lab/reliable-tools`, which already holds the full `failcount.py`, `test_failcount.py`, `debug_one.py`, `race.py`, `token_demo.py`, the `.venv` folder and the three files in `logs/`. If you opened a new terminal, start with `cd ~/m8lab/reliable-tools`. Each part says what it's for, what to do, what you should see and what to do if you don't. Answers are under "Check your answers".

**Part 1: Test two more line formats.**

Purpose: write tests for one line the counter must ignore and one it must count.

Do: this block creates `test_more.py` with two tests. The first checks that a `Connection closed by ... [preauth]` line is *not* counted. The second checks that a failure from the IPv6 address `2001:db8::25` *is* counted under that address. Predict the result, then run both test files.

**Linux**

```bash
# Write test_more.py: two more tests for count_failures
cat > test_more.py <<'PY'
import unittest

from failcount import count_failures


class MoreFormatsTest(unittest.TestCase):
    def test_ignores_preauth_close(self):
        lines = ["Oct 26 09:12:41 ns-portal sshd[2340]: Connection closed by 198.51.100.23 port 40100 [preauth]"]
        self.assertEqual(count_failures(lines), {})

    def test_counts_ipv6_source(self):
        lines = ["Oct 28 05:10:11 ns-portal sshd[4031]: Failed password for root from 2001:db8::25 port 41000 ssh2"]
        self.assertEqual(count_failures(lines), {"2001:db8::25": 1})


if __name__ == "__main__":
    unittest.main()
PY
# Run both test files
python3 -m unittest -v test_failcount test_more
```

Expected: one `... ok` line per test, then `Ran 5 tests` and `OK`.

If it differs: `ModuleNotFoundError: No module named 'failcount'` means you're in a different folder; run `cd ~/m8lab/reliable-tools` and try again. If a test fails, read its `AssertionError` line, which shows what the counter returned and what you expected, and compare your log line with the lesson's format character by character.

**Part 2: Inspect a match with pdb.**

Purpose: practice `break`, `continue` and `p` on the fixed code.

Do: the full `failcount.py` is longer than the first version, so `if match:` is now line 19. Print both captured groups for the "invalid user" line in `debug_one.py`:

**Linux**

```bash
# Debugger session on standard input: stop at line 19, continue, print both regex groups, quit
printf 'break failcount.py:19\ncontinue\np match.group(1)\np match.group(2)\nquit\n' | python3 -m pdb debug_one.py
```

Then try the same session by hand: run `python3 -m pdb debug_one.py`, type `break failcount.py:19`, then `c`, then `l` to see where you are, `n` a few times to step through the loop, and `q` to leave.

Expected: after the breakpoint line, the two `(Pdb)` answers are the account name and the source address.

If it differs: `*** AttributeError: 'NoneType' object has no attribute 'group'` means `match` is `None`, so you still have the first `failcount.py`; rerun the block that writes the full tool. If the debugger stops on a different line, check that line 19 of your `failcount.py` is `if match:`.

**Part 3: Keep diagnostics apart from results.**

Purpose: see that `logging` writes to standard error, not into the report or standard output.

Do: `2>progress.txt` sends standard error to a file instead of the screen. `wc -l < progress.txt` counts its lines, and `sort` puts them in a fixed order, because thread timing changes the order from run to run.

**Linux**

```bash
# Verbose run with progress messages (stderr, 2>) saved to progress.txt; show the status
python3 failcount.py -v logs/auth-*.log -o report.json 2>progress.txt; echo "exit status: $?"
# Count the progress lines
wc -l < progress.txt
# Show them sorted
sort progress.txt
# Same run without -v
python3 failcount.py logs/auth-*.log -o report.json 2>progress.txt; echo "exit status: $?"
# Count the progress lines now
wc -l < progress.txt
```

Expected: the tool itself prints nothing on screen. With `-v`, `progress.txt` holds the same six lines as the lesson's verbose run. Without `-v`, it's empty. Both runs exit with status 1.

If it differs: if log lines appear on your screen, check that you typed `2>` with no space between the `2` and the `>`. If the first count is 0, you left out `-v`.

**Part 4: Watch the race, then the lock.**

Purpose: see that the race is inconsistent and that the lock removes it.

Do: run `race.py` twice and compare the two sets of numbers with each other and with the lesson's.

**Linux**

```bash
# Run the race demo
python3 race.py
# Run it again and compare the unsafe numbers
python3 race.py
```

Expected: the `unsafe` lines show numbers below 2000000 that change between runs. The `safe` lines show exactly 2000000 every time.

If it differs: an `unsafe` line that shows exactly 2000000 is luck, not proof; run it again. If every unsafe line comes out exact on several runs, your machine is switching between threads less often. The code is still unsafe: Python's FAQ lists this kind of update as not atomic.

**Part 5: Prove the report is idempotent.**

Purpose: show that running the tool twice on the same input gives byte-identical output.

Do:

**Linux**

```bash
# Run the tool and hash the report
python3 failcount.py logs/auth-*.log -o report.json; sha256sum report.json
# Run and hash again
python3 failcount.py logs/auth-*.log -o report.json; sha256sum report.json
```

Expected: two identical lines. What do you expect them to be, and what property does that demonstrate?

If it differs: if the two values differ from each other, check that you're running the full tool from this lesson. If they match each other but not the lesson's value, your log files differ from the lesson's; recreate them with the lesson's first block.

**Part 6: Read the exit codes.**

Purpose: connect each exit status to its meaning.

Do: run the tool with a high threshold, with a file that doesn't exist, and with a threshold that isn't a number.

**Linux**

```bash
# Run with threshold 7 (-t) and show the status
python3 failcount.py -t 7 logs/auth-*.log -o report.json; echo "exit status: $?"
# A missing log: show the status
python3 failcount.py logs/auth-thu.log -o report.json; echo "exit status: $?"
# A threshold that isn't a number: show the status
python3 failcount.py -t many logs/auth-mon.log -o report.json; echo "exit status: $?"
```

Expected: three exit statuses. What does each one mean, and which part of the program produced the third error?

If it differs: if the first run exits with 1, check that you typed `-t 7`, not `-t 3`.

**Part 7: Look for leftovers of the atomic write.**

Purpose: confirm that `write_atomic` leaves no temporary file behind, and see the permissions the report ends up with.

Do: `ls -a` lists every file, including names that start with a dot.

**Linux**

```bash
# List everything here, hidden files too (-a)
ls -a
# Show the report's permissions
stat -c '%A %n' report.json
```

Expected: is there any `.failcount-` temporary file? Why not? What permissions does `report.json` have, and where do they come from?

If it differs: a leftover `.failcount-...` file means a run was stopped by something Python can't catch, such as `kill -9` or a power cut. It's safe to delete it.

**Part 8: See what a child process inherits.**

Purpose: see why an environment variable reaches every program your tool starts.

Do: `bash -c '...'` starts a new Bash as a child process and runs the quoted command in it. `${#NS_ALERT_TOKEN}` is the length of that variable's value (0 if it isn't set), so the token itself is never printed. The single quotes stop your own shell from expanding it first.

**Linux**

```bash
# Set the variable for one child shell and print its length (${#VAR})
NS_ALERT_TOKEN=ns-demo-token-not-a-secret bash -c 'echo "child sees ${#NS_ALERT_TOKEN} characters"'
# Same child shell without it
bash -c 'echo "child sees ${#NS_ALERT_TOKEN} characters"'
```

Expected: the first line reports 26 characters, the second 0.

If it differs: if the second line also shows 26, you ran `export NS_ALERT_TOKEN=...` earlier in this terminal. Run `unset NS_ALERT_TOKEN` and try again.

**Part 9: Use the virtual environment both ways.**

Purpose: check which Python you're running, with and without activating the environment.

Do: `python3 -c '...'` runs the quoted Python code. Python's documentation says `sys.prefix != sys.base_prefix` is true exactly when the interpreter is running from a virtual environment.

**Linux**

```bash
# Ask the venv's Python whether it runs in a virtual environment (prefix differs from base_prefix)
.venv/bin/python -c 'import sys; print(sys.prefix != sys.base_prefix)'
# Ask the system Python the same
python3 -c 'import sys; print(sys.prefix != sys.base_prefix)'
# Activate the venv: python now means .venv/bin/python
source .venv/bin/activate
# Ask again with plain python
python -c 'import sys; print(sys.prefix != sys.base_prefix)'
# Leave the venv
deactivate
```

Expected: three lines, `True`, `False`, `True`.

If it differs: `.venv/bin/python: No such file or directory` means the environment wasn't created; see the `python3-venv` note in the lesson. If you can't install software, skip this part and use the answer.

**Part 10: Choose a language.**

Purpose: practice the three questions from "Matching the language to the job".

Do: for each request, pick Bash, Python or PowerShell and give a reason using where it runs, what it mostly does and who maintains it. Write your answers down before you check them.

1. Every evening, read the Security event log on each of Northstar's Windows workstations and list local accounts created that day.
2. On an Ubuntu server, delete files older than 30 days from a reports folder and log how many were removed.
3. Read a JSON export of 200,000 firewall events, count blocked connections per destination port, flag unusual ports, and keep tests for the parsing.

Expected: a language and a short reason for each.

If it differs: compare your reasons with the answer. A different choice is fine if your reasons hold up for that task.

**Part 11: Write it from blank.**

Purpose: build a complete command-line tool against a supplied `unittest` suite, which is how Mission 8 starts. The tests run your tool as a separate process and judge only its interface.

Do: The rules for every write-it-from-blank part in this module are the same. Start from an empty file and type the code yourself. You may look at this lesson's worked examples and at Python's own documentation; don't paste from either, and don't ask an AI assistant to write it, because the point is to find out what you can produce alone. Run the test file early and often: its cases are the specification, and its first run should fail.

Write `flagcount.py`. It takes one positional argument, a CSV file with the header `source,failures`, and an option `-t` or `--threshold` (a whole number, default 5). It prints each source whose failures are at least the threshold as `SOURCE FAILURES`, one per line, highest count first and by source name within a tie. Results go to standard output and nothing else does. The exit status is 0 if nothing was flagged, 1 if something was, and 2 for any error: a file it cannot read, a threshold that is not a number, or a threshold under 1. Errors go to standard error as one line that includes the word `flagcount`, never as a traceback. `--help` must mention the exit statuses. Use `argparse`, and give the program a `main(argv=None)` function that returns the exit status.

Work in `~/m8lab/reliable-tools`. Save the test file below as `test_flagcount.py` there, exactly as printed. Read its cases before you write anything.

```python
"""test_flagcount.py: tests for flagcount.py (Lesson 8.6, Try it Part 11).
Run from the folder that holds flagcount.py:  python3 -m unittest -v test_flagcount
Each test runs your tool the way a user would, as a separate process, and reads its
standard output, its standard error and its exit status."""
import os, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
COUNTS = "source,failures\n198.51.100.23,2\n203.0.113.45,9\n10.20.30.70,1\n203.0.113.9,9\n"


def run(*args):
    if not os.path.exists(os.path.join(HERE, "flagcount.py")):
        raise AssertionError("there is no flagcount.py in this folder yet")
    return subprocess.run([sys.executable, os.path.join(HERE, "flagcount.py"), *args],
                          capture_output=True, text=True, timeout=20)


class FlagCount(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.csv = os.path.join(self.tmp.name, "counts.csv")
        with open(self.csv, "w", encoding="utf-8") as f:
            f.write(COUNTS)

    def test_default_threshold_is_5(self):
        r = run(self.csv)
        self.assertEqual(r.stdout, "203.0.113.45 9\n203.0.113.9 9\n")
        self.assertEqual(r.returncode, 1)

    def test_threshold_option_and_order(self):
        r = run(self.csv, "--threshold", "2")
        self.assertEqual(r.stdout, "203.0.113.45 9\n203.0.113.9 9\n198.51.100.23 2\n")
        self.assertEqual(r.returncode, 1)

    def test_short_option(self):
        self.assertEqual(run(self.csv, "-t", "2").stdout, run(self.csv, "--threshold", "2").stdout)

    def test_nothing_flagged_exits_0_and_prints_nothing(self):
        r = run(self.csv, "-t", "10")
        self.assertEqual((r.stdout, r.returncode), ("", 0))

    def test_missing_file_exits_2_with_a_message_on_stderr(self):
        r = run(os.path.join(self.tmp.name, "nope.csv"))
        self.assertEqual((r.stdout, r.returncode), ("", 2))
        self.assertIn("flagcount", r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def test_threshold_must_be_a_number(self):
        r = run(self.csv, "-t", "many")
        self.assertEqual((r.stdout, r.returncode), ("", 2))

    def test_threshold_under_1_exits_2(self):
        r = run(self.csv, "-t", "0")
        self.assertEqual((r.stdout, r.returncode), ("", 2))

    def test_help_names_the_exit_statuses(self):
        r = run("--help")
        self.assertEqual(r.returncode, 0)
        self.assertIn("exit status", r.stdout)


if __name__ == "__main__":
    unittest.main()
```

Run it once before you have written a line, then write `flagcount.py` and run it until everything passes:

**Linux**

```bash
# Go to the lesson folder
cd ~/m8lab/reliable-tools
# Run the lesson's tests against your flagcount.py
python3 -m unittest test_flagcount
```

Expected: the first run ends with `FAILED (failures=8)`. When your code is right, the last line is `OK`. Note how many runs it took you and which case held out longest; that case is what to practice.

If it differs: Run with `-v` to see each test by name. If the missing-file test shows a traceback in its message, catch `OSError` around the `open` and return 2. If the threshold-under-1 test fails, `type=int` accepts 0 and negative numbers: check the value yourself and call `parser.error(...)`, which prints a usage message and exits with status 2. If the order test fails, your sort has no tie-breaker.

## Summary

- A bug in a security tool either breaks what it protects or hides what it should report. Tests are how you find out before an attacker does.
- Unit tests with `unittest` check one piece of code against known inputs. Write a failing test for each bug, then fix it, and keep the test as a regression test.
- `pdb` lets you pause code at a breakpoint and inspect values; `logging` records progress at chosen levels on standard error, separate from the tool's output.
- Concurrency speeds up work on many files, but shared data invites race conditions. Avoid sharing, or protect shared data with a lock.
- Make tools idempotent and write results atomically (temporary file in the same folder, then `os.replace`) so reruns and a crashed run never leave wrong or half-written output (add `os.fsync()` before the rename to survive a power cut too).
- Use a virtual environment and a pinned requirements file, ideally with hashes, so installs are repeatable and a malicious new release isn't picked up silently.
- Keep secrets out of code and command-line arguments; read them from the environment or a secrets manager, and never print them.
- Treat the CLI and exit codes as a contract, and choose the language that fits the task, the platform and the people who maintain it.

### Key terms

- **Unit test:** A small piece of code that runs one part of a program with a known input and checks the result.
- **Test case:** In `unittest`, the individual unit of testing, which checks a specific response to a particular set of inputs.
- **Assertion:** A statement in a test that must be true for the test to pass, such as `assertEqual(actual, expected)`.
- **Debugger:** A tool that pauses a running program so you can inspect and step through it; Python's is `pdb`.
- **Breakpoint:** A place in a program where the debugger pauses.
- **Regression test:** A test written for a bug that was fixed, kept so the bug can't quietly return.
- **Log level:** A label for how important a log message is: DEBUG, INFO, WARNING, ERROR or CRITICAL.
- **Concurrency:** Having several tasks in progress at the same time, for example with a pool of threads.
- **Race condition:** A bug where the result depends on the timing of threads or processes that touch the same data.
- **Lock:** An object only one thread can hold at a time, used to protect shared data; also called a mutex.
- **Idempotent:** Describes an operation that has the same effect whether it runs once or several times.
- **Atomic write:** Writing a complete file under a temporary name, then renaming it over the target, so readers never see a partial file.
- **Virtual environment:** A self-contained Python setup with its own folder for packages, isolated from the system's packages.
- **Requirements file:** A list of the packages a Python project needs, usually `requirements.txt`, used to recreate its environment.
- **Pinned dependency:** A dependency listed with an exact version so every install gets the same code.
- **Secret:** Any value that grants access, such as a password, API token or private key.
- **Command-line interface (CLI):** The contract between a tool and whoever runs it: its arguments, its output and its exit status.

## Check your answers

1. **Because a test you've never seen fail might not test anything.** It could be checking the wrong function, asserting something always true, or using an input that doesn't exercise the new case. Break the code on purpose, or write the test before the fix, and confirm it fails.
2. **`match` was `None` right after the search.** The pattern failed on this line, so the counting code never ran. Had `match` held a result, the problem would have been later, in how the count was stored.
3. **To keep diagnostics separate from results.** Standard output carries the report or data another program may read; progress messages mixed into it would corrupt it. `logging` also lets you hide DEBUG and INFO messages by default and turn them on with a switch.
4. **Because the error is silent and inconsistent.** The tool still produces plausible numbers, just lower ones, and a different amount each time, so a spot check rarely catches it. Lower counts of failed logins mean password guessing can fall under the alert threshold.
5. **Each thread counts into its own dictionary.** Nothing is shared while threads run, and only the main thread merges the results after the pool has finished.
6. **The rerun adds the same counts again, so totals double.** Sources can cross the threshold that never should, or analysts lose trust in the report. The tool wasn't idempotent. Overwrite the whole result instead of appending.
7. **Commit a `requirements.txt` instead and recreate the environment from it.** Python's documentation says a virtual environment shouldn't be checked into version control: it's tied to the machine and Python version it was made on, and pinned requirements reproduce it anywhere.
8. **Other users can read command-line arguments.** `/proc/PID/cmdline` is readable by everyone, while `/proc/PID/environ`, which holds the environment, is readable only by the process's owner. That's the clearest case of CWE-214, which also covers environment variables: they're safer, not safe, and can still leak into logs or crash dumps or be read by your other processes and by root.
9. **An alert email that looks like any other finding.** Exit status 2 (broken) is not 0, so the job sends the same email as for status 1 (sources flagged). The team probably wants a different message, or a different recipient, for "the tool is broken" than for "possible password guessing." The job should check for 1 and 2 separately.
10. **What problem it solves, and who will maintain it.** Rust prevents some memory-safety bugs, but a short Python script that reads text files doesn't suffer from those. A rewrite costs time, adds a build step and may leave the team unable to review the code. Ask which specific risk the change removes.
11. **Bash.** The job is running existing commands in order (`systemctl stop`, a move or compress, `systemctl start`) on Linux, with little logic. Use the safe-script habits: stop on errors, quote variables, and make sure the service is started again if a step fails.

**Try it answers.**

1. **Five tests ran, and all passed** (three from `test_failcount.py` plus two from `test_more.py`). The preauth line contains no "Failed password", so it's ignored, and `(\S+)` matches an IPv6 address as easily as an IPv4 one. The last lines of the output read `Ran 5 tests` (with a timing) and `OK`.

```text
test_counts_invalid_user (test_failcount.CountFailuresTest.test_counts_invalid_user) ... ok
test_counts_known_user (test_failcount.CountFailuresTest.test_counts_known_user) ... ok
test_ignores_accepted_logins (test_failcount.CountFailuresTest.test_ignores_accepted_logins) ... ok
test_counts_ipv6_source (test_more.MoreFormatsTest.test_counts_ipv6_source) ... ok
test_ignores_preauth_close (test_more.MoreFormatsTest.test_ignores_preauth_close) ... ok

----------------------------------------------------------------------
Ran 5 tests in 0.000s

OK
```

2. **`'admin'` and `'203.0.113.45'`.** `group(1)` is the account name captured after the optional "invalid user ", and `group(2)` is the address the tool counts.

```text
> /home/analyst/m8lab/reliable-tools/debug_one.py(1)<module>()
-> from failcount import count_failures
(Pdb) Breakpoint 1 at /home/analyst/m8lab/reliable-tools/failcount.py:19
(Pdb) > /home/analyst/m8lab/reliable-tools/failcount.py(19)count_failures()
-> if match:
(Pdb) 'admin'
(Pdb) '203.0.113.45'
(Pdb)
```

3. **Nothing on screen, six lines in `progress.txt` with `-v`, none without, and exit status 1 both times.** The diagnostics went to standard error, which you redirected to the file, so the report and the screen stayed clean. Without `-v` the level is WARNING, and a normal run logs nothing at that level.

```text
exit status: 1
6
DEBUG failcount: reading logs/auth-mon.log
DEBUG failcount: reading logs/auth-tue.log
DEBUG failcount: reading logs/auth-wed.log
INFO failcount: logs/auth-mon.log: 3 sources
INFO failcount: logs/auth-tue.log: 2 sources
INFO failcount: logs/auth-wed.log: 2 sources
exit status: 1
0
```

4. **The `unsafe` numbers change from run to run; the `safe` ones are always 2000000.** Your numbers won't match the lesson's. That inconsistency is the signature of a race, and the lock is what removes it.
5. **Identical `sha256sum` values**, the same `b1110cc5...` value the lesson shows, because the input files are the same. The tool overwrites the report and sorts its contents, so the same input always gives byte-for-byte the same file. That's idempotence.
6. **With `-t 7`, exit status 0**: no source in the lesson's logs has seven or more failures (203.0.113.45 has six). **With a missing file, exit status 2** and an `ERROR failcount: cannot read input` message: the tool couldn't do its job. **With `-t many`, exit status 2** as well, but this error comes from `argparse`, because `type=int` can't turn "many" into a number; the tool's own code never ran.

```text
exit status: 0
ERROR failcount: cannot read input: [Errno 2] No such file or directory: 'logs/auth-thu.log'
exit status: 2
usage: failcount.py [-h] -o OUTPUT [-t THRESHOLD] [-v] logs [logs ...]
failcount.py: error: argument -t/--threshold: invalid int value: 'many'
exit status: 2
```

7. **No leftover file, and `report.json` is readable and writable only by you.** After a successful run, `write_atomic` has renamed the temporary file onto the report with `os.replace()`, so the temporary name no longer exists. If the write had failed, its `except` branch would have deleted the temporary file before passing the error on. The permissions come from `mkstemp`, which creates its file for its owner only, and the rename keeps them. `__pycache__` is the folder Python made when the tests imported `failcount`, as in [Programming fundamentals](08-01_programming-basics.md) (Lesson 8.1). Your terminal's language setting can change the order `ls` lists these names in.

```text
.
..
.venv
__pycache__
debug_one.py
failcount.py
fake_upload.py
logs
progress.txt
race.py
report.json
test_failcount.py
test_more.py
token_demo.py
-rw------- report.json
```

8. **26, then 0.** The child Bash inherited a copy of the environment from the command that started it, so it saw the token without being told about it. Any program your tool starts gets the token the same way. In the second command the variable was never set.

```text
child sees 26 characters
child sees 0 characters
```

9. **`True`, `False`, `True`.** Calling `.venv/bin/python` by its path uses the environment without activating it. Plain `python3` is the system's Python. After `source .venv/bin/activate`, plain `python` finds the environment's copy first in `PATH`, until `deactivate` puts `PATH` back.

```text
True
False
True
```

10. **PowerShell, Bash, Python.** Request 1 runs on Windows and reads event logs, which PowerShell handles natively. Request 2 runs on Linux and mostly runs existing commands (`find` and a count), so Bash fits. Request 3 parses structured data, counts, decides and needs tests, which is where Python pays off. In each case, also ask who on the team can read and maintain it.

11. **All eight tests pass.** The first run failed all eight with `there is no flagcount.py in this folder yet`. One working answer is below. `parser.error()` and argparse's own handling of `-t many` both exit with status 2, which is why the tool's own error path returns 2 as well: one meaning per status.

```python
#!/usr/bin/env python3
"""flagcount.py: print the sources in a counts file that reached a threshold."""
import argparse, csv, sys


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="flagcount", description="Print sources with at least THRESHOLD failures.",
        epilog="exit status: 0 nothing flagged, 1 sources flagged, 2 error")
    parser.add_argument("counts", help="CSV file with the columns source,failures")
    parser.add_argument("-t", "--threshold", type=int, default=5,
                        help="flag sources with at least this many failures (default 5)")
    args = parser.parse_args(argv)
    if args.threshold < 1:
        parser.error("--threshold must be at least 1")
    try:
        with open(args.counts, encoding="utf-8", newline="") as f:
            rows = [(row["source"], int(row["failures"])) for row in csv.DictReader(f)]
    except (OSError, KeyError, ValueError) as err:
        print("flagcount: cannot use %s: %s" % (args.counts, err), file=sys.stderr)
        return 2
    flagged = [r for r in rows if r[1] >= args.threshold]
    flagged.sort(key=lambda r: (-r[1], r[0]))
    for source, failures in flagged:
        print(source, failures)
    return 1 if flagged else 0


if __name__ == "__main__":
    sys.exit(main())
```

## Sources and further reading

- CrowdStrike, [Channel File 291 Incident: Root Cause Analysis](https://www.crowdstrike.com/wp-content/uploads/2024/08/Channel-File-291-Incident-Root-Cause-Analysis-08.06.2024.pdf) (August 6, 2024): 21 fields defined and 20 supplied, the Content Validator's logic error, 12 static test cases, and the fixes (input-count and bounds checks, wider testing, staged deployment).
- Microsoft, [Helping our customers through the CrowdStrike outage](https://blogs.microsoft.com/blog/2024/07/20/helping-our-customers-through-the-crowdstrike-outage/) (July 20, 2024): 8.5 million affected Windows devices.
- CrowdStrike, [Technical Details: Falcon Update for Windows Hosts](https://www.crowdstrike.com/en-us/blog/falcon-update-for-windows-hosts-technical-details/): the release time, July 19, 2024 at 04:09 UTC.
- Python documentation: [unittest](https://docs.python.org/3/library/unittest.html) (test case, `assertEqual`, `test` method names, `-v`), [pdb](https://docs.python.org/3/library/pdb.html) (`breakpoint()`, `python -m pdb`, `break`, `continue`, `p`), [Logging HOWTO](https://docs.python.org/3/howto/logging.html) (levels, WARNING default, standard error), [Library FAQ: thread-safe operations](https://docs.python.org/3/faq/library.html#what-kinds-of-global-value-mutation-are-thread-safe) (`D[x] = D[x] + 1` is not atomic), [concurrent.futures](https://docs.python.org/3/library/concurrent.futures.html) and [venv](https://docs.python.org/3/library/venv.html) (isolation, not checked into version control, activation optional, `sys.prefix != sys.base_prefix`).
- Linux man-pages: [rename(2)](https://man7.org/linux/man-pages/man2/rename.2.html) (atomic replacement, EXDEV across filesystems) and [proc_pid_cmdline(5)](https://man7.org/linux/man-pages/man5/proc_pid_cmdline.5.html).
- pip documentation, [Secure installs](https://pip.pypa.io/en/stable/topics/secure-installs/): hash-checking mode, `--require-hashes` and the `--hash=sha256:` format.
- MITRE, [CWE-214: Invocation of Process Using Visible Sensitive Information](https://cwe.mitre.org/data/definitions/214.html).
- OWASP, [Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html): risks of environment variables and hardcoded secrets.
- Microsoft Learn, [Install PowerShell on Ubuntu](https://learn.microsoft.com/en-us/powershell/scripting/install/install-ubuntu) (updated August 11, 2026): supported Ubuntu versions.
- Python Packaging User Guide, [Externally Managed Environments](https://packaging.python.org/en/latest/specifications/externally-managed-environments/): why `pip install` outside a virtual environment is refused on systems such as Ubuntu 24.04.
- Python documentation: [tempfile](https://docs.python.org/3/library/tempfile.html) (`mkstemp` returns a descriptor and a path; owner-only permissions), [argparse](https://docs.python.org/3/library/argparse.html) (exit status 2, `nargs`, `type=int`, `store_true`, `epilog`) and [getpass](https://docs.python.org/3/library/getpass.html) (prompting without echo).
- Linux man-pages: [proc_pid_environ(5)](https://man7.org/linux/man-pages/man5/proc_pid_environ.5.html) (who may read a process's environment), [environ(7)](https://man7.org/linux/man-pages/man7/environ.7.html) (children inherit the environment), [fsync(2)](https://man7.org/linux/man-pages/man2/fsync.2.html) (data survives a system crash) and [proc(5)](https://man7.org/linux/man-pages/man5/proc.5.html) (the `hidepid` mount option).
- GNU Bash manual, [Bash History Facilities](https://www.gnu.org/software/bash/manual/html_node/Bash-History-Facilities.html): commands are stored in the history list and saved to the history file.
- Further reading: the [Python Packaging User Guide](https://packaging.python.org/) on installing packages in virtual environments.

---

Previous: [Injection: when data becomes code](08-05_injection.md) (Lesson 8.5)

[Module 8 overview](00_Module_overview.md)

Next: [Git fundamentals](08-07_git.md) (Lesson 8.7)

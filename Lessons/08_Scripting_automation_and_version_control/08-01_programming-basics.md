# Lesson 8.1: Programming fundamentals

Module 8: Scripting, automation and version control · about 155 minutes · status: reviewed · facts checked 2026-12-17

## Why this matters

Every morning, a Northstar analyst opens the portal server's SSH authentication log and reads it line by line, looking for one address that keeps failing to log in. On a quiet day that takes ten minutes. On a busy day the log has thousands of lines, the analyst skims, and the one address that guessed passwords all night slips past.

The people guessing those passwords don't read anything by hand. MITRE ATT&CK describes password guessing (technique T1110.001) as guessing "using a repetitive or iterative mechanism," and lists SSH among the commonly targeted services. Its examples include one group's tooling sending over 300 attempts per hour per targeted account. Attackers automate. Defenders who don't automate fall behind.

MITRE's detection strategy for this technique looks for "repeated failed SSH login attempts followed by a possible success from the same remote host." That is a counting job, and computers count perfectly. This lesson teaches you enough Python to do it: values and decisions, collections for counting, and how to organize code into files you can reuse. By the end you'll have a small program that reads the portal's log and ranks the addresses that failed most.

## Before you start

This lesson builds on no earlier lessons in Module 8, and it assumes you have never written a program.

- If you did Module 3, [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) taught you to read scripts: find the entry point, the inputs, the outputs and the line that decides, then change one value and predict. You've been reading Python since Module 4. This lesson starts writing it, and properly explains the pieces that lesson only taught you to recognize: types, loops, functions, classes and files.
- A terminal: WSL2 Ubuntu 24.04 from Module 1, or the Ubuntu lab guest from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7). Every block runs as an ordinary user; nothing needs root or an install. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3) in November 2026.
- The skills from [The shell and the filesystem](../03_Linux_fundamentals/03-01_linux-shell.md) (Lesson 3.1): moving between folders, creating files and running commands.
- Python 3, which Ubuntu already includes. Check with `python3 --version`.
- All work happens in one folder, `~/m8lab/programming-basics`. The first block creates it, and every later block assumes you're still in it.

## What you'll be able to do

- Identify the data type of a value and convert between strings and numbers.
- Write `if`, `for` and `while` statements and a function that returns a value.
- Choose between a list, a dictionary, a set and a tuple for a task, and explain why a set finds things faster than a list.
- Count and rank log events with a dictionary and `sorted`.
- Split a program into a module with a class, import it, and read and write files safely with `with open`.

## Types and control flow

### The problem

A log line is just text. To answer "how many times did 203.0.113.45 fail?", a program has to pull pieces out of that text, decide what kind of line it is, and repeat that for every line. Those three abilities (holding values, making decisions, repeating) are the core of every programming language.

### Running Python

**Python** is a programming language, and `python3` is the **Python interpreter**: the program that reads Python code and carries it out one statement at a time. You write code into a file ending in `.py` and run it with `python3 values.py`.

You can write those files in any text editor, such as nano. In this lesson a block creates each file for you with a heredoc: `cat > values.py <<'PY'` copies every line up to the closing `PY` line into `values.py`, unchanged. The quotes around `'PY'` stop the shell from touching anything inside, so the file holds exactly the Python you see. Paste the blocks in order, in one terminal. The output under each run block is real output from running it.

Start by making the lesson folder and moving into it:

**Linux**

```bash
# Make this lesson's lab folder (-p: parents too, no error if it exists), then move into it (&& runs cd only if mkdir worked)
mkdir -p ~/m8lab/programming-basics && cd ~/m8lab/programming-basics
```

### Values and types

A **variable** is a name that refers to a value, created with `=`. Every value has a **data type** that decides what you can do with it. Python's basic types are:

- A **string** (`str`): text, written in quotes.
- An **integer** (`int`): a whole number.
- A **float**: a number with a decimal point.
- A **Boolean** (`bool`): `True` or `False`.
- **None**: Python's value for "nothing here," with its own type, `NoneType`.

This block creates `values.py`. `print` shows values on the screen, and `type` reports a value's type.

**Linux**

```bash
# Write every line up to PY into values.py ('PY' quoted: nothing inside is expanded): a script that shows Python's value types and what + does with numbers and text
cat > values.py <<'PY'
address = "203.0.113.45"
port = 51122
seconds = 4.5
is_failure = True
note = None

print(type(address), type(port), type(seconds), type(is_failure), type(note))
print(port + 1)
print(address + " tried port " + str(port))
print("51122" + "1")
print(int("51122") + 1)
PY
```

Run it:

**Linux**

```bash
# Run the script
python3 values.py
```

```text
<class 'str'> <class 'int'> <class 'float'> <class 'bool'> <class 'NoneType'>
51123
203.0.113.45 tried port 51122
511221
51123
```

Line by line: the first output line shows the five types. `port + 1` is arithmetic, so it gives 51123. With strings, `+` joins text, so `"51122" + "1"` gives `511221`, not a sum. That difference matters: a port number read from a log file arrives as a string, and you must convert it with `int()` before doing arithmetic. `str(port)` goes the other way.

Python refuses to guess when you mix the two:

**Linux**

```bash
# Run one line of Python (-c) that adds text to a number, to see the TypeError
python3 -c 'print("port " + 51122)'
```

```text
Traceback (most recent call last):
  File "<string>", line 1, in <module>
TypeError: can only concatenate str (not "int") to str
```

`python3 -c` runs one line of code without a file. The last line of a traceback is the one to read first: it names the error type, `TypeError`, and says what went wrong. [Working with data: CSV, JSON, regex and SQL](08-03_data-formats.md) (Lesson 8.3) covers errors and how to handle them.

### Decisions and repetition

**Control flow** is the order in which a program runs its statements, and the statements that change that order. Three of them do almost all the work:

- A **conditional** runs a block of code only if a test is true: `if`, optionally followed by `elif` ("else if") and `else`.
- A **loop** repeats a block. A `for` loop runs once for each item in a sequence. A `while` loop runs as long as a test stays true.
- A **function** is a named, reusable block of code, defined with `def`. It takes inputs (parameters) and can hand a result back with `return`; that result is its **return value**.

Python groups the lines inside an `if`, a loop or a function by indentation. Four spaces is the convention. Indentation isn't decoration in Python: it decides which lines belong to which block.

Strings come with built-in functions attached, written after a dot. `line.split()` breaks a string into a list of words wherever there's whitespace. The `in` operator asks whether one string appears inside another.

### Worked example: classifying log lines

This block creates `first_pass.py`. It defines a function that finds the address after the word `from`, then loops over four sample lines from the portal's log.

**Linux**

```bash
# Write first_pass.py: a source_of() function plus a loop that labels four sample log lines and counts the failures
cat > first_pass.py <<'PY'
def source_of(line):
    """Return the address after the word 'from', or None if there isn't one."""
    words = line.split()
    if "from" not in words:
        return None
    position = words.index("from")
    return words[position + 1]

lines = [
    "Oct 28 02:31:05 ns-portal sshd[2210]: Failed password for invalid user admin from 203.0.113.45 port 51122 ssh2",
    "Oct 28 02:40:51 ns-portal sshd[2230]: Failed password for jlee from 198.51.100.23 port 40022 ssh2",
    "Oct 28 04:00:00 ns-portal sshd[812]: Server listening on 0.0.0.0 port 22.",
    "Oct 28 08:15:44 ns-portal sshd[2312]: Accepted password for jlee from 10.20.30.70 port 50604 ssh2",
]

failures = 0
for line in lines:
    if "Failed password" in line:
        failures = failures + 1
        print("failure from", source_of(line))
    elif "Accepted" in line:
        print("success from", source_of(line))
    else:
        print("no login here; source_of gives", source_of(line))

print("total failures:", failures)
PY
```

Run it:

**Linux**

```bash
# Run it
python3 first_pass.py
```

```text
failure from 203.0.113.45
failure from 198.51.100.23
no login here; source_of gives None
success from 10.20.30.70
total failures: 2
```

Walk through it:

1. `def source_of(line):` defines the function. Nothing runs yet; Python just remembers it. The line in triple quotes is a docstring, a description for people reading the code.
2. Inside, `line.split()` turns the line into words. `not in` is the opposite of `in`, so if `"from"` isn't one of them, the function returns `None` straight away. Otherwise `words.index("from")` finds its position, counting from 0, and `words[position + 1]` picks the word one place after it, which is the address. Square brackets with a number pick one item of a list by its position; the next section covers lists.
3. `lines` holds four strings in square brackets (a list, covered in the next section).
4. The `for` loop runs its indented block four times, once per line. Each time, the `if`/`elif`/`else` picks exactly one branch.
5. The third line is a "Server listening" message with no `from` in it, so `source_of` returns `None`, and the program says so instead of crashing.
6. `failures` started at 0 and went up by one in each failure branch, so it ends at 2.

That third line is the habit to take away. Real logs contain lines your program didn't expect, and a function that returns `None` for "not found" lets the rest of the program decide what to do.

A `while` loop suits repeating "until something changes." This block creates `attempts.py`:

**Linux**

```bash
# Write attempts.py: a while loop that counts from 1 to 3
cat > attempts.py <<'PY'
attempt = 1
limit = 3
while attempt <= limit:
    print("attempt", attempt, "of", limit)
    attempt += 1
print("done; attempt is now", attempt)
PY
```

Run it:

**Linux**

```bash
# Run it
python3 attempts.py
```

```text
attempt 1 of 3
attempt 2 of 3
attempt 3 of 3
done; attempt is now 4
```

`attempt += 1` is short for `attempt = attempt + 1`. When `attempt` reaches 4, the test `attempt <= limit` is false and the loop stops. Forget that line and the test never becomes false: the loop runs forever, and you stop it with Ctrl+C, which sends the program an interrupt signal (signals are from [Processes and services](../03_Linux_fundamentals/03-04_linux-services.md) (Lesson 3.4)). Python stops and prints a short traceback; that's expected.

### Check your understanding

1. A classmate's script reads the port `"51122"` from a log line and crashes on `port + 1`. Explain to them what went wrong and how to fix it.
2. In `first_pass.py`, why does `source_of` return `None` instead of, say, the word after `on`?
3. What is the difference between a `for` loop and a `while` loop? Give a log-review task suited to each.

## Collections and algorithms

### The problem

Counting failures overall is a start, but the analyst's real question is per address: which source failed most? A program needs somewhere to keep one count per address, look an address up quickly, and sort the results. Choosing the right container for the data makes that easy, and choosing the wrong one makes it slow or wrong.

### Four collections

A collection is a value that holds other values. Python has four you'll use constantly:

- A **list** is an ordered sequence of values in square brackets, `["a", "b"]`. It keeps duplicates and order, and you reach items by position (an index starting at 0). `append` adds to the end.
- A **dictionary** (`dict`) maps keys to values in curly braces, `{"203.0.113.45": 6}`. Each key appears once; storing a value under an existing key replaces the old value. Python keeps keys in the order you inserted them.
- A **set** is an unordered collection with no duplicates, also in curly braces, `{"a", "b"}`. It answers "is this in here?" and nothing about order or position.
- A **tuple** is an ordered sequence that can't be changed after it's made, in parentheses, `("203.0.113.45", 6)`. Tuples suit fixed pairs, such as an address and its count.

An **algorithm** is a precise, step-by-step method for solving a problem: "go through the lines, add one to that address's count, then sort by count" is an algorithm. Two algorithms can give the same answer at very different speeds, and the collection you pick often decides which algorithm you get.

### Worked example: ranking the noisiest sources

The sample log `auth.log` has 12 lines from the portal: password guessing from three internet addresses, a staff member mistyping a password, and two successful logins. This block creates it in the lesson folder. This heredoc ends at `EOF` instead of `PY`: the end word is just a marker you choose, and `EOF` (end of file) is a common pick for data. The key fingerprint on the `Accepted publickey` line is made up for this lesson.

**Linux**

```bash
# Write the 12-line sample SSH log the rest of the lesson reads (data: leave it exactly as is)
cat > auth.log <<'EOF'
Oct 28 02:31:05 ns-portal sshd[2210]: Failed password for invalid user admin from 203.0.113.45 port 51122 ssh2
Oct 28 02:31:09 ns-portal sshd[2212]: Failed password for invalid user admin from 203.0.113.45 port 51130 ssh2
Oct 28 02:31:14 ns-portal sshd[2215]: Failed password for root from 203.0.113.45 port 51141 ssh2
Oct 28 02:31:18 ns-portal sshd[2217]: Failed password for invalid user oracle from 203.0.113.45 port 51150 ssh2
Oct 28 02:40:51 ns-portal sshd[2230]: Failed password for jlee from 198.51.100.23 port 40022 ssh2
Oct 28 02:41:02 ns-portal sshd[2232]: Failed password for jlee from 198.51.100.23 port 40031 ssh2
Oct 28 03:05:44 ns-portal sshd[2251]: Failed password for invalid user test from 192.0.2.77 port 60001 ssh2
Oct 28 08:02:13 ns-portal sshd[2302]: Accepted publickey for jdoe from 10.20.30.70 port 50514 ssh2: ED25519 SHA256:k3VfT0yW1lm4nqA0RkX7xZp2LdC9eHs8uJbQ5wGtYiE
Oct 28 08:15:37 ns-portal sshd[2310]: Failed password for jlee from 10.20.30.70 port 50600 ssh2
Oct 28 08:15:44 ns-portal sshd[2312]: Accepted password for jlee from 10.20.30.70 port 50604 ssh2
Oct 28 09:12:20 ns-portal sshd[2340]: Failed password for invalid user admin from 203.0.113.45 port 52200 ssh2
Oct 28 09:12:24 ns-portal sshd[2342]: Failed password for invalid user admin from 203.0.113.45 port 52210 ssh2
EOF
```

The next block creates `count.py` beside it. It reads the log with `open`, which the next section explains properly; for now, `lines` is a list with one string per log line.

**Linux**

```bash
# Write count.py: collect failed-login sources into a list, count them in a dict, dedupe with a set, rank them and flag 3 or more
cat > count.py <<'PY'
from collections import Counter

def source_of(line):
    words = line.split()
    if "from" not in words:
        return None
    return words[words.index("from") + 1]

with open("auth.log") as log:
    lines = log.readlines()

failed = []
for line in lines:
    if "Failed password" in line:
        failed.append(source_of(line))
print("list:", failed)

counts = {}
for address in failed:
    if address in counts:
        counts[address] += 1
    else:
        counts[address] = 1
print("dict:", counts)

unique = set(failed)
print("set:", unique, "->", len(unique), "addresses")

ranked = sorted(counts.items(), key=lambda pair: pair[1], reverse=True)
print("ranked:", ranked)
for address, n in ranked:
    if n >= 3:
        print(f"{address:<15} {n:>3}  FLAG")
    else:
        print(f"{address:<15} {n:>3}")

print("Counter:", Counter(failed).most_common(2))
PY
```

Run it:

**Linux**

```bash
# Run it
python3 count.py
```

```text
list: ['203.0.113.45', '203.0.113.45', '203.0.113.45', '203.0.113.45', '198.51.100.23', '198.51.100.23', '192.0.2.77', '10.20.30.70', '203.0.113.45', '203.0.113.45']
dict: {'203.0.113.45': 6, '198.51.100.23': 2, '192.0.2.77': 1, '10.20.30.70': 1}
set: {'192.0.2.77', '10.20.30.70', '203.0.113.45', '198.51.100.23'} -> 4 addresses
ranked: [('203.0.113.45', 6), ('198.51.100.23', 2), ('192.0.2.77', 1), ('10.20.30.70', 1)]
203.0.113.45      6  FLAG
198.51.100.23     2
192.0.2.77        1
10.20.30.70       1
Counter: [('203.0.113.45', 6), ('198.51.100.23', 2)]
```

The picture shows the same three steps on the sample log: pick out each address, count it, then rank the counts.

![How count.py turns log lines into a ranking. Ten Failed password lines go in. source_of picks the address after the word from on each line, giving a list of ten addresses with repeats. A dictionary keeps one count per address: 203.0.113.45 6, 198.51.100.23 2, 192.0.2.77 1, 10.20.30.70 1. sorted by count, biggest first, gives the ranked list, and any address with 3 or more failures is flagged.](assets/08-01-count-and-rank.svg)

Read it a line at a time:

1. **The list** holds all ten failure sources in log order, duplicates included. It's the raw evidence.
2. **The dictionary** holds one count per address. The loop's logic is the counting algorithm: if the address is already a key, add one; if not, start it at 1. The keys come out in the order each address first appeared.
3. **The set** drops duplicates, so `len(unique)`, which gives the number of items in a collection, answers "how many distinct sources?" in one step. Compare its order with the list's: they needn't match. Sets don't keep order, and because Python randomizes string hashing for each process, the printed order of a set of strings can change from one run to the next. Run `python3 count.py` a few times and watch the `set:` line. Never rely on a set's order in a report.
4. **`sorted`** returns a new list. `counts.items()` gives (address, count) tuples; `key=lambda pair: pair[1]` tells `sorted` to compare by the count (position 1), and `reverse=True` puts the biggest first. A `lambda` is a tiny unnamed function written in one line. `192.0.2.77` and `10.20.30.70` both have 1, and they stay in their original order because Python's sort is stable: items that compare equal keep their relative order.
5. **The report loop** unpacks each tuple into `address, n`. The `f"..."` strings are f-strings: Python fills in the values in braces, and the part after the colon sets the layout. `:<15` pads the value with spaces to 15 characters, lined up on the left, and `:>3` pads the count to 3 characters, lined up on the right. That's why the counts form a neat column. Any source with 3 or more failures gets a FLAG.
6. **`Counter`**, from Python's standard library, does the whole counting job in one line. `most_common(2)` gives the top two. Writing the counting loop yourself once is how you understand what `Counter` does for you. The first line of `count.py`, `from collections import Counter`, is what makes `Counter` available; the next section explains imports.

Note what the counts don't say yet. `10.20.30.70` is Northstar's own workstation, and its single failure was followed by a successful login: that looks like a typo, not an attack. Counting finds the candidates. A person still reads the evidence, as you learned in [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5).

### Why the choice of collection matters

To answer `address in counts` or `x in some_set`, Python jumps almost straight to the right place. To answer `x in some_list`, it checks the items one at a time from the start until it finds a match or runs out. Python's documentation states this as time complexity: membership is O(n) for a list, meaning the work grows with the number of items n, and O(1) on average for a set, meaning roughly constant work however big the set gets. That's the "average" case; the docs note the worst case for a set is also O(n), though that's rare.

You can measure it. This block creates `membership.py`, which builds 100,000 made-up addresses and looks for one that isn't there, 1,000 times, using Python's `timeit` module, which returns the total time in seconds:

**Linux**

```bash
# Write membership.py: time 1,000 "is it in there?" lookups in a 100,000-item list against the same items in a set
cat > membership.py <<'PY'
import timeit

# 100,000 made-up addresses in 10.0.0.0/8, then one we know is not there.
addresses = [f"10.{i // 65536}.{(i // 256) % 256}.{i % 256}" for i in range(100_000)]
as_list = addresses
as_set = set(addresses)
missing = "203.0.113.45"

print("in list:", missing in as_list, " in set:", missing in as_set)
list_time = timeit.timeit(lambda: missing in as_list, number=1000)
set_time = timeit.timeit(lambda: missing in as_set, number=1000)
print(f"1,000 lookups in the list: {list_time:.4f} seconds")
print(f"1,000 lookups in the set:  {set_time:.6f} seconds")
print(f"the set was about {list_time / set_time:,.0f} times faster")
PY
```

A few pieces in this file are new:

- A line starting with `#` is a comment: a note for people, which Python ignores.
- `range(100_000)` produces the whole numbers 0, 1, 2 and so on up to 99,999. The underscore in `100_000` only makes the number easier to read.
- `[f"..." for i in range(100_000)]` is a list comprehension, a one-line way to build a list. It works out the f-string once for each `i` and collects the results in a list.
- `//` divides and throws away the remainder, and `%` gives just the remainder. Together they turn each number into an address: for `i` = 300 you get `10.0.1.44`.
- `lambda: missing in as_list` is a function with no parameters. `timeit.timeit` calls it `number=1000` times.
- Inside the braces of the last three f-strings, `:.4f` shows 4 decimal places, `:.6f` shows 6, and `:,.0f` shows no decimals, with commas between the thousands.

Run it. It takes a second or two:

**Linux**

```bash
# Run it (timings differ on every machine)
python3 membership.py
```

```text
in list: False  in set: False
1,000 lookups in the list: 0.9516 seconds
1,000 lookups in the set:  0.000032 seconds
the set was about 30,062 times faster
```

These timings are from one run on the machine used to test this lesson. Yours will differ, and the ratio will move around between runs, but the list will always lose badly. Both containers gave the same answer, `False`. Only the cost differed: each list lookup compared the address against 100,000 strings. At the rates measured here, each list lookup took about 0.95 milliseconds (0.9516 seconds for 1,000) and each set lookup about 32 nanoseconds. A blocklist check that runs once per line on a million-line log would take about 16 minutes with this list and about three hundredths of a second with this set. If you only need "is it in there?", use a set.

### Check your understanding

4. You need to store, for each user name, the number of failed logins. Which collection do you use, and why not a list?
5. A report prints the set of distinct source addresses, and a colleague complains the order changes between runs. What's going on, and how do you make the order stable?
6. A classmate wonders which of two addresses tied at 4 failures will come first after `sorted(..., key=lambda pair: pair[1], reverse=True)`. Explain how Python decides.

## Modules, classes and files

### The problem

`first_pass.py` and `count.py` both contain their own copy of `source_of`. Fix a bug in one and the other keeps it. Programs also need to read real log files and save results, without leaving files half-written. Python's answers are modules for sharing code, classes for keeping related data together, and `with open` for files.

### Modules and imports

A **Python module** is a file of Python code; its name is the file name without `.py`. An **import** statement (`import authlog`) loads a module so you can use what it defines, written as `authlog.parse_line`. `from collections import Counter` imports one name from a module. `collections`, `timeit` and hundreds more come with Python in its standard library.

When you import a name, Python searches a list of folders, and the folder holding your script comes first, ahead of the standard library. That's convenient, and it's a security problem with the same shape as PATH hijacking from [The kernel boundary](../02_How_computers_work/02-04_kernel-and-syscalls.md) (Lesson 2.4). **Module shadowing** is when a file in a searched folder has the same name as a real module and gets loaded instead.

To see it, this block makes a `shadow` folder holding a planted `json.py` and an innocent `tool.py` that starts with `import json`. Both are two lines long:

**Linux**

```bash
# Make a folder for the import-shadowing demo
mkdir -p shadow
# Write a fake json.py that only prints a message (it has the same name as the standard library module)
cat > shadow/json.py <<'PY'
print("this is ./json.py, not the standard library")
PY
# Write tool.py, which imports json and prints a line
cat > shadow/tool.py <<'PY'
import json
print("tool.py is running")
PY
```

Now run `tool.py` normally, then in isolated mode:

**Linux**

```bash
# Run tool.py normally: Python looks in the script's own folder first, so the fake json.py loads
python3 shadow/tool.py
# Print a separator
echo "---"
# Run it in isolated mode (-I): the script's folder is not searched, so the real json loads
python3 -I shadow/tool.py
```

```text
this is ./json.py, not the standard library
tool.py is running
---
tool.py is running
```

The planted file ran, with your permissions, just because `tool.py` sat next to it. `python3 -I` runs in isolated mode, which leaves the script's folder out of the search path, so the real `json` loaded. It also ignores environment variables whose names start with `PYTHON`, such as `PYTHONPATH`, and packages installed only for your user. (Python 3.11 added `-P`, which drops only the script's folder.) Two habits follow: never name your own files after real modules (`json.py`, `random.py`, `csv.py`), and be careful running Python scripts from folders other people can write to.

### Classes

A **class** bundles data and the functions that work on it into a new type of your own. Each value made from a class is an **instance**. When you create one, Python automatically runs the class's `__init__` function to set it up. A function defined inside a class is called a method, and you call it on an instance with a dot, as in `event.describe()`. You've already used methods: `line.split()` is a method of the `str` type. Methods take the instance as their first parameter, called `self` by convention, and reach its data as `self.user`, `self.source` and so on. You create an instance by calling the class like a function, as in `LoginEvent("admin", "203.0.113.45", False)`, and Python hands those values to `__init__` after `self`.

For the portal log, a `LoginEvent` class keeps the user, source and result of one attempt together, so no part of the program has to remember which word was where.

### Files

`open("auth.log")` returns a file object you can loop over line by line. Wrap it in `with`: a **`with` block** closes the file automatically when the block ends, even if an error happens inside it. Python's documentation calls this good practice, and warns that writes made without `with` or `close()` might not all reach the disk.

The second argument to `open` is the mode. `"r"` (the default) reads. `"w"` writes, and erases any existing file of that name first. `"a"` appends to the end. Opening your evidence file with `"w"` by mistake destroys it, so think about the mode every time.

### Worked example: a reusable log module

This block creates `authlog.py` in the lesson folder:

**Linux**

```bash
# Write the module authlog.py: a LoginEvent class and parse_line(), which turns one log line into an event or None
cat > authlog.py <<'PY'
"""Helpers for reading the portal's SSH authentication log."""


class LoginEvent:
    """One SSH login attempt taken from a log line."""

    def __init__(self, user, source, succeeded):
        self.user = user
        self.source = source
        self.succeeded = succeeded

    def describe(self):
        result = "accepted" if self.succeeded else "failed"
        return f"{result} login for {self.user} from {self.source}"


def parse_line(line):
    """Turn one log line into a LoginEvent, or return None if it isn't a login."""
    words = line.split()
    if "from" not in words or "for" not in words:
        return None
    if "Failed" in words:
        succeeded = False
    elif "Accepted" in words:
        succeeded = True
    else:
        return None
    user = words[words.index("for") + 1]
    if user == "invalid":                 # "for invalid user admin from ..."
        user = words[words.index("user") + 1]
    source = words[words.index("from") + 1]
    return LoginEvent(user, source, succeeded)
PY
```

This one creates `report.py` beside it, which imports the module, reads the log and writes a summary file:

**Linux**

```bash
# Write report.py: import authlog, parse every log line, print two events, and write failed logins per user to failed-users.txt
cat > report.py <<'PY'
import authlog

events = []
with open("auth.log") as log:
    for line in log:
        event = authlog.parse_line(line)
        if event is not None:
            events.append(event)

print(len(events), "login events")
print(events[0].describe())
print(events[7].describe())

failed_users = {}
for event in events:
    if not event.succeeded:
        failed_users[event.user] = failed_users.get(event.user, 0) + 1

with open("failed-users.txt", "w") as out:
    for user in sorted(failed_users):
        out.write(f"{user}\t{failed_users[user]}\n")
print("wrote failed-users.txt")
PY
```

Run the report and show the file it wrote:

**Linux**

```bash
# Run the report
python3 report.py
# Show the file it wrote (user, tab, count)
cat failed-users.txt
```

```text
12 login events
failed login for admin from 203.0.113.45
accepted login for jdoe from 10.20.30.70
wrote failed-users.txt
admin	4
jlee	3
oracle	1
root	1
test	1
```

What happened:

1. `import authlog` found `authlog.py` in the same folder. Python also created a `__pycache__` folder there, holding a compiled copy to load faster next time; it's safe to ignore.
2. The `with` block read the log one line at a time. `parse_line` turned each login line into a `LoginEvent` instance and returned `None` for anything else; all 12 lines were logins. `event is not None` is the test for "`parse_line` found something": `is` checks whether a value is `None` itself. In `parse_line`, `or` makes a test true when either side is true, so a line missing `from` or missing `for` is rejected.
3. `events[0]` is the first instance and `events[7]` the eighth (indexes start at 0). Calling `describe()` on each used that instance's own data. Inside `describe`, `"accepted" if self.succeeded else "failed"` is a one-line choice: it gives `"accepted"` when `self.succeeded` is `True` and `"failed"` otherwise.
4. Anything after `#` on a line is a comment for humans, like the one explaining the `invalid user` case. When the account doesn't exist, sshd writes `for invalid user admin`, so the user name is the word after `user`, not after `for`.
5. `failed_users.get(event.user, 0)` returns the current count, or 0 if the user isn't a key yet: a shorter form of the counting loop from the last section. `not event.succeeded` flips `True` and `False`, so only failures are counted.
6. The second `with` block opened `failed-users.txt` with `"w"`, wrote one tab-separated line per user in alphabetical order, and closed it. `sorted(failed_users)` sorts the dictionary's keys, the user names. In the f-string, `\t` is a tab and `\n` ends the line: `write` adds only what you give it, so without `\n` every user would land on one line.

The summary shows something the address count hid: `admin`, `oracle`, `root` and `test` are the classic guessed names, while `jlee`'s three failures came from two places. Splitting the parsing into a module means the next script you write, and the Mission at the end of this module, can reuse `parse_line` instead of copying it.

This parser trusts the log's format. A line with `from` as its last word would make it reach past the end of the list, and Python would stop with an `IndexError`, its error for a position that doesn't exist. `source_of` in `first_pass.py` and `count.py` has the same weakness. [Working with data: CSV, JSON, regex and SQL](08-03_data-formats.md) (Lesson 8.3) covers errors, regular expressions and structured formats, which is how real tools parse logs safely.

### Check your understanding

7. A colleague named a script `csv.py`, and now another script in that folder that does `import csv` behaves strangely. Explain what happened and the fix.
8. A classmate opens files with plain `open(...)` and closes them by hand. Explain what `with open(...)` would give them.
9. Explain to a classmate what `self` means inside `describe` when the code calls `events[0].describe()`.

## Common mistakes

**Forgetting that numbers from a file are text.** Everything read from a log is a string, so `"51122" + "1"` gives `511221` and `"9" > "10"` is true, because strings compare character by character. Convert with `int()` before doing arithmetic or comparing sizes. `int()` only accepts text that is a whole number: `int("port")` stops with a `ValueError`, so convert only the piece you know is a number.

**Getting indentation wrong.** A line indented one level less than you meant runs once, after the loop, instead of on every pass. If a count is suspiciously small (often exactly 1), check which block each line belongs to.

**Using a list for lookups.** Checking a blocklist with `x in some_list` works on 50 test lines and crawls on a real log. If you only ask "is it in there?", use a set; if you need a value per key, use a dictionary.

**Relying on a set's order.** Sets have no order, and the printed order can change between runs. Before reporting, turn the set into a sorted list with `sorted(unique)`.

**Opening the wrong file with `"w"`.** `"w"` erases the file before writing. Read evidence with `"r"` (the default), write results to a new file name, and keep the original log untouched.

## Try it

Count only the guessing of accounts that don't exist, which is the clearest sign of an automated guesser, then turn the result into a blocklist. You work in a new folder, `~/m8lab/programming-basics/tryit`, with copies of `auth.log` and `authlog.py`, so your changes don't touch the originals. Do the parts in order, in one terminal. Nothing here needs sudo or an install, and the lab guest behaves the same as WSL2 because both run Ubuntu 24.04 with Python 3.12.3. Answers are under "Check your answers".

**Part 1: Set up a copy to work on**

Purpose: get your own copies of the log and the module, so a mistake can't damage the lesson's files.

Do: make the folder, move into it, copy the two files, then list the folder and count the log's lines. `..` means the folder above (the lesson folder), the `.` at the end of `cp` means "here", and `wc -l` counts lines.

**Linux**

```bash
# Make the Try it folder and move into it
mkdir -p ~/m8lab/programming-basics/tryit && cd ~/m8lab/programming-basics/tryit
# Copy the log and the module into this folder (. = here)
cp ../auth.log ../authlog.py .
# List what is here
ls
# Count the log's lines
wc -l auth.log
```

```text
auth.log
authlog.py
12 auth.log
```

Expected: `ls` lists `auth.log` and `authlog.py`, and `wc -l` reports 12 lines for `auth.log`.

If it differs: if `cp` says "No such file or directory", the lesson folder is missing a file. Go back to the worked examples, run the blocks that create `auth.log` and `authlog.py`, and repeat this part. If `wc -l` reports more than 12, you changed the lesson's log earlier; recreate it with its block and copy it again.

**Part 2: Teach the module about invalid users**

Purpose: practice changing a class and a function in a module. `LoginEvent` gains a fourth piece of data, `invalid`: `True` when the line says `invalid user`, `False` otherwise.

Do: this block replaces the `tryit` copy of `authlog.py` (the `>` in `cat >` overwrites the file, like mode `"w"`). Compare it with the lesson's version: `__init__` takes and stores `invalid`, and `parse_line` sets it before it replaces `user`, because once `user` holds `admin` the word `invalid` is gone.

**Linux**

```bash
# Rewrite authlog.py with a new invalid field: True when the line says "invalid user"
cat > authlog.py <<'PY'
"""Helpers for reading the portal's SSH authentication log."""


class LoginEvent:
    """One SSH login attempt taken from a log line."""

    def __init__(self, user, source, succeeded, invalid):
        self.user = user
        self.source = source
        self.succeeded = succeeded
        self.invalid = invalid

    def describe(self):
        result = "accepted" if self.succeeded else "failed"
        return f"{result} login for {self.user} from {self.source}"


def parse_line(line):
    """Turn one log line into a LoginEvent, or return None if it isn't a login."""
    words = line.split()
    if "from" not in words or "for" not in words:
        return None
    if "Failed" in words:
        succeeded = False
    elif "Accepted" in words:
        succeeded = True
    else:
        return None
    user = words[words.index("for") + 1]
    invalid = False
    if user == "invalid":                 # "for invalid user admin from ..."
        invalid = True
        user = words[words.index("user") + 1]
    source = words[words.index("from") + 1]
    return LoginEvent(user, source, succeeded, invalid)
PY
```

Then check it on the log's first line (an invalid user) and third line (`root`, which exists):

**Linux**

```bash
# Write check_invalid.py: parse log lines 1 and 3 and print user and invalid for each
cat > check_invalid.py <<'PY'
import authlog

with open("auth.log") as log:
    lines = log.readlines()

for line in [lines[0], lines[2]]:
    event = authlog.parse_line(line)
    print(event.user, event.invalid)
PY
# Run it
python3 check_invalid.py
```

```text
admin True
root False
```

Expected: two lines, `admin` with `True` and `root` with `False`.

If it differs: an `AttributeError` saying the object has no attribute `invalid` means the old `authlog.py` is still there; run the first block of this part again. A `TypeError` saying `__init__()` is missing an argument means `__init__` has the new parameter but the last line of `parse_line` doesn't pass `invalid`. If both lines say `False`, `invalid = True` is missing from inside the `if`.

**Part 3: Count the guessers**

Purpose: practice importing your module, reading a file in a `with` block, counting with a dictionary, ranking with `sorted` and writing a results file.

Do: create `guessers.py`, run it, then show the file it wrote.

**Linux**

```bash
# Write guessers.py: count invalid-user attempts per source, print them biggest first, and write the sources to guessers.txt
cat > guessers.py <<'PY'
import authlog

counts = {}
with open("auth.log") as log:
    for line in log:
        event = authlog.parse_line(line)
        if event is not None and event.invalid:
            counts[event.source] = counts.get(event.source, 0) + 1

for source, n in sorted(counts.items(), key=lambda pair: pair[1], reverse=True):
    print(source, n)

with open("guessers.txt", "w") as out:
    for source in sorted(counts):
        out.write(source + "\n")
PY
# Run it
python3 guessers.py
# Show the list it wrote
cat guessers.txt
```

```text
203.0.113.45 5
192.0.2.77 1
192.0.2.77
203.0.113.45
```

Expected: `guessers.py` prints two addresses, `203.0.113.45` first, and `guessers.txt` holds the same two addresses, sorted, one per line. Before you look at the answer, work out from `auth.log` what count `203.0.113.45` should have, and why it isn't 6.

If it differs: `ModuleNotFoundError: No module named 'authlog'` or `FileNotFoundError` means you're not in the `tryit` folder; run `cd ~/m8lab/programming-basics/tryit` and try again. If `203.0.113.45` shows 6, your test is counting every failure, not only invalid users.

**Part 4: Add a new guesser to the log**

Purpose: check that the program handles new evidence without changes, and practice appending to a file without erasing it.

Do: `echo` prints the line, and `>>` appends it to the end of `auth.log`: the shell's version of mode `"a"`. A single `>` would erase the log first. Run the block once only.

**Linux**

```bash
# Append (>>) one more invalid-user line to the log
echo 'Oct 28 10:00:00 ns-portal sshd[2400]: Failed password for invalid user guest from 198.51.100.99 port 1234 ssh2' >> auth.log
# Count the lines again (one more)
wc -l auth.log
# Rerun the script on the longer log
python3 guessers.py
# Show the updated list
cat guessers.txt
```

```text
13 auth.log
203.0.113.45 5
192.0.2.77 1
198.51.100.99 1
192.0.2.77
198.51.100.99
203.0.113.45
```

Expected: the log now has 13 lines, `guessers.py` prints three addresses with `198.51.100.99` last, and `guessers.txt` holds all three, sorted.

If it differs: 14 lines, or `198.51.100.99` with 2, means you appended the line twice. Copy a fresh log with `cp ../auth.log .`, then run this part's block once. If the new address is missing, check the line has a single quote at each end.

**Part 5: Text versus numbers**

Purpose: practice a `while` loop, an `if`, a function that returns a value, and converting strings to numbers.

Do: `biggest` walks through a list with a `while` loop, keeping the largest item it has seen. The script runs it on three ports as text, then on the same ports converted with `int()`. The second command shows what `int()` does with text that isn't a number.

**Linux**

```bash
# Write ports.py: find the biggest item in a list of texts and in the same list turned into numbers
cat > ports.py <<'PY'
def biggest(values):
    """Return the largest item in a list."""
    best = values[0]
    i = 1
    while i < len(values):
        if values[i] > best:
            best = values[i]
        i += 1
    return best

texts = ["51122", "9999", "40022"]
numbers = []
for text in texts:
    numbers.append(int(text))

print("biggest as text:  ", biggest(texts))
print("biggest as number:", biggest(numbers))
print(type(texts[0]), type(numbers[0]))
PY
# Run it: text compares character by character, numbers by value
python3 ports.py
# Try to turn the word "port" into a number, to see the ValueError
python3 -c 'print(int("port"))'
```

```text
biggest as text:   9999
biggest as number: 51122
<class 'str'> <class 'int'>
Traceback (most recent call last):
  File "<string>", line 1, in <module>
ValueError: invalid literal for int() with base 10: 'port'
```

Expected: the text version picks `9999` and the number version picks `51122`, the types are `str` and `int`, and the last command stops with a traceback whose last line names a `ValueError`. Explain the difference before you check the answer.

If it differs: if the script never finishes, the `i += 1` line is missing or not indented under the `while`; press Ctrl+C and fix it. If both lines say `51122`, you passed `numbers` both times.

**Part 6: A blocklist as a set**

Purpose: practice choosing a collection. A blocklist only ever answers "is this address in here?", which is what a set is for.

Do: `set()` makes an empty set (empty braces `{}` would make a dictionary), and `.add()` puts one item in it. Each line read from a file ends with an invisible newline, and `.strip()` removes it, along with any spaces at either end. Create `blocklist.py`, which loads `guessers.txt` into a set and counts the log lines whose source is in it.

**Linux**

```bash
# Write blocklist.py: load guessers.txt into a set, then count log lines from those sources
cat > blocklist.py <<'PY'
import authlog

blocked = set()
with open("guessers.txt") as listed:
    for line in listed:
        blocked.add(line.strip())
print("blocked:", sorted(blocked))

hits = 0
with open("auth.log") as log:
    for line in log:
        event = authlog.parse_line(line)
        if event is not None and event.source in blocked:
            hits += 1
print("log lines from blocked sources:", hits)
PY
# Run it
python3 blocklist.py
```

```text
blocked: ['192.0.2.77', '198.51.100.99', '203.0.113.45']
log lines from blocked sources: 8
```

Expected: `blocked:` shows the three addresses from Part 4 in sorted order, then a count of log lines. Work out from `auth.log` what that count should be before you check it.

If it differs: two addresses means `guessers.py` wasn't run again after Part 4. A count of 0 usually means `.strip()` is missing, so each set item still ends with a newline and never matches an address.

You're done when Part 3 prints two addresses, Part 4 prints three and `guessers.txt` matches, Part 5 shows the text and number answers differ, and Part 6 gives the count you predicted.

**Part 7: Write it from blank**

Purpose: write two functions with nothing to copy from, and let a test file tell you whether they are right. Every earlier part changed code that was given to you; this one starts empty.

Do: The rules for every write-it-from-blank part in this module are the same. Start from an empty file and type the code yourself. You may look at this lesson's worked examples and at Python's own documentation; don't paste from either, and don't ask an AI assistant to write it, because the point is to find out what you can produce alone. Run the test file early and often: its cases are the specification, and its first run should fail.

Write a module, `guesses.py`, with two functions.

- `count_failures(lines)` takes a list of log lines (strings) and returns a dictionary that maps each user name to the number of `Failed password for` lines naming that user. On a line that says `Failed password for invalid user admin from ...` the user is `admin`. Every other line is ignored. It must not change the list it was given.
- `top_user(counts)` takes such a dictionary and returns the user name with the highest count. If two users tie, it returns the one that comes first alphabetically. For an empty dictionary it returns `None`.

You need only what this lesson taught: a `for` loop, `if` and `else`, `in`, `.split()`, picking an item out of a list by its position, a dictionary with `.get()`, and `sorted()`.

Work in `~/m8lab/programming-basics/tryit`. Save the test file below as `check_guesses.py` there, exactly as printed. Read its cases before you write anything.

```python
#!/usr/bin/env python3
"""check_guesses.py: tests for guesses.py (Lesson 8.1, Try it Part 7).
Run it from the folder that holds guesses.py:  python3 check_guesses.py
You don't need to understand every line here yet. Read the cases: they are the specification."""
import sys

try:
    import guesses
except ImportError:
    sys.exit("FAIL  there is no guesses.py in this folder yet")

LINES = [
    "Oct 28 02:31:05 ns-portal sshd[2210]: Failed password for invalid user admin from 203.0.113.45 port 51122 ssh2",
    "Oct 28 02:31:09 ns-portal sshd[2212]: Failed password for invalid user admin from 203.0.113.45 port 51130 ssh2",
    "Oct 28 02:31:14 ns-portal sshd[2215]: Failed password for root from 203.0.113.45 port 51141 ssh2",
    "Oct 28 08:02:44 ns-portal sshd[2301]: Failed password for jdoe from 10.20.30.70 port 50510 ssh2",
    "Oct 28 08:02:51 ns-portal sshd[2301]: Accepted password for jdoe from 10.20.30.70 port 50514 ssh2",
    "Oct 28 09:11:13 ns-portal sshd[2410]: Failed password for invalid user test from 198.51.100.23 port 41000 ssh2",
    "Oct 28 10:17:01 ns-portal CRON[2501]: session opened for user root",
    "",
]
failed = 0


def check(name, got, want):
    global failed
    if got == want:
        print("PASS  " + name)
    else:
        failed += 1
        print("FAIL  %s: got %r, wanted %r" % (name, got, want))


before = list(LINES)
check("counts each user's failed passwords", guesses.count_failures(LINES),
      {"admin": 2, "root": 1, "jdoe": 1, "test": 1})
check("does not change the list it was given", LINES, before)
check("an empty log gives an empty dictionary", guesses.count_failures([]), {})
check("lines without a failure are ignored", guesses.count_failures(LINES[4:5] + LINES[6:]), {})
check("top_user picks the highest count", guesses.top_user({"admin": 2, "root": 1}), "admin")
check("top_user breaks a tie by alphabetical order", guesses.top_user({"root": 3, "admin": 3, "test": 1}), "admin")
check("top_user of nothing is None", guesses.top_user({}), None)
print("%d of 7 passed" % (7 - failed))
sys.exit(1 if failed else 0)
```

Run it once before you have written a line, then write `guesses.py` and run it until everything passes:

**Linux**

```bash
# Go to the Try it folder
cd ~/m8lab/programming-basics/tryit
# Run the lesson's checker against your guesses.py
python3 check_guesses.py
```

Expected: the first run ends with `FAIL  there is no guesses.py in this folder yet`. When your code is right, the last line is `7 of 7 passed`. Note how many runs it took you and which case held out longest; that case is what to practice.

If it differs: A `FAIL` line prints what your function returned and what the test wanted; fix one case at a time, from the top. If Python reports `AttributeError: module 'guesses' has no attribute ...`, a function name is misspelled. If the count for `admin` is 0, you are splitting on the wrong text: print one line's pieces and look.

**Part 8: Try the official tutorial's sets and dictionaries (optional, online)**

Purpose: the official Python tutorial is free, kept current by the people who write Python, and short enough to read section by section. Its sets and dictionaries examples are the same tools Parts 3 and 6 used to count guessers and block addresses.

**Before you do it:** a browser and `python3` in your WSL2 Ubuntu terminal. Nothing to install and no account. The tutorial was at Python 3.15 on December 14, 2026; the examples this part uses work the same on the Python 3.12 that Ubuntu 24.04 ships.

Do:

1. Open `https://docs.python.org/3/tutorial/` and go to section 5, Data Structures.
2. Start `python3` and type the `basket` example from 5.4 Sets: build the set, print it, and test `'orange' in basket`. Then type the `a = set('abracadabra')` and `b = set('alacazam')` lines and try `a - b`, `a | b` and `a & b`.
3. Type the `tel` example from 5.5 Dictionaries, including `tel['irv']` (the line that fails) and `print(tel.get('irv'))`.
4. Leave Python with `exit()`. Write one sentence on which of these operations Part 6's blocklist used, and one on why Part 3's counter must not use `counts[event.source]` alone for a source it hasn't seen.

Expected: `print(basket)` shows four fruits with the duplicates gone; `'orange' in basket` prints `True`; `tel['irv']` stops with `KeyError: 'irv'`, and `tel.get('irv')` prints `None`.

If it differs: the fruits and letters may print in another order than the tutorial's: sets have no order, and the tutorial says so. Skip any example the page marks as new in a later Python version than yours: `python3 --version` tells you which you have.

## Summary

- Every value has a data type. Text from a file is a string until you convert it, and `+` joins strings but adds numbers.
- `if`/`elif`/`else` choose, `for` repeats over a sequence, `while` repeats until a test fails, and functions package reusable steps with a return value. Indentation decides what belongs to what.
- Lists keep order and duplicates, dictionaries map keys to values, sets hold unique items with no order, and tuples are fixed sequences.
- Counting with a dictionary and ranking with `sorted` is the core algorithm of log review. `Counter` does the same job in one line.
- Set and dictionary lookups take roughly constant time, while list lookups grow with the list. Measured here, a set was thousands of times faster.
- Modules let you reuse code with `import`. The script's own folder is searched first, so a planted file can shadow a real module; `python3 -I` avoids that.
- Classes bundle related data, and `with open` reads and writes files safely. `"w"` erases the file first.

### Key terms

- **Python:** A general-purpose programming language, widely used for security automation.
- **Python interpreter:** The program, `python3`, that reads Python code and carries it out.
- **Variable:** A name that refers to a value, created with `=`.
- **Data type:** The kind of a value, which decides what you can do with it, such as `str` or `int`.
- **String:** A text value, written in quotes.
- **Integer:** A whole-number value.
- **Float:** A number value with a decimal point.
- **Boolean:** A value that is either `True` or `False`.
- **None:** Python's value meaning "nothing here."
- **Control flow:** The order in which a program runs its statements, and the statements that change it.
- **Conditional:** A statement (`if`, `elif`, `else`) that runs code only when a test is true.
- **Loop:** A statement (`for` or `while`) that repeats a block of code.
- **Function:** A named, reusable block of code that takes inputs and can return a result.
- **Return value:** The result a function hands back with `return`.
- **List:** An ordered, changeable sequence of values that allows duplicates.
- **Dictionary:** A collection that maps unique keys to values.
- **Set:** An unordered collection of unique values, built for fast membership tests.
- **Tuple:** An ordered sequence that can't be changed after it's created.
- **Algorithm:** A precise, step-by-step method for solving a problem.
- **Python module:** A file of Python code whose name, without `.py`, is the module's name.
- **Import:** A statement that loads a module so a program can use what it defines.
- **Module shadowing:** A file with a real module's name, in a folder Python searches first, being loaded instead of the real module.
- **Class:** A definition that bundles data and the functions that work on it into a new type.
- **Instance:** One value created from a class.
- **`with` block:** A block that closes a file automatically when it ends, even after an error.

## Check your answers

1. **Python raises a `TypeError`.** `"51122"` is a string, and Python won't add a string and an integer. Convert first: `int(port) + 1` gives 51123.
2. **Because it only knows how to find an address after `from`.** A line without `from` isn't a login line, and guessing would return a wrong value, such as `0.0.0.0`, that looks like an address. Returning `None` says "not found" honestly and lets the caller decide.
3. **A `for` loop runs once per item in a sequence; a `while` loop runs until its test is false.** Going through every line of a log suits `for`. Retrying something until it works or until a limit, such as checking for a file up to three times, suits `while`.
4. **A dictionary keyed by user name.** It holds exactly one count per user and finds that user's count directly. A list would need a search for the user every time and has no natural place to keep the count beside the name.
5. **Sets have no order, so the printed order isn't guaranteed and can change between runs.** Print `sorted(unique)` instead, which gives the same alphabetical order every time.
6. **The one that appeared first in the input.** Python's sort is stable, so items that compare equal keep their original relative order, and `reverse=True` keeps that stability.
7. **Module shadowing.** The script's folder is searched before the standard library, so `import csv` loaded the colleague's `csv.py` instead of the real module. Rename the file. The compiled copy in `__pycache__` is ignored once its `.py` file is gone, so deleting it is only tidying.
8. **`with` closes the file automatically when the block ends, even if an error occurs.** Without it you must remember `close()`, and writes might not all reach the disk.
9. **The instance the method was called on.** For `events[0].describe()`, `self` is `events[0]`, so `self.user` is `admin`.

**Try it answers.**

Part 1. `ls` shows the two copied files, and `wc -l` counts 12 lines, the same 12 as the lesson's log.

Part 2. `check_invalid.py` prints `admin True` for the first line and `root False` for the third. `root` exists on the server, so sshd didn't write `invalid user` for it. The order of the changes in `parse_line` matters: `invalid` is set while `user` still holds the word `invalid`, before it's replaced by the real name.

Part 3 and Part 4. The `guessers.py` from Part 3 is one working solution:

```python
import authlog

counts = {}
with open("auth.log") as log:
    for line in log:
        event = authlog.parse_line(line)
        if event is not None and event.invalid:
            counts[event.source] = counts.get(event.source, 0) + 1

for source, n in sorted(counts.items(), key=lambda pair: pair[1], reverse=True):
    print(source, n)

with open("guessers.txt", "w") as out:
    for source in sorted(counts):
        out.write(source + "\n")
```

Real output of `python3 guessers.py` before the new line (Part 3) and after it (Part 4):

```text
203.0.113.45 5
192.0.2.77 1
```

```text
203.0.113.45 5
192.0.2.77 1
198.51.100.99 1
```

`guessers.txt` held `192.0.2.77` and `203.0.113.45` in Part 3, and adds `198.51.100.99` (sorted between them) in Part 4, when the log grows to 13 lines. `203.0.113.45` has 5, not 6: one of its six failures was for `root`, which exists. If you got 6, your test is catching every failure, not just invalid users. `198.51.100.99` prints after `192.0.2.77` because the sort is stable and it appeared later.

Part 5. As text, `"9999"` beats `"51122"` because strings compare character by character and `9` comes after `5`; the length doesn't matter. As numbers, 51122 is bigger. That's the "9" and "10" mistake from Common mistakes. `int("port")` fails with a `ValueError` because `port` isn't a whole number, so convert only the piece of the line you know is a number.

Part 6. `blocked:` lists `192.0.2.77`, `198.51.100.99` and `203.0.113.45`, and the count is 8: six lines from `203.0.113.45` (including the `root` failure, because the blocklist matches the address, not the user), one from `192.0.2.77` and the new line from `198.51.100.99`. A set is the right choice because the only question is "is it in there?", and a set answers that in roughly constant time however long the blocklist grows.

Part 7. All seven cases pass. One working answer is below; yours may differ and still be right if the tests pass. Compare the two for what each makes easy to read. The tie-break in `top_user` works because the loop visits names in alphabetical order and only replaces the best so far on a strictly higher count.

```python
"""guesses.py: count failed SSH passwords per user name."""


def count_failures(lines):
    counts = {}
    for line in lines:
        if "Failed password for " in line:
            words = line.split("Failed password for ")[1].split(" ")
            if words[0] == "invalid":
                user = words[2]
            else:
                user = words[0]
            counts[user] = counts.get(user, 0) + 1
    return counts


def top_user(counts):
    best = None
    best_count = 0
    for user in sorted(counts):
        if counts[user] > best_count:
            best = user
            best_count = counts[user]
    return best
```

**Part 8.** Part 6's blocklist used membership (`in`), the operation sets are fastest at; `a - b` is the same idea as "addresses that guessed but aren't already blocked". Part 3's counter must handle a source it hasn't seen because `counts[event.source]` on a missing key raises `KeyError`, exactly like `tel['irv']`: use `counts.get(event.source, 0) + 1` or check `in` first.

## Sources and further reading

- MITRE ATT&CK, [Brute Force: Password Guessing (T1110.001)](https://attack.mitre.org/techniques/T1110/001/): "repetitive or iterative mechanism," SSH as a targeted service, the 300-attempts-per-hour example and the SSH detection text "repeated failed SSH login attempts followed by a possible success from the same remote host" (ATT&CK v20.1, detection strategy DET0551, analytic AN1522).
- Python documentation, [Built-in Types](https://docs.python.org/3/library/stdtypes.html): stable sorting (`list.sort()` "is guaranteed to be stable").
- Python documentation, [Sorting Techniques](https://docs.python.org/3/howto/sorting.html): "The reverse parameter still maintains sort stability (so that records with equal keys retain the original order)."
- Python Tutorial, [Data Structures](https://docs.python.org/3/tutorial/datastructures.html): sets as unordered collections with no duplicates, unique dictionary keys, insertion order, immutable tuples.
- Python documentation, [Time complexity of operations on built-in types](https://docs.python.org/3/builtins/time-complexity.html): O(n) list membership, and O(1) set membership as an average case with O(n) as the worst case, in CPython. (This page replaced the Python wiki's TimeComplexity page.)
- Python documentation, [timeit](https://docs.python.org/3/library/timeit.html) and [collections.Counter](https://docs.python.org/3/library/collections.html#collections.Counter), including `most_common` tie order.
- Python Tutorial, [Modules](https://docs.python.org/3/tutorial/modules.html) (definition and the search path, script folder first), [Classes](https://docs.python.org/3/tutorial/classes.html) (`__init__` and `self`) and [Input and Output](https://docs.python.org/3/tutorial/inputoutput.html) (`with`, file modes).
- Python documentation, [Command line and environment](https://docs.python.org/3/using/cmdline.html): the `-I` isolated mode, and `PYTHONHASHSEED` (string hashing is randomized by default).
- Ubuntu Packages, [python3 in noble (24.04)](https://packages.ubuntu.com/noble/python3): version 3.12.3, as of 2026-10-30.
- Further reading: the [official Python Tutorial](https://docs.python.org/3/tutorial/index.html), chapters 3 to 9.
- Python Software Foundation, [The Python Tutorial](https://docs.python.org/3/tutorial/) (Python 3.15.3 documentation, last updated December 13, 2026), sections 5.4 Sets and 5.5 Dictionaries, read December 14, 2026 (examples checked against the tutorial's source, Doc/tutorial/datastructures.rst in the CPython repository). Used by Try it Part 8 (optional).

---

[Module 8 overview](00_Module_overview.md)

Next: [Bash scripting](08-02_bash-scripting.md) (Lesson 8.2)

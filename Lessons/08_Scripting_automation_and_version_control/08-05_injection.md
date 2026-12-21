# Lesson 8.5: Injection: when data becomes code

Module 8: Scripting, automation and version control · about 145 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

On March 25, 2024, CISA (the US Cybersecurity and Infrastructure Security Agency) and the FBI published a Secure by Design Alert asking software makers to eliminate SQL injection. It was prompted by attackers exploiting SQL injection flaws in a managed file transfer application, an attack that affected thousands of organizations. On July 10, 2024, the same two agencies published a second alert about OS command injection, prompted by attacks on network edge devices (CVE-2024-20399, CVE-2024-3400 and CVE-2024-21887) where flaws let attackers run their own commands on the devices. The alert calls the attackers unauthenticated, but that isn't true of all three: exploiting CVE-2024-20399 required administrator credentials. (A CVE ID such as CVE-2024-3400 is a public ID number for one specific vulnerability; Module 18 covers them.) Both alerts make the same point: this is a whole class of defect with known fixes, and it keeps shipping anyway.

The flaw behind both is simple. A program builds a command or a query by pasting in text it received, and the receiving system can't tell where the program's text ends and the input begins. The input stops being data and becomes code.

This matters to you right now, not only in Module 21. The tools you are writing in this module take input from the command line, from files and from logs. Logs are attacker-controlled: when someone guesses SSH passwords at Northstar's portal, the user name in `Failed password for invalid user admin` is whatever they chose to type. A log-review script that feeds that text into a shell or a database query is an injection target. This lesson shows the flaw in your own toy scripts, then the fixes and the signs that someone is trying it.

Everything here runs in your own terminal against scripts you write. The only "attacks" are harmless proofs such as printing the word `INJECTED`. Never test input like this against a system you don't own.

## Before you start

- A Linux terminal: your everyday WSL2 Ubuntu 24.04 terminal from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7) in Module 1, or the Ubuntu lab guest. You run everything as your ordinary user; nothing here needs root or an install. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3) in November 2026.
- [Working with data: CSV, JSON, regex and SQL](08-03_data-formats.md) (Lesson 8.3): you can query a SQLite table from Python's `sqlite3` module, and you have seen `?` in a query. This lesson explains why that `?` matters.
- [The shell and the filesystem](../03_Linux_fundamentals/03-01_linux-shell.md) (Lesson 3.1): `;` lets you type two commands on one line, and quoting controls how the shell splits what you type into arguments.
- [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3): least privilege means giving a user or program only the access its task needs.
- [Programming fundamentals](08-01_programming-basics.md) (Lesson 8.1): you can read a short Python script with variables, `if` and functions.

## What you'll be able to do

- Explain how command injection and SQL injection happen, in terms of data being read as code.
- Demonstrate both flaws safely against your own toy scripts and recognize the vulnerable patterns (`shell=True` with pasted input, query strings built with f-strings).
- Fix command injection with an argument list and allowlist validation, and fix SQL injection with parameter binding.
- Add logging that records suspicious input, and judge which log signals are strong and which are noisy.

## Shells and command injection

### The problem

Northstar's analysts often ask the same question about the portal's SSH log: "How many lines mention this address?" Someone wrote a helper so they can type `python3 count_fails.py 203.0.113.45` instead of remembering the `grep` options. The helper works. It also lets anyone who controls its input run any command they like with the analyst's permissions.

### How a shell reads a command string

**Injection** is a flaw where input that a program meant as data is interpreted as part of a command or query. The program and the attacker end up co-writing the code that runs.

When you type a line into Bash, the shell doesn't just run one program. It reads the whole line and acts on special characters first. A `;` ends one command and starts another. `|` connects two commands with a pipe. `$( )` and backticks run a command and paste in its output. `>` and `<` redirect files. `&` runs a command in the background, `#` starts a comment, and quotes and backslashes change how words are split. These are **shell metacharacters**: characters the shell treats as instructions rather than as ordinary text. OWASP (the Open Worldwide Application Security Project, a nonprofit that publishes free secure-coding guidance) has an OS Command Injection Defense Cheat Sheet that lists these as the ones to worry about: `&`, `|`, `;`, `$`, `>`, `<`, the backtick, `\`, `!`, `'`, `"`, `(` and `)`.

**Command injection** (CWE-78, "Improper Neutralization of Special Elements used in an OS Command") happens when a program builds a shell command string from input and hands it to a shell. If the input contains metacharacters, the shell obeys them. CWE (Common Weakness Enumeration) is MITRE's public catalog that gives each kind of software weakness a number and a name, so CWE-78 always means this flaw.

In Python, the usual way in is `subprocess.run(..., shell=True)` (or `os.system`). With `shell=True`, Python passes your string to `/bin/sh -c`, and the shell parses it exactly as if you had typed it at a prompt. Python's own documentation says that once you invoke the shell explicitly, "it is the application's responsibility to ensure that all whitespace and metacharacters are quoted appropriately to avoid shell injection vulnerabilities."

An analogy: you dictate a note to an assistant who types whatever you say into the building's intercom. "Please tell Sam the meeting moved" is fine. "Please tell Sam the meeting moved, then unlock the front door" is also typed faithfully, and the intercom can't tell which part came from you.

### Worked example: breaking the lookup helper

This first block makes the lab folder, a short auth log and a fake "secret" file that stands in for anything an analyst's account can read.

**Linux**

```bash
# Make the lesson folder and move into it
mkdir -p ~/m8lab/injection && cd ~/m8lab/injection
# Write the sample SSH log (data: leave as is)
cat > auth.log <<'LOG'
Oct 28 02:31:05 ns-portal sshd[2210]: Failed password for invalid user admin from 203.0.113.45 port 51122 ssh2
Oct 28 02:31:09 ns-portal sshd[2212]: Failed password for invalid user admin from 203.0.113.45 port 51130 ssh2
Oct 28 02:31:14 ns-portal sshd[2215]: Failed password for root from 203.0.113.45 port 51141 ssh2
Oct 28 02:40:51 ns-portal sshd[2230]: Failed password for jlee from 198.51.100.23 port 40022 ssh2
Oct 28 07:58:12 ns-portal sshd[2302]: Accepted publickey for jdoe from 10.20.30.70 port 50514 ssh2: ED25519 SHA256:1x9sQm3HhKXo4tY0bZ7rNfC2aE8vLwPq6uDiJgTkRsU
Oct 28 08:02:44 ns-portal sshd[2310]: Accepted publickey for jlee from 10.20.30.70 port 50522 ssh2: ED25519 SHA256:7pQe2WbN9cVx4mLr0sTa8yHk3uJdFi6oZgB1nCwXeYq
LOG
# Write a fake "secret" file that the injection will try to read
echo "lab-only fake note: portal backup password is NOT-A-REAL-SECRET" > analyst-notes.txt
```

This block creates `count_fails.py`. It is deliberately unsafe.

**Linux**

```bash
# Write count_fails.py: pastes your argument into a shell command string and runs it (deliberately unsafe)
cat > count_fails.py <<'PY'
#!/usr/bin/env python3
"""Count auth-log lines that mention an address. UNSAFE teaching version."""
import subprocess
import sys

address = sys.argv[1]
command = f"grep -c {address} auth.log"
print("running:", command)
result = subprocess.run(command, shell=True, capture_output=True, text=True,
                        stdin=subprocess.DEVNULL)
print(result.stdout, end="")
PY
```

Line by line: it takes the first argument, pastes it into a command string with an f-string, prints the string so you can see it, and runs it through the shell. `sys.argv` is the list of words on the command line: `sys.argv[0]` is the script's name and `sys.argv[1]` is the first word after it. An f-string has an `f` before its opening quote, and Python replaces each `{name}` inside it with that variable's value, so `{address}` becomes whatever was typed. `capture_output=True` collects what `grep` prints instead of sending it to the screen, and `text=True` hands it back as a string rather than raw bytes. The result keeps that output in `result.stdout` and the exit status in `result.returncode`. `end=""` stops `print` from adding a second newline, since `grep`'s output already ends with one. `stdin=subprocess.DEVNULL` just stops `grep` from waiting for keyboard input if it ends up with no file.

First, normal use.

**Linux**

```bash
# Normal use: count lines that mention this address
python3 count_fails.py 203.0.113.45
```

```text
running: grep -c 203.0.113.45 auth.log
3
```

Three lines mention the address. Now give it input with a `;` in it. The quotes make Bash pass the whole thing to Python as one argument.

**Linux**

```bash
# Pass an argument containing ; and a second command (single quotes: your own shell doesn't act on it)
python3 count_fails.py '203.0.113.45; echo INJECTED'
```

```text
running: grep -c 203.0.113.45; echo INJECTED auth.log
0
INJECTED auth.log
```

Read the `running:` line as the shell does. The `;` split it into two commands. The first, `grep -c 203.0.113.45`, has no file name, so it counted lines from empty input and printed `0`. The second, `echo INJECTED auth.log`, is a command the script's author never wrote. `echo` is harmless; any other command would have run the same way.

Here is why that matters. With a `#` at the end, the attacker can comment out whatever the script appends:

**Linux**

```bash
# Inject a command that prints the secret file; # turns the rest of the built command into a comment
python3 count_fails.py '203.0.113.45 auth.log; cat analyst-notes.txt #'
```

```text
running: grep -c 203.0.113.45 auth.log; cat analyst-notes.txt # auth.log
3
lab-only fake note: portal backup password is NOT-A-REAL-SECRET
```

The tool still gave the right answer, `3`, so nobody using it would notice. It also printed a file it had no business reading. The second command runs as whoever runs the script, with all of that person's access.

Who could supply that input? Anyone who can put text where the script reads it. Today that's the analyst's own keyboard. The moment someone wires the helper into a chat bot, a web form or a loop over log lines, it is a stranger.

### The fixes, best first

OWASP's command injection cheat sheet and CWE-78 both put avoiding OS commands first. OWASP then lists escaping second and argument lists with input validation third. This lesson ranks shell escaping last, because Python's documentation says that once you invoke a shell, quoting everything correctly is your job, and an argument list removes that job.

1. **Don't call a shell command at all.** Counting matching lines is a few lines of Python: open the file and loop. A library call can't be tricked into running a second program. When a built-in way exists, use it.
2. **If you must run a program, pass an argument list and no shell.** An **argument list** is a Python list such as `["grep", "-c", address, "auth.log"]` that `subprocess` hands to the program as separate arguments, with no shell in between. Python's docs note that the module "will not implicitly choose to call a system shell," so "all characters, including shell metacharacters, can safely be passed to child processes." A `;` inside an argument is just a character in that argument. The same docs note one exception on Windows: batch files (`.bat` and `.cmd`) may be run through a shell anyway, with no escaping added. Your Linux lab isn't affected.
3. **Validate input against an allowlist.** An **input allowlist** is a rule that accepts only input matching what is expected, such as "a valid IP address," and rejects everything else. Listing bad characters (a denylist) is weaker, because attackers find the character you forgot. Python's `ipaddress.ip_address()` is a ready-made allowlist: it returns an address object or raises `ValueError` if the text isn't a valid IPv4 or IPv6 address. One catch: an IPv6 address may carry a scope after `%` (`fe80::1%eth0`), and Python accepts almost any text there, so `fe80::1%;echo INJECTED` parses as an address. If you expect plain addresses, also refuse a scope, as the script below does.
4. **Shell escaping, only when a shell can't be avoided.** **Shell escaping** wraps input so the shell reads it as one plain word. In Python that's `shlex.quote()`, which returns a version of the string that "can safely be used as one token in a shell command line." The `shlex` docs warn it is designed only for Unix shells and is not guaranteed safe on Windows or other non-POSIX shells. Treat it as a last resort, not the default.

Even with a perfect fix, run the tool with least privilege. If the analyst's helper runs as a service account that can read only the auth log, a missed injection reveals much less.

### Worked example: the fixed helper

This block creates `count_fails_safe.py`. It uses fixes 2 and 3 and adds logging so attempts leave evidence.

**Linux**

```bash
# Write count_fails_safe.py: validates the address, runs grep from an argument list with no shell, and logs every lookup
cat > count_fails_safe.py <<'PY'
#!/usr/bin/env python3
"""Count auth-log lines that mention an address. Fixed version."""
import ipaddress
import logging
import subprocess
import sys

logging.basicConfig(filename="lookup-audit.log", level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")
SHELL_CHARS = set(";&|`$<>(){}*?!'\"\\\n")

raw = sys.argv[1]
if SHELL_CHARS & set(raw):
    logging.warning("shell metacharacters in input: %r", raw)
else:
    logging.info("lookup requested: %r", raw)

try:
    parsed = ipaddress.ip_address(raw)
except ValueError:
    print(f"error: not an IP address: {raw!r}", file=sys.stderr)
    sys.exit(2)
if getattr(parsed, "scope_id", None) is not None:
    print(f"error: IPv6 scope not accepted: {raw!r}", file=sys.stderr)
    sys.exit(2)
address = str(parsed)

command = ["grep", "-c", "-F", "-e", f"from {address} ", "auth.log"]
print("running:", command)
result = subprocess.run(command, capture_output=True, text=True)
print(result.stdout, end="")
PY
```

What changed:

- Every request is written to `lookup-audit.log`, and input containing shell metacharacters is logged at `WARNING`. `%r` logs the exact text with quotes, so a hidden newline shows up as `\n` instead of breaking the log line.
- `ipaddress.ip_address(raw)` either produces an address or the script stops with exit status 2, and the `scope_id` test refuses an IPv6 scope, the one place where `ip_address()` lets other text through. Nothing but a plain address reaches `grep`.
- The command is a list, and there is no `shell=True`. `-F` tells `grep` to treat the pattern as fixed text rather than a regular expression, so the dots in an address match only dots. `-e` marks the next argument as the pattern even if it started with a dash. Searching for `from 203.0.113.45 ` with the trailing space also stops `203.0.113.4` from matching `203.0.113.45`.
- New Python here: `logging.basicConfig(...)` sets up the `logging` module to append to `lookup-audit.log`, stamping each line with the time and a label for how serious it is (`INFO` for routine, `WARNING` for worth a look); the lesson on writing reliable tools covers these labels. `SHELL_CHARS & set(raw)` is a set intersection: it keeps only characters found in both sets, so it is empty, and counts as false, when the input has none. `try:` runs a block, and `except ValueError:` runs instead if that block raises a `ValueError`. `{raw!r}` in an f-string does what `%r` does in a log message. `getattr(parsed, "scope_id", None)` reads the `scope_id` attribute and gives `None` if the object has none (IPv4 addresses don't). `sys.exit(2)` stops the script with exit status 2.

The validation lives here because this is a security tool, but the argument list would stop the injection on its own. Run the same three inputs:

**Linux**

```bash
# Normal use with the safe version, then its exit status
python3 count_fails_safe.py 203.0.113.45; echo "exit $?"
# The first injection attempt against the safe version
python3 count_fails_safe.py '203.0.113.45; echo INJECTED'; echo "exit $?"
# The second injection attempt against the safe version
python3 count_fails_safe.py '203.0.113.45 auth.log; cat analyst-notes.txt #'; echo "exit $?"
# Show the audit log the safe version wrote
cat lookup-audit.log
```

```text
running: ['grep', '-c', '-F', '-e', 'from 203.0.113.45 ', 'auth.log']
3
exit 0
error: not an IP address: '203.0.113.45; echo INJECTED'
exit 2
error: not an IP address: '203.0.113.45 auth.log; cat analyst-notes.txt #'
exit 2
2026-11-09 03:56:20,815 INFO lookup requested: '203.0.113.45'
2026-11-09 03:56:20,845 WARNING shell metacharacters in input: '203.0.113.45; echo INJECTED'
2026-11-09 03:56:20,872 WARNING shell metacharacters in input: '203.0.113.45 auth.log; cat analyst-notes.txt #'
```

The real lookup still returns 3. Both injection attempts are refused before any program runs, and both are now in the audit log with the exact text the attacker tried. The timestamps come from your own clock, so yours will differ.

What if you skipped validation and kept only the argument list? `python3 -c` runs the Python code inside the quotes without saving a file, and `r.returncode` holds `grep`'s exit status. The same input becomes one harmless argument:

**Linux**

```bash
# Run grep from an argument list (no shell) with the injection text: it is just a pattern that matches nothing
python3 -c "
import subprocess
r = subprocess.run(['grep', '-c', '203.0.113.45; echo INJECTED', 'auth.log'], capture_output=True, text=True)
print(repr(r.stdout), r.returncode)"
```

```text
'0\n' 1
```

`grep` searched `auth.log` for the pattern `203.0.113.45; echo INJECTED` (a regular expression, since there's no `-F`, so each dot matches any character), found no line matching it, printed `0` and exited with status 1 (its way of saying "no match"). No second command ran. For comparison, here is what `shlex.quote()` makes of the same input, if you were forced to build a shell string:

**Linux**

```bash
# Show what shlex.quote does: wrap the text in single quotes so a shell would see one word
python3 -c "
import shlex
addr = '203.0.113.45; echo INJECTED'
print('grep -c ' + shlex.quote(addr) + ' auth.log')"
```

```text
grep -c '203.0.113.45; echo INJECTED' auth.log
```

The input is wrapped in single quotes, so the shell sees one word and the `;` loses its meaning.

**Detecting attempts.** The audit log gives a defender two signals. A `WARNING` line with `;`, `|`, `$(` or a backtick in an IP-address field is a strong signal, because no real address contains them. Repeated validation failures from one user or one source are a pattern worth an alert. The same idea applies to web server logs: request parameters containing encoded `;` or `|` characters deserve a look. You'll build detections like this properly in Module 15.

### Check your understanding

1. In `grep -c 203.0.113.45; echo INJECTED auth.log`, which part did the shell treat as an instruction rather than text, and what were the two resulting commands?
2. A colleague plans to strip semicolons from input before calling `shell=True`. Explain two reasons an argument list is the better fix.
3. Why does `ipaddress.ip_address()` count as allowlist validation rather than denylist validation?

## Injection and parameter binding

### The problem

Northstar keeps a small staff table so the log tools can turn a user name into a person and a role. An analyst writes a lookup: "show me who `jlee` is." Built the obvious way, by pasting the name into the SQL text, the lookup lets the person typing change what the query asks. The same pattern is what CISA and the FBI were warning about in March 2024.

### SQL injection

**SQL injection** (CWE-89, "Improper Neutralization of Special Elements used in an SQL Command") happens when a program builds an SQL statement from input without keeping the input separate from the SQL text. CWE's description puts it plainly: input that isn't neutralized "could modify the intended SQL command."

In SQL, single quotes mark where a text value starts and ends. If input can contain a single quote, it can close the value early and then add its own SQL. The classic proof is `' OR '1'='1`, which turns "rows where the user name is X" into "rows where the user name is empty, or where 1 equals 1." The second condition is true for every row.

Build the table first. This uses the `sqlite3` module and `executemany` exactly as in [Working with data: CSV, JSON, regex and SQL](08-03_data-formats.md) (Lesson 8.3), with `?` placeholders (explained shortly).

**Linux**

```bash
# Go to the lesson folder
cd ~/m8lab/injection
# Write make_db.py: create staff.db, a small SQLite table of staff accounts
cat > make_db.py <<'PY'
import sqlite3
db = sqlite3.connect("staff.db")
db.execute("CREATE TABLE IF NOT EXISTS staff (username TEXT, full_name TEXT, role TEXT)")
db.execute("DELETE FROM staff")
db.executemany("INSERT INTO staff VALUES (?, ?, ?)", [
    ("jlee", "J. Lee", "researcher"),
    ("jdoe", "J. Doe", "researcher"),
    ("admin", "Portal Admin", "administrator"),
    ("svc-backup", "Backup service", "service"),
])
db.commit()
print("rows:", db.execute("SELECT COUNT(*) FROM staff").fetchone()[0])
PY
# Create the database
python3 make_db.py
```

```text
rows: 4
```

### Worked example: breaking the staff lookup

This block creates `who.py`. It is deliberately unsafe.

**Linux**

```bash
# Write who.py: builds the SQL query by pasting your argument into it (deliberately unsafe)
cat > who.py <<'PY'
#!/usr/bin/env python3
"""Look up a staff member by user name. UNSAFE teaching version."""
import sqlite3
import sys

username = sys.argv[1]
query = f"SELECT username, full_name, role FROM staff WHERE username = '{username}'"
print("query:", query)
db = sqlite3.connect("staff.db")
for row in db.execute(query):
    print(row)
PY
```

Try a real name, a name that doesn't exist, and the classic proof. In the last command the double quotes are Bash quoting: they make Bash pass the single quotes inside to Python as ordinary characters. Inside SQL, single quotes mark where a text value starts and ends, and that is the job the attack hijacks.

**Linux**

```bash
# Look up a real user
python3 who.py jlee
# Look up a user who doesn't exist
python3 who.py nobody
# Pass the classic SQL injection text (double quotes: Bash passes it as one argument)
python3 who.py "' OR '1'='1"
```

```text
query: SELECT username, full_name, role FROM staff WHERE username = 'jlee'
('jlee', 'J. Lee', 'researcher')
query: SELECT username, full_name, role FROM staff WHERE username = 'nobody'
query: SELECT username, full_name, role FROM staff WHERE username = '' OR '1'='1'
('jlee', 'J. Lee', 'researcher')
('jdoe', 'J. Doe', 'researcher')
('admin', 'Portal Admin', 'administrator')
('svc-backup', 'Backup service', 'service')
```

The first two behave. In the third, look at the printed query. The input's first `'` closed the empty value `''`. ` OR '1'='1` became SQL, and the script's own closing quote neatly finished `'1'`. The database did exactly what the final text said and returned every row, including the administrator and service accounts that a "who is this person" tool should never list.

Now give it a single stray quote:

**Linux**

```bash
# A single stray quote breaks the query; show the exit status
python3 who.py "jlee'"; echo "exit $?"
```

```text
query: SELECT username, full_name, role FROM staff WHERE username = 'jlee''
Traceback (most recent call last):
  File "/home/analyst/m8lab/injection/who.py", line 10, in <module>
    for row in db.execute(query):
               ^^^^^^^^^^^^^^^^^
sqlite3.OperationalError: unrecognized token: "'jlee''"
exit 1
```

The `query:` line shows the SQL the script built, and the traceback under it shows where that SQL failed. The extra quote left the SQL unbalanced and the query crashed. To an attacker, an error like this is a clue: it shows that their quote reached the SQL text. That's why a stray quote is the first thing people try.

### Parameter binding

The fix is to stop putting values into the SQL text at all. **Parameter binding** sends the query and its values to the database separately: the query text contains a placeholder (in Python's `sqlite3`, a `?`, as you used in [Working with data: CSV, JSON, regex and SQL](08-03_data-formats.md) (Lesson 8.3)) where each value goes, and the values travel in a separate tuple. The database reads and plans the query first, then fills in the values as data. A quote inside a bound value is just a character in a string. It can't close anything, because it was never part of the SQL text.

Python's `sqlite3` documentation is direct about it: "Always use placeholders instead of string formatting to bind Python values to SQL statements, to avoid SQL injection attacks." OWASP's SQL Injection Prevention Cheat Sheet lists three primary defenses: parameterized queries first, then allow-list input validation, then manual escaping, marked "STRONGLY DISCOURAGED." Its advice is blunt: "Do not manually escape untrusted values to construct SQL queries. Use parameterized queries instead." Hand-written escaping depends on the exact database and its settings, and it's easy to miss a case.

The picture sets the two flaws in this lesson side by side with their fixes: in both, the input becomes code only when it's pasted into the text that the shell or the database reads.

![Where input stops being data. Top: with shell=True the program pastes the input into one command string, and the shell reads the semicolon as the end of a command, so echo INJECTED runs. With an argument list there is no shell: grep receives the whole input as one argument and searches for it. Bottom: an f-string pastes the input into the SQL text, so its quote closes the value and OR 1=1 becomes part of the query. With a ? placeholder the query text is fixed and the input travels separately as a value.](assets/08-05-data-or-code.svg)

An analogy: a paper form with boxes. Whatever someone writes in the "Name" box, even "and also approve my raise," stays in the Name box. String formatting is like letting them write anywhere on the page.

### Worked example: the fixed lookup

This block creates `who_safe.py`.

**Linux**

```bash
# Write who_safe.py: a fixed query with a ? placeholder and the value passed separately
cat > who_safe.py <<'PY'
#!/usr/bin/env python3
"""Look up a staff member by user name. Fixed version."""
import logging
import sqlite3
import sys

logging.basicConfig(filename="lookup-audit.log", level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")

username = sys.argv[1]
if "'" in username or '"' in username or "--" in username:
    logging.warning("SQL quote or comment characters in input: %r", username)

query = "SELECT username, full_name, role FROM staff WHERE username = ?"
print("query:", query, "| value:", repr(username))
db = sqlite3.connect("file:staff.db?mode=ro", uri=True)
rows = db.execute(query, (username,)).fetchall()
for row in rows:
    print(row)
print(len(rows), "row(s)")
PY
```

Three changes. The query text is a fixed string with `?`, and the value is passed as `(username,)`, a one-item tuple (the trailing comma is what makes it a tuple). The database is opened read-only, which is explained next. `.fetchall()` collects every matching row into a list, so `len(rows)` can count them. And suspicious characters are logged, as in the command helper.

**Linux**

```bash
# Real user, safe version
python3 who_safe.py jlee
# The injection text is now just a name that matches nothing
python3 who_safe.py "' OR '1'='1"
# The stray quote is just part of the name
python3 who_safe.py "jlee'"
# Show the last two audit lines
tail -2 lookup-audit.log
```

```text
query: SELECT username, full_name, role FROM staff WHERE username = ? | value: 'jlee'
('jlee', 'J. Lee', 'researcher')
1 row(s)
query: SELECT username, full_name, role FROM staff WHERE username = ? | value: "' OR '1'='1"
0 row(s)
query: SELECT username, full_name, role FROM staff WHERE username = ? | value: "jlee'"
0 row(s)
2026-11-09 03:56:21,133 WARNING SQL quote or comment characters in input: "' OR '1'='1"
2026-11-09 03:56:21,158 WARNING SQL quote or comment characters in input: "jlee'"
```

The real name still works. The proof input now returns nothing, because the database looked for a staff member literally named `' OR '1'='1` and there isn't one. The stray quote no longer crashes anything, so it gives an attacker no clue. Both attempts are on record.

Two limits to know. Placeholders can only stand in for values, not for table names, column names or keywords such as `ASC` and `DESC`. If input must choose one of those, map it to a fixed set of names your code owns and reject anything else, which is the allowlist idea again. And binding only helps if every query uses it. One f-string query in a hundred safe ones is still an injection.

### Limiting the damage with least privilege

Parameter binding prevents injection. Least privilege limits what a missed one can do. CWE-89 says database users "should only have the minimum privileges necessary to use their account." OWASP adds that "Different DB users should be used for different web applications" and that an application's account should never get database administrator or admin rights. OWASP files least privilege under hardening, to limit the damage of an injection that succeeds; it doesn't stop one. It's a second layer, not a fix.

SQLite has no user accounts, but it can open a file read-only, which shows the same idea in miniature. `uri=True` tells `sqlite3` to read the name as a URI: `file:`, then the file name, then after a `?` options for SQLite, here `mode=ro` for read-only. That `?` is part of the file name string; it has nothing to do with a `?` placeholder in a query. Try a write through it:

**Linux**

```bash
# Open the database read-only (mode=ro in a file: URI) and try to change it, to see the refusal
python3 -c "
import sqlite3
db = sqlite3.connect('file:staff.db?mode=ro', uri=True)
try:
    db.execute('DELETE FROM staff')
except sqlite3.OperationalError as e:
    print('sqlite3.OperationalError:', e)"
```

```text
sqlite3.OperationalError: attempt to write a readonly database
```

A lookup tool only needs to read. Opened this way, even an injected `DELETE` would fail. On a server database such as PostgreSQL, the equivalent is a login role granted `SELECT` on the tables the tool reads and nothing else.

One more behavior you may see. Python's `sqlite3` refuses to run two statements in one `execute()` call:

**Linux**

```bash
# Try two SQL statements in one execute(): sqlite3 refuses
python3 -c "
import sqlite3
db = sqlite3.connect('staff.db')
try:
    db.execute(\"SELECT * FROM staff WHERE username = 'x'; DELETE FROM staff\")
except Exception as e:
    print(type(e).__name__ + ':', e)"
```

```text
ProgrammingError: You can only execute one statement at a time.
```

Older Pythons named this exception `Warning`; the current documentation says `ProgrammingError`. Either way, don't count on it as a defense: it only blocks stacking a second statement, and the `' OR '1'='1` proof above needed no second statement at all.

**Detecting attempts.** A quote, `--` (an SQL comment) or the word `OR` inside a field that should hold a user name is a signal. So is a burst of database errors such as `unrecognized token` from one tool. Be honest about noise, though: real names contain apostrophes. Running `python3 who_safe.py "O'Brien"` on this lab logs the same `WARNING` as an attack. That's fine for a log you review, and it's why you bind parameters instead of rejecting every name with a quote in it.

### Check your understanding

4. In the unsafe query `... WHERE username = '' OR '1'='1'`, which characters did the input supply, and why did the query return every row?
5. A classmate expected `' OR '1'='1` to cause an error with parameter binding, but it returned 0 rows. Explain what the database actually searched for.
6. Your tool must let the user sort results by `name` or `role`. Why can't you use a `?` placeholder for the column, and what should you do instead?

## Common mistakes

**Escaping by hand.** Writing `username.replace("'", "''")` or stripping `;` before calling the shell feels like a fix. It happens because it is a one-line change to working code. It fails because each shell and each database has its own rules, and attackers look for the case you missed (a backtick, a newline, `$( )`, a different quote). Correction: use an argument list for programs and placeholders for SQL, which remove the need to escape at all.

**Trusting your own logs and files.** "It's just our auth log, not user input." It happens because the file sits on your own server. But much of what's in a log came from outside: SSH user names, web request paths and user agents are typed by whoever connected. Correction: treat any text that came from outside as untrusted, wherever it was stored on the way in.

**Using `shell=True` "just for the pipe."** People reach for the shell because `grep ... | wc -l` is one string. Correction: do the second step in Python (`len(result.stdout.splitlines())`) or pass an argument list to each program. If you truly need a shell, quote every piece of input with `shlex.quote()` and keep the input to the minimum.

**Binding values but building names.** A query with `?` for the user name but an f-string for `ORDER BY {column}` is still injectable, because placeholders can't hold column names. Correction: map the user's choice to a fixed set of names in your code, for example `{"name": "full_name", "role": "role"}[choice]`, and reject anything not in the map.

**Validation in place of the real fix.** Allowlist validation is good, but it guards one input in one place. The next person adds a new option and forgets to validate it. Correction: make the code structure safe first (no shell, bound parameters), then add validation and logging as further layers.

## Try it

Work in `~/m8lab/injection`, the folder from the worked examples, with `auth.log`, `staff.db` (from `make_db.py`) and the four scripts already there. Allow 35 minutes. If a file is missing, rerun the worked-example block that creates it. Answers are under "Check your answers". The Ubuntu lab guest gives the same results as WSL2. On a Python older than 3.11, tracebacks lack the `^^^^` marker lines; nothing else here changes.

**Part 1: Break a role lookup**

Purpose: see a quote in the input rewrite an SQL query.

Do: create the deliberately unsafe `by_role.py`, which lists the user names that have a given role, and run it with a real role and with the classic proof. `[r[0] for r in rows]` is a list comprehension: it builds a list holding the first column, `r[0]`, of every row `r`.

**Linux**

```bash
# Go to the lesson folder
cd ~/m8lab/injection
# Write by_role.py: an unsafe lookup of staff by role
cat > by_role.py <<'PY'
import sqlite3, sys
role = sys.argv[1]
db = sqlite3.connect("staff.db")
rows = db.execute(f"SELECT username FROM staff WHERE role = '{role}'").fetchall()
print(len(rows), "row(s):", [r[0] for r in rows])
PY
# Look up a real role
python3 by_role.py researcher
# Try the injection text
python3 by_role.py "' OR '1'='1"
```

Expected: write down both row counts. The second is larger and includes accounts that aren't researchers.

If it differs: `no such table: staff` means `staff.db` is missing or empty in this folder; run `python3 make_db.py` again.

**Part 2: Fix it with binding and a read-only connection**

Purpose: practice parameter binding and least privilege on code you wrote.

Do: run `cp by_role.py by_role_safe.py`, then edit `by_role_safe.py` in any editor (`nano by_role_safe.py` works). Replace the f-string with a fixed query that has a `?` placeholder, pass `(role,)` as the second argument to `execute()`, and open the database with `"file:staff.db?mode=ro"` and `uri=True`. Then run the same two inputs.

**Linux**

```bash
# Real role with your safe version
python3 by_role_safe.py researcher
# Injection text with your safe version (expect 0 rows)
python3 by_role_safe.py "' OR '1'='1"
```

Expected: the real role gives the same count as in Part 1, and the proof input gives 0 rows.

If it differs: if the proof still returns every row, the query text still contains `{role}`; the value must travel only in the tuple. A `ProgrammingError` about the number of bindings usually means you wrote `(role)` without the trailing comma, which is a plain string, not a tuple. An `OperationalError` about opening the database means the `file:` name is mistyped.

**Part 3: Comment out the rest of a shell command**

Purpose: see `#` hide the script's own text after an injected command.

Do:

**Linux**

```bash
# Inject a second command into the unsafe counter
python3 count_fails.py '203.0.113.45 auth.log; echo INJECTED #'
```

Expected: three lines of output. Decide which one proves a second command ran.

If it differs: if the `3` line is missing, you aren't in `~/m8lab/injection` or `auth.log` is gone. The unsafe script captures `grep`'s error message and never prints it, so the count just disappears.

**Part 4: An argument list alone, and an option smuggled in**

Purpose: confirm an argument list stops shell injection without any validation, and see why the fixed helper still validates and uses `-e`: input that starts with `-` can be read as an option even with no shell. This is called argument injection (CWE-88).

Do: create `count_fails_list.py`, which uses an argument list but no validation, and run it with the `;` input and with `-e.`.

**Linux**

```bash
# Write count_fails_list.py: runs grep from an argument list but doesn't validate the address
cat > count_fails_list.py <<'PY'
#!/usr/bin/env python3
"""Argument list, no validation. Teaching version."""
import subprocess
import sys

address = sys.argv[1]
command = ["grep", "-c", address, "auth.log"]
print("running:", command)
result = subprocess.run(command, capture_output=True, text=True,
                        stdin=subprocess.DEVNULL)
print(result.stdout, end="")
print("exit status:", result.returncode)
PY
# Try the shell injection against the list version
python3 count_fails_list.py '203.0.113.45; echo INJECTED'
# Pass an argument that starts with a dash: grep reads it as an option (-e .)
python3 count_fails_list.py -e.
# Count the log's lines, to compare with that run's count
wc -l auth.log
```

Expected: no `INJECTED` line from the first run. For the second, read the `running:` line and compare its count with the number of lines `wc -l` reports.

If it differs: if `-e.` gives 0, check you typed it with no space. `-e .` is two words, and only `-e` reaches `sys.argv[1]`.

**Part 5: Close the gap with `--`**

Purpose: use the end-of-options marker from [Bash scripting](08-02_bash-scripting.md) (Lesson 8.2) as a fix for argument injection, and compare it with validation.

Do: edit `count_fails_list.py` so the command line reads `command = ["grep", "-c", "--", address, "auth.log"]`. Then run:

**Linux**

```bash
# Show the edited line with its line number (-n), to check the change
grep -n '^command' count_fails_list.py
# Run it again after adding --: now -e. is taken as the search pattern
python3 count_fails_list.py -e.
# Check a real address still counts
python3 count_fails_list.py 203.0.113.45
# Try -e. against the safe helper and show its exit status
python3 count_fails_safe.py -e.; echo "exit $?"
```

Expected: `grep -n` shows line 7 with `--` before `address`, `-e.` is now a search pattern and finds nothing, the real address still counts 3, and the safe helper refuses `-e.` before running anything.

If it differs: if `-e.` still counts every line, the `--` is after `address` instead of before it.

**Part 6: Refuse input that isn't an address**

Purpose: see allowlist validation turn away unexpected input.

Do:

**Linux**

```bash
# Pass a host name instead of an address and show the exit status
python3 count_fails_safe.py portal.lab.test; echo "exit $?"
```

Expected: one error line, then the exit status. Decide why refusing is the right behavior for this tool.

If it differs: exit 0 with a count means you ran `count_fails.py` or `count_fails_list.py` by mistake.

**Part 7: Judge the warnings you left**

Purpose: read the audit log as a defender and separate strong signals from noise.

Do: if you want a legitimate name in the log, first run `python3 who_safe.py "O'Brien"`. Then:

**Linux**

```bash
# Count WARNING lines in the audit log
grep -c WARNING lookup-audit.log
# Show them
grep WARNING lookup-audit.log
```

Expected: one `WARNING` per attempt against the safe scripts that contained metacharacters or quotes. Decide which lines are attacks and which is a real name.

If it differs: a higher count only means you ran some examples more than once. Judge each line from the second command.

**Part 8: Write it from blank**

Purpose: write the two defenses from this lesson yourself, parameter binding and an input allowlist, and have a test file throw hostile input at them.

Do: The rules for every write-it-from-blank part in this module are the same. Start from an empty file and type the code yourself. You may look at this lesson's worked examples and at Python's own documentation; don't paste from either, and don't ask an AI assistant to write it, because the point is to find out what you can produce alone. Run the test file early and often: its cases are the specification, and its first run should fail.

Write a module, `staffdb.py`, with two functions.

- `find_role(db, username)` takes an open `sqlite3` connection whose `staff` table has the columns `username`, `full_name` and `role`, and returns that user's role, or `None` if there is no such user. Whatever the user name contains, it is only ever compared as a value.
- `safe_address(text)` returns the address in its standard text form if `text` is exactly one IPv4 or IPv6 address, and `None` for anything else, including an address with anything after it, an option such as `-oProxyCommand=id`, and an IPv6 address with a `%` scope.

Work in `~/m8lab/injection`. Save the test file below as `check_staffdb.py` there, exactly as printed. Read its cases before you write anything.

```python
#!/usr/bin/env python3
"""check_staffdb.py: tests for staffdb.py (Lesson 8.5, Try it Part 8).
Run it from the folder that holds staffdb.py:  python3 check_staffdb.py
The database lives in memory and disappears when the script ends. The 'attack' strings are
plain text handed to your own function on your own machine."""
import sqlite3, sys

try:
    import staffdb
except ImportError:
    sys.exit("FAIL  there is no staffdb.py in this folder yet")

failed = 0


def check(name, call, want):
    global failed
    try:
        got = call()
    except Exception as err:                      # a crash is a failed test, not a stopped test run
        got = "%s: %s" % (type(err).__name__, err)
    if got == want:
        print("PASS  " + name)
    else:
        failed += 1
        print("FAIL  %s: got %r, wanted %r" % (name, got, want))


db = sqlite3.connect(":memory:")
db.execute("CREATE TABLE staff (username TEXT, full_name TEXT, role TEXT)")
db.executemany("INSERT INTO staff VALUES (?, ?, ?)", [
    ("jlee", "Jordan Lee", "analyst"), ("pwalsh", "Pat Walsh", "admin"), ("o'brien", "Sam O'Brien", "helpdesk")])

check("a real user's role", lambda: staffdb.find_role(db, "jlee"), "analyst")
check("an unknown user gives None", lambda: staffdb.find_role(db, "nobody"), None)
check("a quote in a real name is just a character", lambda: staffdb.find_role(db, "o'brien"), "helpdesk")
check("' OR '1'='1 matches nobody", lambda: staffdb.find_role(db, "x' OR '1'='1"), None)
check("a comment marker matches nobody", lambda: staffdb.find_role(db, "pwalsh'--"), None)
check("the table still has its three rows", lambda: db.execute("SELECT COUNT(*) FROM staff").fetchone()[0], 3)
check("an IPv4 address is accepted", lambda: staffdb.safe_address("203.0.113.5"), "203.0.113.5")
check("an IPv6 address is accepted, in its short form", lambda: staffdb.safe_address("2001:0db8:0000:0000:0000:0000:0000:0001"), "2001:db8::1")
check("an address with a command after it is refused", lambda: staffdb.safe_address("203.0.113.5; id"), None)
check("an option dressed as an address is refused", lambda: staffdb.safe_address("-oProxyCommand=id"), None)
check("an IPv6 scope is refused", lambda: staffdb.safe_address("fe80::1%eth0"), None)
check("empty text is refused", lambda: staffdb.safe_address(""), None)
print("%d of 12 passed" % (12 - failed))
sys.exit(1 if failed else 0)
```

Run it once before you have written a line, then write `staffdb.py` and run it until everything passes:

**Linux**

```bash
# Go to the lesson folder
cd ~/m8lab/injection
# Run the lesson's checker against your staffdb.py
python3 check_staffdb.py
```

Expected: the first run ends with `FAIL  there is no staffdb.py in this folder yet`. When your code is right, the last line is `12 of 12 passed`. Note how many runs it took you and which case held out longest; that case is what to practice.

If it differs: If the `o'brien` case reports an `OperationalError`, you built the query by joining strings, and the quote in a real name broke your SQL: that is the bug, shown from the harmless side. If `' OR '1'='1` returns a role, the same. If the scope case fails, read this lesson's note on `scope_id` again. The test file catches a crash and reports it as a failed case, so one error doesn't hide the rest.

## Summary

- Injection happens when a program builds a command or query by pasting in input, so the input can change what runs.
- With `shell=True`, the shell obeys metacharacters such as `;`, `|`, `$( )` and `#` inside the input. That's command injection (CWE-78).
- Fix command injection by avoiding external commands where a library call exists, otherwise passing an argument list with no shell; add allowlist validation, and use `shlex.quote()` only when a shell can't be avoided.
- SQL injection (CWE-89) lets a quote in the input close a value and add SQL, as `' OR '1'='1` does.
- Parameter binding keeps the SQL text and the values separate, so input is always data. Placeholders cover values only; table and column names need an allowlist.
- Least privilege (a read-only connection, a database account with only `SELECT`) limits the damage of a missed flaw but doesn't prevent it.
- Log suspicious input with `%r`. Metacharacters in an address field are a strong signal; quotes in a name field are noisy, because real names contain apostrophes.

### Key terms

- **Injection:** A flaw where input that a program meant as data is interpreted as part of a command or query.
- **Shell metacharacters:** Characters the shell treats as instructions rather than as ordinary text, such as `;`, `|`, `&`, `$`, `>` and quotes.
- **Command injection:** Injection into a shell command string, letting input run extra commands with the program's permissions (CWE-78).
- **Argument list:** A list of separate arguments that `subprocess` hands to a program with no shell in between, so metacharacters are plain text.
- **Input allowlist:** A rule that accepts only input matching what is expected and rejects everything else.
- **Shell escaping:** Wrapping input so the shell reads it as one plain word; in Python, `shlex.quote()`, safe only for Unix shells.
- **SQL injection:** Injection into an SQL statement built from input, letting the input change the query (CWE-89).
- **Parameter binding:** Sending a query and its values to the database separately, so the values are always treated as data.

## Check your answers

1. **The `;`.** The shell ended the first command at the semicolon. That gave two commands: `grep -c 203.0.113.45` (no file, so it counted empty input and printed 0) and `echo INJECTED auth.log`, which the script's author never wrote.
2. **Semicolons are only one of many metacharacters,** and a denylist misses the rest: `|`, `&`, `$( )`, backticks and newlines all start commands too. And the fix depends on every future editor remembering it, while an argument list removes the shell entirely, so there is nothing left to filter.
3. **It defines what is allowed, not what is forbidden.** `ip_address()` accepts only text that parses as a valid IPv4 or IPv6 address and raises `ValueError` for everything else, so unknown tricks are rejected by default. The one gap is the IPv6 scope after `%`, which is why the script also checks `scope_id`.
4. **The input supplied `' OR '1'='1`.** Its first quote closed the empty value `''`, ` OR '1'='1` became SQL, and the script's own closing quote finished `'1'`. The condition `'1'='1'` is true for every row, so `OR` made the whole `WHERE` clause true everywhere.
5. **A staff member whose user name is literally `' OR '1'='1`.** The value was bound as data, so the quotes were just characters in the name being searched for. No such user exists, so 0 rows came back.
6. **Placeholders only stand in for values,** and a column name is part of the query's structure. Map the user's choice to a fixed set of column names your code owns, such as `{"name": "full_name", "role": "role"}`, and reject anything not in the map.

**Try it answers.**

1. `researcher` returns `2 row(s): ['jlee', 'jdoe']`. `' OR '1'='1` returns `4 row(s): ['jlee', 'jdoe', 'admin', 'svc-backup']`, every row in the table.
2. The fixed script is:

    ```python
    import sqlite3, sys
    role = sys.argv[1]
    db = sqlite3.connect("file:staff.db?mode=ro", uri=True)
    rows = db.execute("SELECT username FROM staff WHERE role = ?", (role,)).fetchall()
    print(len(rows), "row(s):", [r[0] for r in rows])
    ```

    `researcher` still returns 2 rows. `' OR '1'='1` now returns `0 row(s): []`.
3. It printed:

    ```text
    running: grep -c 203.0.113.45 auth.log; echo INJECTED # auth.log
    3
    INJECTED
    ```

    The line `INJECTED` proves `echo` ran as a second command. The `#` turned the script's own ` auth.log` into a comment, so the first command still worked and the output looked normal apart from that line.
4. Output:

    ```text
    running: ['grep', '-c', '203.0.113.45; echo INJECTED', 'auth.log']
    0
    exit status: 1
    running: ['grep', '-c', '-e.', 'auth.log']
    6
    exit status: 0
    6 auth.log
    ```

    The first run passed `203.0.113.45; echo INJECTED` to `grep` as one pattern, so no second command ran and no `INJECTED` line appeared. The second run is argument injection: `-e.` arrived as one argument, `grep` read it as its `-e` option with the pattern `.`, which matches any line with at least one character, so it counted every line of `auth.log` (the same number `wc -l` shows) instead of searching for an address. No shell was involved. That's why `count_fails_safe.py` validates the address and puts its own text, `from <address> `, after `-e`: the input can never take an option's place.
5. Output:

    ```text
    7:command = ["grep", "-c", "--", address, "auth.log"]
    running: ['grep', '-c', '--', '-e.', 'auth.log']
    0
    exit status: 1
    running: ['grep', '-c', '--', '203.0.113.45', 'auth.log']
    3
    exit status: 0
    error: not an IP address: '-e.'
    exit 2
    ```

    After `--`, `grep` treats `-e.` as a pattern, not an option. No line of `auth.log` contains `-e` followed by another character, so the count is 0 and `grep` exits with status 1. The real address still counts 3. The safe helper refuses `-e.` as not an IP address and exits with status 2. `--` protects this one command; validation also catches every other way the input could be wrong.
6. It prints `error: not an IP address: 'portal.lab.test'` and exits with status 2. The tool only accepts addresses, so a host name is refused rather than passed on. That's the allowlist working: refusing unexpected input is safer than guessing what the user meant. If the team wants host names, that's a new, deliberate feature with its own validation.
7. If you ran each worked example once, the count is 4: two from `count_fails_safe.py` and two from `who_safe.py`, or 5 with the `O'Brien` lookup. Parts 1 to 6 add none: the unsafe scripts and `count_fails_list.py` don't log, and `-e.` and `portal.lab.test` contain none of the characters the safe helper watches for. The lines with `;` and `#` in an address field, and with `' OR '1'='1` in a name field, are attacks. The `O'Brien` line is a false positive: a real name with an apostrophe. That's why the safe script logs and binds, rather than rejecting names with quotes.

8. All twelve cases pass. One working answer is below. Neither function contains a list of bad characters. `find_role` never lets the input become SQL, and `safe_address` accepts only what parses as an address, so there is nothing for an attacker to find a gap in.

```python
"""staffdb.py: a staff role lookup and an address check that treat input as data."""
import ipaddress


def find_role(db, username):
    row = db.execute("SELECT role FROM staff WHERE username = ?", (username,)).fetchone()
    if row is None:
        return None
    return row[0]


def safe_address(text):
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if getattr(address, "scope_id", None):
        return None
    return str(address)
```

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- CISA and FBI, [CISA and FBI Release Secure by Design Alert Urging Manufacturers to Eliminate SQL Injection Vulnerabilities](https://www.cisa.gov/news-events/alerts/2024/03/25/cisa-and-fbi-release-secure-design-alert-urge-manufacturers-eliminate-sql-injection-vulnerabilities) (March 25, 2024) and the [alert itself](https://www.cisa.gov/resources-tools/resources/secure-design-alert-eliminating-sql-injection-vulnerabilities-software): prompted by SQL injection in a managed file transfer application affecting thousands of organizations.
- CISA and FBI, [CISA and FBI Release Secure by Design Alert on Eliminating OS Command Injection Vulnerabilities](https://www.cisa.gov/news-events/alerts/2024/07/10/cisa-and-fbi-release-secure-design-alert-eliminating-os-command-injection-vulnerabilities) (July 10, 2024) and the [alert itself](https://www.cisa.gov/resources-tools/resources/secure-design-alert-eliminating-os-command-injection-vulnerabilities): CVE-2024-20399, CVE-2024-3400 and CVE-2024-21887 in network edge devices; recommends functions that separate commands from arguments.
- NIST National Vulnerability Database, [NVD - CVE-2024-20399](https://nvd.nist.gov/vuln/detail/CVE-2024-20399): exploiting this Cisco NX-OS command injection requires administrator credentials.
- MITRE, [CWE-78: Improper Neutralization of Special Elements used in an OS Command](https://cwe.mitre.org/data/definitions/78.html) and [CWE-89: Improper Neutralization of Special Elements used in an SQL Command](https://cwe.mitre.org/data/definitions/89.html): definitions and mitigations, including least privilege.
- Python documentation: [subprocess, Security Considerations](https://docs.python.org/3/library/subprocess.html#security-considerations), [shlex.quote](https://docs.python.org/3/library/shlex.html#shlex.quote) (Unix shells only), [ipaddress.ip_address](https://docs.python.org/3/library/ipaddress.html#ipaddress.ip_address), and [sqlite3](https://docs.python.org/3/library/sqlite3.html) (placeholders, `mode=ro` URIs, one statement per `execute()`).
- OWASP Cheat Sheet Series: [OS Command Injection Defense](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html) (defense options and metacharacter list), [SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html) (primary defenses, least privilege) and [Query Parameterization](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html).
- Further reading: [CWE-88: Improper Neutralization of Argument Delimiters in a Command](https://cwe.mitre.org/data/definitions/88.html), the case where input slips in extra arguments or options even without a shell (the reason the fixed helper uses `-e` before its pattern).

---

Previous: [Talking to APIs](08-04_apis.md) (Lesson 8.4)

[Module 8 overview](00_Module_overview.md)

Next: [Writing reliable tools](08-06_reliable-tools.md) (Lesson 8.6)

# Lesson 8.3: Working with data: CSV, JSON, regex and SQL

Module 8: Scripting, automation and version control · about 160 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

Every morning a Northstar analyst ran a short script over the portal's SSH log to count failed logins. It reported three failures overnight, all low-risk, and the analyst moved on. The log actually held six. The script's pattern expected `Failed password for <name> from <address>`, so it never saw the lines that read `Failed password for invalid user admin from ...`. Those were exactly the lines an attacker produces when guessing account names that don't exist. The script didn't crash or warn. It quietly reported half the attack.

Security work runs on data: logs, exports from tools, inventories, alerts. Every detection, every count in an incident report and every chart in a briefing is only as good as the code that parsed the data underneath it. A parser that drops lines it doesn't understand hides the unusual lines, and unusual lines are where attacks show up. This lesson teaches you to read and write the common formats correctly, to pull fields out of log lines with regular expressions you have tested, to ask questions of the results with SQL, and to make your tools fail loudly and give the same answer every time.

## Before you start

This lesson has no required earlier lessons, but it leans on a few:

- Python basics from [Programming fundamentals](08-01_programming-basics.md) (Lesson 8.1): variables, lists, dictionaries, loops, functions, `import` and reading files with `with open(...)`. You need that lesson to write the module in Try it Part 8, which is optional without it. For everything else, being able to read the Python is enough: every other script is given to you complete.
- The SSH authentication log format from [Linux logging and auditing](../03_Linux_fundamentals/03-05_linux-logging.md) (Lesson 3.5): each line has a date and time without a year or time zone, the host name, `sshd[PID]`, and the event.
- Shell pipes and exit status from [The shell and the filesystem](../03_Linux_fundamentals/03-01_linux-shell.md) (Lesson 3.1): `$?` holds the last command's exit status, and 0 means success.
- Time zones from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6): a time zone is a clock's offset from Coordinated Universal Time (UTC).
- A terminal: your WSL2 Ubuntu 24.04 shell from Module 1, or the Ubuntu lab guest. Nothing here needs root once `jq` is installed. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3, jq 1.7.1) in November 2026.

You need `python3` (installed by default) and `jq` (`sudo apt install jq` if it's missing). Run the blocks in order in one terminal: each file a block reads comes from an earlier block. First, make the lesson folder:

**Linux**

```bash
# Make the lesson folder and move into it
mkdir -p ~/m8lab/data-formats && cd ~/m8lab/data-formats
```

**If you have not read one of these, this is enough to start:**

- [Programming fundamentals](08-01_programming-basics.md) (Lesson 8.1): A variable is a name for a value. A list holds values in order. A dictionary looks values up by key. A `for` loop repeats steps for each item. A function is a named, reusable block of code.

## What you'll be able to do

- Read and write CSV and JSON correctly in Python, and query JSON with `jq`.
- Write a regular expression with named groups that extracts fields from SSH and web log lines, and test it against lines it must and must not match.
- Load parsed records into an SQLite database from Python and answer questions with `SELECT`, `WHERE`, `GROUP BY` and `ORDER BY`.
- Handle a malformed input line with an exception, report it on standard error and signal it with an exit code.
- Make a tool's output deterministic, so two runs on the same input can be compared with `diff`.

## Structured formats

### The problem

Tools hand data to each other as text. A vulnerability scanner exports a spreadsheet, an asset inventory exports a list of hosts, an intrusion detection system writes one record per alert. If you treat that text as "words separated by commas," your script works on the first ten rows and breaks on the eleventh, the one where somebody typed a comma into a location field. Structured formats exist so that every program agrees where one field ends and the next begins.

### CSV

**CSV (comma-separated values)** is a text format for tables: one record per line, fields separated by commas, and an optional first line of column names called the **header row**. RFC 4180 describes the common form of it. It is an Informational RFC, not a standard, because CSV was in use for years before anyone wrote it down, and different programs still disagree on details.

The important rule is quoting. RFC 4180 says fields that contain line breaks, double quotes or commas should be enclosed in double quotes, and a double quote inside such a field is written as two double quotes. So this is one field, not two:

```
"Server room, rack 2"
```

Here is a small export from Northstar's asset inventory. This block creates it as `hosts.csv` with a heredoc: `cat > hosts.csv <<'EOF'` sends every line up to the line `EOF` into the file, and the quotes around `EOF` stop the shell from changing `$` signs or backslashes in between. Later blocks use the same trick with `PY` or `END` as the end marker.

**Linux**

```bash
# Write a small CSV file of hosts; one field holds a comma inside quotes (data: leave as is)
cat > hosts.csv <<'EOF'
hostname,ip,owner,location
ns-portal,10.20.40.10,IT,"Server room, rack 2"
mail,10.20.40.25,IT,"Server room, rack 2"
ws,10.20.30.70,jlee,Lab 3
EOF
```

### Worked example: splitting on commas versus the csv module

**Step 1: the naive way.** Split each line on commas. `python3 -c "..."` runs the Python code inside the quotes without saving a file.

**Linux**

```bash
# Run Python code given on the command line (-c): split each line on every comma
python3 -c "
for line in open('hosts.csv'):
    print(line.rstrip('\n').split(','))"
```

Output:

```text
['hostname', 'ip', 'owner', 'location']
['ns-portal', '10.20.40.10', 'IT', '"Server room', ' rack 2"']
['mail', '10.20.40.25', 'IT', '"Server room', ' rack 2"']
['ws', '10.20.30.70', 'jlee', 'Lab 3']
```

The header has four fields, but two of the rows now have five, and the quote marks have leaked into the data. Any code that reads "the fourth field" gets half a location.

**Step 2: the right way.** Python's `csv` module knows the quoting rules. `csv.DictReader` reads the header row and returns each record as a dictionary keyed by column name. The Python documentation says to open CSV files with `newline=''`, because otherwise line breaks inside quoted fields aren't handled correctly.

**Linux**

```bash
# Read the same file with the csv module, which understands the quoted field
python3 -c "
import csv
with open('hosts.csv', newline='') as f:
    for row in csv.DictReader(f):
        print(row['hostname'], '|', row['location'])"
```

Output:

```text
ns-portal | Server room, rack 2
mail | Server room, rack 2
ws | Lab 3
```

Each location is whole, and the quotes are gone because they were syntax, not data. Writing works the same way in reverse: `csv.writer` and `csv.DictWriter` add quotes only where a field needs them.

### JSON

**JSON (JavaScript Object Notation)** is a text format for nested data, defined by RFC 8259 (Internet Standard 90). It has four simple value types (strings in double quotes, numbers, `true`/`false`, and `null`) and two containers. A **JSON object** is a set of name and value pairs in curly braces, `{"ip": "10.20.40.10"}`. An **array** is an ordered list of values in square brackets, `[1, 2, 3]`. RFC 8259 calls an object an unordered collection, so a program must not depend on the order of its members. JSON exchanged between systems that aren't part of one closed setup must be UTF-8.

JSON has no comments and no trailing commas: the grammar allows a comma only between two values. That strictness is useful. A file that is almost JSON is rejected instead of half-read. Python's `json` module is a little looser than the standard, though. By default it accepts `NaN`, `Infinity` and `-Infinity`, which RFC 8259 doesn't allow, and when an object repeats a name it keeps only the last value, without a warning. RFC 8259 says names SHOULD be unique, and two programs that handle a repeated name differently can read the same file two different ways.

Python's `json` module turns JSON into lists and dictionaries and back. This block creates `csv2json.py`, which converts the inventory:

**Linux**

```bash
# Write csv2json.py: read hosts.csv with the csv module and save the rows as JSON in hosts.json
cat > csv2json.py <<'PY'
import csv
import json

with open("hosts.csv", newline="") as f:
    hosts = list(csv.DictReader(f))

with open("hosts.json", "w") as f:
    json.dump(hosts, f, indent=2)
    f.write("\n")

print("wrote", len(hosts), "hosts")
PY
```

Run it and look at the result:

**Linux**

```bash
# Run it
python3 csv2json.py
# Show the JSON it wrote
cat hosts.json
```

Output:

```text
wrote 3 hosts
[
  {
    "hostname": "ns-portal",
    "ip": "10.20.40.10",
    "owner": "IT",
    "location": "Server room, rack 2"
  },
  {
    "hostname": "mail",
    "ip": "10.20.40.25",
    "owner": "IT",
    "location": "Server room, rack 2"
  },
  {
    "hostname": "ws",
    "ip": "10.20.30.70",
    "owner": "jlee",
    "location": "Lab 3"
  }
]
```

The file is an array of three objects. `json.dump` writes to an open file (`json.dumps` returns a string instead), `indent=2` lays it out with two-space indents, and `f.write("\n")` ends the file with a newline, which `json.dump` doesn't add. The comma inside the location is now just a character in a string, with no special meaning.

### Querying JSON with jq

**jq** is a command-line JSON processor: it reads JSON, runs a small filter program over it, and prints the result. Three filters cover most daily use. `.[]` steps into each element of an array. `select(condition)` passes an element through only if the condition is true. `.name` picks a field. The `-r` option prints strings without their JSON quotes, and `-c` prints each result on one line.

**Linux**

```bash
# For each host (.[]) whose owner is IT, print its hostname as raw text (-r: no quotes)
jq -r '.[] | select(.owner == "IT") | .hostname' hosts.json
# Count the items in the JSON array
jq 'length' hosts.json
# Print each host as a small object with only hostname and ip, one per line (-c: compact)
jq -c '.[] | {hostname, ip}' hosts.json
```

Output:

```text
ns-portal
mail
3
{"hostname":"ns-portal","ip":"10.20.40.10"}
{"hostname":"mail","ip":"10.20.40.25"}
{"hostname":"ws","ip":"10.20.30.70"}
```

Read the first filter left to right: for each host, keep it if the owner is IT, then print its host name. `length` on an array counts its elements, so the second prints 3. The third builds a new, smaller object per host (`{hostname, ip}` is short for `{hostname: .hostname, ip: .ip}`), which is how you trim a large export down to the fields you care about.

Strictness shows up when the input is broken. This block writes one object with a trailing comma to `bad.json`, then hands it to both tools. `2>&1` sends Python's error messages (standard error, covered in the last section) into the pipe along with normal output, and `tail -1` keeps only the last line:

**Linux**

```bash
# Write a JSON file with a trailing comma (invalid JSON)
printf '{"hostname": "ns-portal", "ip": "10.20.40.10",}\n' > bad.json
# Ask jq to parse and print it, then show jq's exit status
jq . bad.json; echo "exit=$?"
# Ask Python's json module to load it; keep only the last line of its error (2>&1 merges errors into the pipe)
python3 -c "import json; json.load(open('bad.json'))" 2>&1 | tail -1
```

Output:

```text
jq: parse error: Expected another key-value pair at line 1, column 47
exit=5
json.decoder.JSONDecodeError: Expecting property name enclosed in double quotes: line 1 column 47 (char 46)
```

Both tools refuse the file, name the exact column, and signal failure. A different Python version may word its message differently; the column is what matters. That's the behavior you want from your own tools too, and it's the subject of the last section.

### Check your understanding

1. Explain to a classmate how RFC 4180 says to write the field `Lab 3, "north" door` in a CSV file, and why each change is needed.
2. Why does `line.split(',')` fail on `hosts.csv`, and what does `csv.DictReader` do differently?
3. Explain to a classmate how to build a `jq` filter, piece by piece, that prints the IP address of every host in `hosts.json` located in `Lab 3`.

## Regex and SQL

### The problem

Logs aren't CSV or JSON. An SSH log line and a web server log line are free text with a fixed shape, and the shape changes slightly from one kind of event to the next. To count, sort or store them you first have to pull out the fields. Then, once you have hundreds of thousands of records, you need a way to ask questions like "which addresses caused more than two errors?" without writing a new loop every time.

### Regular expressions

A **regular expression** (regex) is a pattern that describes a set of strings, used to test whether text has a certain shape and to extract parts of it. You met simple patterns with `grep` in [The shell and the filesystem](../03_Linux_fundamentals/03-01_linux-shell.md) (Lesson 3.1). Python's `re` module adds the pieces you need for parsing:

- `\d` matches a digit, `\w` matches a word character (a letter, digit or underscore), `\S` matches any character that isn't whitespace, and `+` means "one or more of the previous thing." `*` means zero or more, `{2}` exactly two and `{1,2}` one or two.
- Square brackets make a character class that matches one character from a set: `[A-Z]` is one capital letter, and `[^...]` with a caret first means any character not in the set. `Failed|Accepted` matches either word (this is called alternation). A backslash makes a special character literal: `\[` is a real `[`, and `\.` is a real dot, because a bare `.` matches any character.
- `^` anchors the pattern to the start of the string and `$` to the end. An **anchor** matches a position rather than a character; it stops the pattern from matching somewhere in the middle of a line by accident.
- A **named group**, written `(?P<name>...)`, captures the text matched inside the parentheses and lets you retrieve it by name: `m["ip"]` or `m.group("ip")`. Plain parentheses `(...)` capture too, numbered from the left: `m.group(1)` is the first.
- `(...)?` makes a part optional.
- `re.match` tries the pattern at the start of the string; `re.search` looks anywhere in it; `re.fullmatch` succeeds only if the whole string matches. `re.compile` turns a pattern into a reusable pattern object with the same `.match` and `.search` methods. (Python 3.15 added the name `prefixmatch` and soft-deprecated `match`, which still works; the Python 3.12 in WSL2 and the lab guest has only `match`.)

Write patterns as raw strings, `r"..."`, so Python leaves the backslashes alone for `re` to read. One surprise in Python: `\d` and `\w` match any Unicode digit or letter, not only ASCII ones, so `\d+` also accepts digits from other writing systems. Write `[0-9]` or pass the `re.ASCII` flag when only ASCII digits are valid, as in a port number.

### Worked example: the naive SSH pattern

Here is the overnight log from the start of this lesson. It is sample data written for this course, using documentation addresses (RFC 5737) that never belong to real computers. This block creates it as `auth.log`:

**Linux**

```bash
# Write the sample SSH log this lesson parses (data: leave as is)
cat > auth.log <<'EOF'
Oct 28 02:31:05 ns-portal sshd[2210]: Failed password for invalid user admin from 203.0.113.45 port 51122 ssh2
Oct 28 02:31:09 ns-portal sshd[2212]: Failed password for invalid user admin from 203.0.113.45 port 51130 ssh2
Oct 28 02:31:14 ns-portal sshd[2215]: Failed password for root from 203.0.113.45 port 51141 ssh2
Oct 28 02:31:20 ns-portal sshd[2219]: Failed password for invalid user test from 203.0.113.45 port 51150 ssh2
Oct 28 02:31:26 ns-portal sshd[2222]: Failed password for root from 203.0.113.45 port 51163 ssh2
Oct 28 02:33:40 ns-portal sshd[2290]: Failed password for jlee from 198.51.100.23 port 40112 ssh2
Oct 28 02:33:52 ns-portal sshd[2291]: Accepted password for jlee from 198.51.100.23 port 40118 ssh2
Oct 28 08:02:17 ns-portal sshd[3105]: Accepted publickey for jdoe from 10.20.30.70 port 50514 ssh2: ED25519 SHA256:7mZq3f1kL0bVt2cXr9sYw4uEo8pNdA6hJgK5iR1TxQc
EOF
```

This block creates the analyst's script, `naive_auth.py`:

**Linux**

```bash
# Write naive_auth.py: the analyst's first regex that counts failed logins
cat > naive_auth.py <<'PY'
import re

naive = re.compile(r"Failed password for (\w+) from (\S+)")

found = 0
for line in open("auth.log"):
    m = naive.search(line)
    if m:
        found += 1
        print(m.group(1), m.group(2))
print("matched", found, "failed logins")
PY
```

Run it, and count the failure lines with `grep` for comparison:

**Linux**

```bash
# Run it
python3 naive_auth.py
# Count the failure lines with grep to compare
grep -c "Failed password" auth.log
```

Output:

```text
root 203.0.113.45
root 203.0.113.45
jlee 198.51.100.23
matched 3 failed logins
6
```

`grep` counts six failures; the script finds three. On the `invalid user` lines, `(\w+)` matches `invalid`, then the pattern needs ` from`, but the text says ` user`. No match, so the line is skipped without a word. All three lost lines are the attacker guessing names that don't exist.

### Worked example: a tested pattern with named groups

This block creates a module, `logparse.py`, that holds a pattern for each log type. Splitting the string over several lines is just for readability; Python joins adjacent strings.

**Linux**

```bash
# Write logparse.py: the AUTH regex for SSH log lines (and ACCESS for web logs), explained in the text below
cat > logparse.py <<'PY'
import re

AUTH = re.compile(
    r"^(?P<month>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<time>\d\d:\d\d:\d\d) "
    r"(?P<host>\S+) sshd\[(?P<pid>\d+)\]: "
    r"(?P<result>Failed|Accepted) (?P<method>\S+) for "
    r"(?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)

ACCESS = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<request>[^"]*)" (?P<status>\d{3}) (?P<size>\d+|-) '
    r'"(?P<referer>[^"]*)" "(?P<agent>[^"]*)"$'
)
PY
```

The picture lines up one SSH line with the groups in `AUTH`: each box is what a named group captures, and the gray words are text the pattern requires.

![One SSH log line split by the AUTH pattern's named groups. Oct is month, 28 is day, 02:31:05 is time, ns-portal is host, 2210 is pid, Failed is result, password is method, the optional words invalid user fill the invalid group, admin is user, 203.0.113.45 is ip and 51122 is port. The literal text between them, such as the word sshd, the brackets around the process number, for, from and port, has to be there for the line to match.](assets/08-03-named-groups.svg)

Walk through `AUTH`. ` +` before the day allows one or more spaces, because syslog pads single-digit days (`Oct  3`). `sshd\[` needs a backslash because `[` is special in a regex. `(?P<invalid>invalid user )?` is the fix: the words are optional, and the group records whether they were there. `[^\]]+` in `ACCESS` means "one or more characters that aren't `]`", and `[^"]*` means "anything up to the next double quote", which is how the pattern finds the end of a quoted field.

**Linux**

```bash
# Run AUTH against every line of auth.log and print what it captured
python3 -c "
from logparse import AUTH
for line in open('auth.log'):
    m = AUTH.match(line)
    print(m['result'], m['user'], m['ip'], bool(m['invalid']))"
```

Output:

```text
Failed admin 203.0.113.45 True
Failed admin 203.0.113.45 True
Failed root 203.0.113.45 False
Failed test 203.0.113.45 True
Failed root 203.0.113.45 False
Failed jlee 198.51.100.23 False
Accepted jlee 198.51.100.23 False
Accepted jdoe 10.20.30.70 False
```

All eight lines parse, and the `invalid` column now tells you which attempts targeted accounts that don't exist. An optional group that didn't take part in the match gives `None`, so `bool(...)` prints `False` for it and `True` when the words were there.

A pattern is code, so test it. The useful tests are lines it must match (including awkward ones such as a padded day) and lines it must not match (a different event from the same program, and a line cut off partway). `python3 - <<'END'` runs a program that the heredoc feeds in, again without saving a file:

**Linux**

```bash
# Feed Python a script on standard input (- means read the program from stdin): test AUTH on chosen lines
python3 - <<'END'
from logparse import AUTH
tests = [
    ("Oct 28 02:31:05 ns-portal sshd[2210]: Failed password for invalid user admin from 203.0.113.45 port 51122 ssh2", True),
    ("Oct  3 07:00:01 ns-portal sshd[901]: Accepted publickey for jdoe from 10.20.30.70 port 50514 ssh2", True),
    ("Oct 28 02:33:52 ns-portal sshd[2291]: pam_unix(sshd:session): session opened for user jlee(uid=1004) by (uid=0)", False),
    ("Oct 28 02:31:05 ns-portal sshd[2210]: Failed password for invalid user admin from 203.0.11", False),
]
for line, expected in tests:
    got = AUTH.match(line) is not None
    print("ok  " if got == expected else "FAIL", expected, line[:60])
END
```

Output:

```text
ok   True Oct 28 02:31:05 ns-portal sshd[2210]: Failed password for in
ok   True Oct  3 07:00:01 ns-portal sshd[901]: Accepted publickey for 
ok   False Oct 28 02:33:52 ns-portal sshd[2291]: pam_unix(sshd:session)
ok   False Oct 28 02:31:05 ns-portal sshd[2210]: Failed password for in
```

Four for four. When you meet a new line shape in a real log, add it to this list before you change the pattern. [Writing reliable tools](08-06_reliable-tools.md) (Lesson 8.6) turns lists like this into proper unit tests.

### Worked example: web logs, where splitting on spaces lies

The portal's web server writes the **combined log format**, defined in the Apache HTTP Server documentation: client address, identity (almost always `-`), authenticated user, time in square brackets, the request line in quotes, status code, response size, then the Referer and User-Agent headers in quotes. This block creates `access.log`, again sample data:

**Linux**

```bash
# Write the sample web server access log (data: leave as is)
cat > access.log <<'EOF'
10.20.30.70 - - [28/Oct/2026:09:20:11 -0700] "GET /reports/q3 HTTP/1.1" 200 5123 "-" "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0"
10.20.30.70 - - [28/Oct/2026:09:20:12 -0700] "GET /static/site.css HTTP/1.1" 200 1890 "https://portal.lab.test/reports/q3" "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0"
198.51.100.23 - - [28/Oct/2026:09:31:40 -0700] "GET /login HTTP/1.1" 200 2210 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
203.0.113.45 - - [28/Oct/2026:09:41:02 -0700] "GET /.env HTTP/1.1" 404 162 "-" "curl/7.81.0"
203.0.113.45 - - [28/Oct/2026:09:41:03 -0700] "GET /wp-login.php HTTP/1.1" 404 162 "-" "curl/7.81.0"
203.0.113.45 - - [28/Oct/2026:09:41:05 -0700] "-" 400 0 "-" "-"
192.0.2.77 - - [28/Oct/2026:09:52:18 -0700] "POST /login HTTP/1.1" 401 310 "-" "python-requests/2.31.0"
192.0.2.77 - - [28/Oct/2026:09:52:19 -0700] "POST /login HTTP/1.1" 401 310 "-" "python-requests/2.31.0"
192.0.2.77 - - [28/Oct/2026:09:52:21 -0700] "POST /login HTTP/1.1" 401 310 "-" "python-requests/2.31.0"
10.20.30.71 - jdoe [28/Oct/2026:10:05:44 -0700] "GET /reports/q3?format=csv HTTP/1.1" 200 48211 "-" "Northstar Exporter, build 7 (internal)"
EOF
```

The tempting shortcut is `line.split()`, then "field 6 is the path, field 8 is the status and the last field is the user agent." This block creates `naive_access.py`, which does exactly that:

**Linux**

```bash
# Write naive_access.py: split each access log line on spaces and pick fields by position
cat > naive_access.py <<'PY'
for line in open("access.log"):
    fields = line.split()
    print(fields[0], fields[6], fields[8], fields[-1])
PY
```

Run it:

**Linux**

```bash
# Run it
python3 naive_access.py
```

Output:

```text
10.20.30.70 /reports/q3 200 Firefox/131.0"
10.20.30.70 /static/site.css 200 Firefox/131.0"
198.51.100.23 /login 200 x64)"
203.0.113.45 /.env 404 "curl/7.81.0"
203.0.113.45 /wp-login.php 404 "curl/7.81.0"
203.0.113.45 400 "-" "-"
192.0.2.77 /login 401 "python-requests/2.31.0"
192.0.2.77 /login 401 "python-requests/2.31.0"
192.0.2.77 /login 401 "python-requests/2.31.0"
10.20.30.71 /reports/q3?format=csv 200 (internal)"
```

Two kinds of damage. The user agents contain spaces, so "the last field" is a fragment like `x64)"`. Worse, look at the sixth line. A client sent something that wasn't a valid request, so the server logged the request as `"-"`. That line has fewer fields, the "path" comes out as `400` and the "status" as `"-"`. A count of 400 errors built on this code misses the one line that came from a scanner. The `ACCESS` pattern finds fields by their quotes and brackets instead of by counting spaces:

**Linux**

```bash
# Parse the access log with the ACCESS regex and print the named fields
python3 -c "
from logparse import ACCESS
for line in open('access.log'):
    m = ACCESS.match(line.rstrip('\n'))
    print(m['ip'], m['status'], repr(m['request']), '|', m['agent'])"
```

Output:

```text
10.20.30.70 200 'GET /reports/q3 HTTP/1.1' | Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0
10.20.30.70 200 'GET /static/site.css HTTP/1.1' | Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0
198.51.100.23 200 'GET /login HTTP/1.1' | Mozilla/5.0 (Windows NT 10.0; Win64; x64)
203.0.113.45 404 'GET /.env HTTP/1.1' | curl/7.81.0
203.0.113.45 404 'GET /wp-login.php HTTP/1.1' | curl/7.81.0
203.0.113.45 400 '-' | -
192.0.2.77 401 'POST /login HTTP/1.1' | python-requests/2.31.0
192.0.2.77 401 'POST /login HTTP/1.1' | python-requests/2.31.0
192.0.2.77 401 'POST /login HTTP/1.1' | python-requests/2.31.0
10.20.30.71 200 'GET /reports/q3?format=csv HTTP/1.1' | Northstar Exporter, build 7 (internal)
```

Every status and user agent is whole. (`repr()` prints the request with its quotes, so you can see the bad one was logged as a single `-`.) Note what the data now shows: 203.0.113.45 probed for a secrets file (`/.env`) and a WordPress login page, and 192.0.2.77 tried the login form three times in three seconds with a scripting library.

One limit: Apache writes a double quote that appears inside the request line or a header as `\"`. A client can send a user agent that contains a quote, and then `[^"]*` stops at that quote and the line doesn't match at all. Your tool must report a line like that rather than drop it, which is what the next section builds.

### Worked example: exporting to CSV and JSON

This block creates `export_access.py`, which parses the log once and writes both formats:

**Linux**

```bash
# Write export_access.py: parse the access log and save it as access.csv and access.json
cat > export_access.py <<'PY'
import csv
import json
from logparse import ACCESS

rows = []
for line in open("access.log"):
    m = ACCESS.match(line.rstrip("\n"))
    if m:
        rows.append({
            "ip": m["ip"],
            "time": m["time"],
            "request": m["request"],
            "status": int(m["status"]),
            "agent": m["agent"],
        })

with open("access.csv", "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=["ip", "time", "request", "status", "agent"])
    writer.writeheader()
    writer.writerows(rows)

with open("access.json", "w") as f:
    json.dump(rows, f, indent=2)
    f.write("\n")

print("exported", len(rows), "requests")
PY
```

(The `if m:` quietly drops lines that don't match. That's the bug from the start of this lesson, and the next section fixes it properly.)

**Linux**

```bash
# Run it
python3 export_access.py
# Show the CSV's last line with the carriage returns removed (tr -d '\r'; the csv module ends rows with CR LF)
tail -1 access.csv | tr -d '\r'
```

Output:

```text
exported 10 requests
10.20.30.71,28/Oct/2026:10:05:44 -0700,GET /reports/q3?format=csv HTTP/1.1,200,"Northstar Exporter, build 7 (internal)"
```

(Python's `csv` module ends every row with `\r\n`, the line ending RFC 4180 uses; `tr -d '\r'` drops the `\r` so the terminal shows the line plainly.) `csv.DictWriter` quoted the one field that contains a comma and left the rest alone. A line built with `','.join(row)` would leave that comma bare: five fields in, six out, the same split you saw with `hosts.csv`. Notice too that the export stores `status` as a number, `int(m["status"])`, so `jq` and SQL can compare it with `>=`:

**Linux**

```bash
# Print ip, status and request for every entry with status 400 or higher
jq -r '.[] | select(.status >= 400) | "\(.ip) \(.status) \(.request)"' access.json
# Keep error entries, group them by ip, and print each ip with its number of errors
jq 'map(select(.status >= 400)) | group_by(.ip) | map({ip: .[0].ip, errors: length})' access.json
```

Output:

```text
203.0.113.45 404 GET /.env HTTP/1.1
203.0.113.45 404 GET /wp-login.php HTTP/1.1
203.0.113.45 400 -
192.0.2.77 401 POST /login HTTP/1.1
192.0.2.77 401 POST /login HTTP/1.1
192.0.2.77 401 POST /login HTTP/1.1
[
  {
    "ip": "192.0.2.77",
    "errors": 3
  },
  {
    "ip": "203.0.113.45",
    "errors": 3
  }
]
```

`"\(.ip) ..."` inserts field values into a string. `group_by(.ip)` collects elements with the same address into separate arrays, and `length` counts each one.

### SQL

`jq` is excellent for quick looks, but questions get complicated fast. **SQL (Structured Query Language)** is the standard language for asking questions of data stored in tables. A **query** is one such question. The core clauses read almost like English:

- `SELECT ip, COUNT(*)`: the columns you want back. `COUNT(*)` counts rows.
- `FROM requests`: which table.
- `WHERE status BETWEEN 400 AND 499`: keep only rows that meet a condition, before grouping.
- `GROUP BY ip`: collapse rows with the same value into one row per value, so `COUNT(*)` counts per group.
- `HAVING COUNT(*) >= 2`: keep only groups that meet a condition, after grouping.
- `ORDER BY ...`: sort the result, smallest first unless you add `DESC` (descending, largest first). With several sort keys, `ORDER BY COUNT(*) DESC, ip` sorts by the count and uses the address only to break ties. Without `ORDER BY`, SQLite says the order of the rows is undefined, so never rely on it.

Two more statements build the table. `CREATE TABLE requests (ip TEXT, ...)` makes an empty table with named, typed columns, and `INSERT INTO requests VALUES (...)` adds a row. `BETWEEN 400 AND 499` includes both ends.

**SQLite** is a small database engine that keeps a whole database in a single file, or in memory. Python includes it as the `sqlite3` module, so you don't need a database server. Passing `":memory:"` to `sqlite3.connect` creates a temporary database that disappears when the connection is closed or the script ends.

### Worked example: which addresses misbehaved?

This block creates `query_access.py`, which loads the JSON export into a table and asks three questions:

**Linux**

```bash
# Write query_access.py: load access.json into an in-memory SQLite table and query it with SQL
cat > query_access.py <<'PY'
import json
import sqlite3

rows = json.load(open("access.json"))

db = sqlite3.connect(":memory:")
db.execute("CREATE TABLE requests (ip TEXT, time TEXT, request TEXT, status INTEGER, agent TEXT)")
db.executemany(
    "INSERT INTO requests VALUES (?, ?, ?, ?, ?)",
    [(r["ip"], r["time"], r["request"], r["status"], r["agent"]) for r in rows],
)

print("-- requests per source")
for ip, count in db.execute(
    "SELECT ip, COUNT(*) FROM requests GROUP BY ip ORDER BY COUNT(*) DESC, ip"
):
    print(ip, count)

print("-- client errors (4xx) per source, at least", 2)
for ip, count in db.execute(
    "SELECT ip, COUNT(*) FROM requests WHERE status BETWEEN ? AND ? "
    "GROUP BY ip HAVING COUNT(*) >= ? ORDER BY ip",
    (400, 499, 2),
):
    print(ip, count)

print("-- what did 203.0.113.45 ask for?")
for (request,) in db.execute(
    "SELECT request FROM requests WHERE ip = ? ORDER BY time", ("203.0.113.45",)
):
    print(request)
PY
```

**Linux**

```bash
# Run it
python3 query_access.py
```

Output:

```text
-- requests per source
192.0.2.77 3
203.0.113.45 3
10.20.30.70 2
10.20.30.71 1
198.51.100.23 1
-- client errors (4xx) per source, at least 2
192.0.2.77 3
203.0.113.45 3
-- what did 203.0.113.45 ask for?
GET /.env HTTP/1.1
GET /wp-login.php HTTP/1.1
-
```

Each `?` is a **placeholder**: a slot in the query that the database fills with a value you pass separately, as the second argument to `execute`. The Python documentation warns against using Python's string operations to assemble queries, because they are vulnerable to SQL injection attacks, and shows placeholders instead. Named placeholders such as `:ip`, filled from a dictionary, work the same way. You'll see exactly why in [Injection: when data becomes code](08-05_injection.md) (Lesson 8.5); for now, make it a habit.

A few Python pieces in the script: `db.execute` runs one statement and returns a cursor you can loop over, and each row comes back as a tuple. `for ip, count in ...` unpacks the two columns, and `for (request,) in ...` unpacks a one-column row (the comma makes it a one-item tuple). `executemany` runs the `INSERT` once per item of its list, and that list is built by a list comprehension: `[(r["ip"], ...) for r in rows]` evaluates the part before `for` once for each item in `rows` and collects the results.

One honest caveat: `ORDER BY time` sorted correctly here only because every line is from the same day. Times stored as `28/Oct/2026:09:41:02 -0700` sort as text, so a request on 1 November (`01/Nov/2026`) would sort before one on 28 October. The next section fixes that.

### Check your understanding

4. Why did the naive SSH pattern miss the `invalid user` lines, and why is that a security problem rather than just a bug?
5. In the `ACCESS` pattern, what does `"(?P<agent>[^"]*)"` match, and why does it handle user agents with spaces?
6. What is the difference between `WHERE` and `HAVING`? Which one would you use to keep only addresses with more than 100 requests?

## Errors and deterministic output

### The problem

Real logs are messy. A line gets cut in half when a log file is rotated mid-write, a program changes its message format after an update, or someone pastes two files together. A tool that meets a line it doesn't understand can do three things: crash, skip it silently, or skip it *and say so*. Only the third is safe for security work. And once your tool runs every morning, you'll want to compare today's answer with yesterday's, which only works if the same input always produces exactly the same output.

### Exceptions

An **exception** is Python's way of signaling that something went wrong while a program was running. When code raises an exception and nothing handles it, Python stops the program and prints a **traceback**: the chain of function calls that led to the error, ending with the exception's type and message.

`try`/`except` lets your code handle an exception instead of dying. Code in the `try` block runs; if it raises an exception of the type named in `except`, Python jumps to the `except` block. You can also raise your own: `raise ValueError("...")` signals "this value is wrong."

### Standard error and exit codes

Every program starts with two output streams. **Standard output (stdout)** is for results. **Standard error (stderr)** is for messages about the run: warnings, errors, progress. Keeping them apart means `> results.txt` captures only the results, while warnings still reach your screen or a separate file with `2>`. In Python, `print(..., file=sys.stderr)` writes to standard error.

A program's exit status (recap: the number `$?` shows after it ends, where 0 means success) is the third channel, and the one other programs and scripts check. Python's `sys.exit(n)` sets it. The Python documentation notes that Unix programs generally use 2 for command-line syntax errors and 1 for all other errors, and that the conventions beyond that are underdeveloped. So a tool should choose its codes and document them.

### Worked example: from crash to clear report

Suppose this morning's log, `auth-rotated.log`, is `auth.log` with two extra lines at the end: a session message from `sshd`, and a failure line cut off partway through the address. This block builds it from a copy of `auth.log` (`>>` adds to the end of a file instead of replacing it):

**Linux**

```bash
# Copy the log to auth-rotated.log
cp auth.log auth-rotated.log
# Append (>>) lines up to EOF, including messy ones, to the copy (data: leave as is)
cat >> auth-rotated.log <<'EOF'
Oct 28 08:02:17 ns-portal sshd[3105]: pam_unix(sshd:session): session opened for user jdoe(uid=1003) by (uid=0)
Oct 28 08:15:44 ns-portal sshd[3190]: Failed password for invalid user oracle from 203.0.11
EOF
```

**Step 1: the version that trusts its input.** This block creates `failed_v1.py`, which counts failures per address:

**Linux**

```bash
# Write failed_v1.py: count failures per address and trust every line to match
cat > failed_v1.py <<'PY'
import sys
from logparse import AUTH

counts = {}
for line in open(sys.argv[1]):
    if " sshd[" not in line or "Failed " not in line:
        continue
    m = AUTH.match(line)
    ip = m.group("ip")
    counts[ip] = counts.get(ip, 0) + 1

for ip, n in counts.items():
    print(ip, n)
PY
```

Run it on the rotated log:

**Linux**

```bash
# Run it on the rotated log and show the exit status
python3 failed_v1.py auth-rotated.log; echo "exit=$?"
```

Output:

```text
Traceback (most recent call last):
  File "/home/analyst/m8lab/data-formats/failed_v1.py", line 9, in <module>
    ip = m.group("ip")
         ^^^^^^^
AttributeError: 'NoneType' object has no attribute 'group'
exit=1
```

The `File` path is your own home folder, and the `^` marks point at the expression that failed. Read the traceback from the bottom. `AUTH.match` returned `None` (no match) for the truncated line, and `None` has no `.group`. The script died before printing any counts, so all six real failures (five from 203.0.113.45 and one from 198.51.100.23) were lost along with the one bad line. A crash is at least visible, but it turns one bad line into no report at all.

**Step 2: handle it, count it and report it.** This block creates `failed_logins.py`, which separates three cases: lines that aren't failures (ignored by design), failures that parse (counted) and lines that look like failures but don't parse (skipped, reported and reflected in the exit code).

**Linux**

```bash
# Write failed_logins.py: the careful version, with skipped-line warnings on standard error and documented exit codes
cat > failed_logins.py <<'PY'
import sys
from logparse import AUTH


def parse_failure(line):
    """Return the source IP of a failed SSH login, or None for other lines."""
    if " sshd[" not in line or "Failed " not in line:
        return None
    m = AUTH.match(line)
    if m is None:
        raise ValueError("looks like an sshd failure but does not parse")
    return m.group("ip")


def main():
    if len(sys.argv) != 2:
        print("usage: failed_logins.py AUTH_LOG", file=sys.stderr)
        return 2
    counts = {}
    skipped = 0
    try:
        with open(sys.argv[1]) as f:
            for number, line in enumerate(f, start=1):
                try:
                    ip = parse_failure(line)
                except ValueError as err:
                    skipped += 1
                    print(f"line {number}: skipped: {err}: {line.strip()!r}", file=sys.stderr)
                    continue
                if ip is not None:
                    counts[ip] = counts.get(ip, 0) + 1
    except OSError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1

    for ip, n in sorted(counts.items(), key=lambda item: (-item[1], item[0])):
        print(ip, n)
    if skipped:
        print(f"warning: {skipped} line(s) skipped", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
PY
```

The tool's exit codes are its contract: 0 means a clean run, 1 means it couldn't read the input, 2 means it was called wrongly, and 3 means it produced results but skipped lines. `OSError` is the exception Python raises for file problems such as a missing file or no permission.

A few other pieces: `sys.argv` is the list of words on the command line, with the script name first, so a correct call has two. `enumerate(f, start=1)` hands over each line with its number, counting from 1. `except ValueError as err` keeps the exception in `err` so its message can be printed. Strings written `f"..."` are f-strings: Python replaces each `{...}` with the value inside, and `!r` shows that value with its quotes and escape codes, so odd characters in a hostile line stay visible. `main()` returns the exit code and `sys.exit(main())` hands it to the shell. `if __name__ == "__main__":` is true only when you run the file directly, so another script can import `parse_failure` without starting the tool.

**Linux**

```bash
# Run it: counts to counts.txt, warnings to skipped.txt (2>), then show the exit status
python3 failed_logins.py auth-rotated.log > counts.txt 2> skipped.txt; echo "exit=$?"
# Show the counts
cat counts.txt
# Show the skipped-line warnings
cat skipped.txt
```

Output:

```text
exit=3
203.0.113.45 5
198.51.100.23 1
line 10: skipped: looks like an sshd failure but does not parse: 'Oct 28 08:15:44 ns-portal sshd[3190]: Failed password for invalid user oracle from 203.0.11'
warning: 1 line(s) skipped
```

The counts went to one file and the warnings to another. The exit status 3 tells a calling script "results, but incomplete," and the warning names the line number and shows the line so a person can look. The `pam_unix` session line wasn't reported, because it isn't a failure line at all.

The other codes, each from a real run:

**Linux**

```bash
# A missing file: show the exit status
python3 failed_logins.py missing.log; echo "exit=$?"
# No argument: show the exit status
python3 failed_logins.py; echo "exit=$?"
# A clean log: show the exit status
python3 failed_logins.py auth.log; echo "exit=$?"
```

Output:

```text
error: [Errno 2] No such file or directory: 'missing.log'
exit=1
usage: failed_logins.py AUTH_LOG
exit=2
203.0.113.45 5
198.51.100.23 1
exit=0
```

### Deterministic output

A tool has **deterministic output** when the same input always produces exactly the same output, byte for byte. That property is what lets you `diff` two runs, store results in version control, and write a test that says "for this sample log, expect exactly this."

Three things commonly break it:

- **Unordered collections.** A Python set has no defined order, and Python salts the hashes of strings with a random value each time it starts (the `PYTHONHASHSEED` setting controls this). So the order you see can change between runs. Rows from an SQL query without `ORDER BY` are the same: their order is undefined.
- **Local times.** A timestamp in local time with no offset is ambiguous, and local times from servers in different zones don't sort together.
- **Ties.** Sorting by count alone leaves the order of equal counts to chance. Add a second key, such as the address.

### Worked example: same input, different output

This block creates `set_order.py`, which prints the same four addresses twice, once straight from a set and once sorted:

**Linux**

```bash
# Write set_order.py: print a set of four addresses as a list
cat > set_order.py <<'PY'
sources = {"203.0.113.45", "198.51.100.23", "192.0.2.77", "10.20.30.70"}
print(list(sources))
print(sorted(sources))
PY
```

Run it three times:

**Linux**

```bash
# Run it three times to see whether the order changes
for i in 1 2 3; do python3 set_order.py; done
```

Output:

```text
['10.20.30.70', '198.51.100.23', '192.0.2.77', '203.0.113.45']
['10.20.30.70', '192.0.2.77', '198.51.100.23', '203.0.113.45']
['203.0.113.45', '198.51.100.23', '192.0.2.77', '10.20.30.70']
['10.20.30.70', '192.0.2.77', '198.51.100.23', '203.0.113.45']
['192.0.2.77', '10.20.30.70', '198.51.100.23', '203.0.113.45']
['10.20.30.70', '192.0.2.77', '198.51.100.23', '203.0.113.45']
```

The set's line usually changes from run to run, while the sorted line is identical every time. (Your set orders will differ, and two runs can match by chance. You can't predict it, which is the point.) This is why `failed_logins.py` sorts with `key=lambda item: (-item[1], item[0])`: highest count first, then by address to break ties. `key=` gives `sorted` a function to call on each item, and `lambda` writes a small unnamed function in place: here it turns each (address, count) pair into (minus the count, address), and Python sorts those tuples.

For time, convert to UTC and write it in ISO 8601 form, `YYYY-MM-DDTHH:MM:SSZ`, which sorts correctly as plain text. The web log carries its offset, so Python can do it exactly (`%z` reads the `-0700`). This block creates `to_utc.py`:

**Linux**

```bash
# Write to_utc.py: turn a local timestamp with an offset into UTC
cat > to_utc.py <<'PY'
from datetime import datetime, timezone

stamp = "28/Oct/2026:09:41:02 -0700"
local = datetime.strptime(stamp, "%d/%b/%Y:%H:%M:%S %z")
utc = local.astimezone(timezone.utc)
print(local.isoformat())
print(utc.isoformat())
print(utc.strftime("%Y-%m-%dT%H:%M:%SZ"))
PY
```

Run it:

**Linux**

```bash
# Run it
python3 to_utc.py
```

Output:

```text
2026-10-28T09:41:02-07:00
2026-10-28T16:41:02+00:00
2026-10-28T16:41:02Z
```

`strptime` reads text using a format: `%d` is the day, `%b` the short month name, `%Y` the year, `%H:%M:%S` the time and `%z` the offset. `astimezone(timezone.utc)` converts to UTC, `isoformat()` prints the ISO 8601 form with its offset, and `strftime` writes the form ending in `Z`, which marks UTC.

The SSH log has neither a year nor an offset, as you saw in Linux logging and auditing. A tool can't guess those: it must take them as inputs (for example, the year and the server's offset as command-line options) and say in its output which values it assumed.

Finally, prove determinism the way a reviewer would:

**Linux**

```bash
# Run the tool once, saving its output
python3 failed_logins.py auth.log > run1.txt
# Run it again into a second file
python3 failed_logins.py auth.log > run2.txt
# Compare the two runs; print identical only if diff found no difference
diff run1.txt run2.txt && echo identical
```

Output:

```text
identical
```

`diff` prints nothing and succeeds when files match, so `&& echo identical` runs.

### Check your understanding

7. After `failed_v1.py` crashed on one bad line, a colleague proposes skipping bad lines silently. Explain why that's a poor fix and what to do instead.
8. A cron job runs `failed_logins.py` and emails the output only if the exit status isn't 0. Which exit status will it see for `auth-rotated.log`, and what should the email say?
9. Two runs of a tool on the same file produce the same addresses in different orders. Name two likely causes and the fix for each.

## Common mistakes

**Splitting structured text by hand.** `split(',')` on CSV and `split()` on web logs both work until a field contains the separator. Use the `csv` module for CSV, `json` for JSON, and a pattern that finds fields by their delimiters (quotes, brackets) for logs.

**Trusting a pattern you haven't tested on odd lines.** The naive SSH pattern looked right and missed half the failures. Keep a list of real lines your pattern must match and must not match, including the awkward ones, and run it every time you change the pattern.

**Treating "no match" as "nothing to see."** A line your parser can't read is a finding, not noise. Count it, write it to standard error and set a non-zero exit code. Silence is how attacks hide in your own tooling.

**Sorting addresses and times as text.** As text, `10.20.30.100` sorts before `10.20.30.9`, and `28/Oct` times don't sort across months. Sort addresses with `sorted(addresses, key=ipaddress.ip_address)` after `import ipaddress`: the standard `ipaddress` module turns each string into an address object that compares by number. Convert times to UTC in ISO 8601 form first.

**Building SQL with string formatting.** `f"... WHERE ip = '{ip}'"` works on clean input and fails dangerously on hostile input. Use `?` placeholders every time, even in quick scripts. [Injection: when data becomes code](08-05_injection.md) (Lesson 8.5) shows the attack.

## Try it

This takes about 40 minutes. Work in `~/m8lab/data-formats` with the files the lesson's blocks created: `auth.log`, `auth-rotated.log`, `logparse.py` and `failed_logins.py`. If any is missing, run the lesson's blocks again in order first. Each part says what it practices, what to do, what you should see and what to check if you see something else. Everything runs as your ordinary user, and the results are the same in WSL2 and in the Ubuntu lab guest.

Parts 3 and 4 need `jq`. If `jq --version` says the command isn't found, install it. This command changes the system; run it only in WSL2 or the lab guest:

**Linux**
```
# Install jq
sudo apt install jq
```

If you can't install software, do the other parts and read the answers for parts 3 and 4. Part 5 doesn't need the `sqlite3` command-line program: Python's own `sqlite3` module does the work.

**Part 1: parse the log into JSON and CSV.**

Purpose: pull fields out with the named groups in `AUTH`, then write the records with the `json` and `csv` modules instead of by hand.

Do: create `failures.py`, run it, and look at the start of the CSV.

**Linux**

```bash
# Write failures.py: parse every failure from auth.log and save them as failures.csv and failures.json
cat > failures.py <<'PY'
import csv
import json
from logparse import AUTH

rows = []
with open("auth.log") as f:
    for line in f:
        m = AUTH.match(line)
        if m and m["result"] == "Failed":
            rows.append({"user": m["user"], "ip": m["ip"], "invalid": bool(m["invalid"])})

with open("failures.json", "w") as f:
    json.dump(rows, f, indent=2)
    f.write("\n")

with open("failures.csv", "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=["user", "ip", "invalid"])
    writer.writeheader()
    writer.writerows(rows)

print("wrote", len(rows), "failures")
PY
# Run it
python3 failures.py
# Show the first 3 CSV lines without carriage returns
head -3 failures.csv | tr -d '\r'
```

Expected: the script says it wrote 6 failures, one for each `Failed password` line `grep` counted earlier. The CSV starts with the header row `user,ip,invalid`.

If it differs: `ModuleNotFoundError: No module named 'logparse'` or a `FileNotFoundError` means you aren't in `~/m8lab/data-formats` or skipped a lesson block: `cd` there and rerun. A count other than 6 means your `auth.log` isn't the lesson's: recreate it from the block in "Worked example: the naive SSH pattern".

**Part 2: test the pattern on new line shapes.**

Purpose: check a pattern against lines it must and must not match before you trust it on a new log.

Do: create `test_auth.py` and run it. Two lines are shapes the lesson didn't test that must match (a padded day with the `publickey` method, and a different method word). Two must not match (a different `sshd` event, and a failure line cut off before `port`).

**Linux**

```bash
# Write test_auth.py: four small tests of AUTH that print ok or FAIL, then how many failed
cat > test_auth.py <<'PY'
from logparse import AUTH

tests = [
    ("Oct  9 23:59:59 ns-portal sshd[77]: Failed publickey for jdoe from 192.0.2.10 port 4022 ssh2", True),
    ("Oct 28 02:40:00 ns-portal sshd[2300]: Failed none for invalid user guest from 203.0.113.45 port 51200 ssh2", True),
    ("Oct 28 02:31:30 ns-portal sshd[2230]: Connection closed by invalid user admin 203.0.113.45 port 51170", False),
    ("Oct 28 02:31:31 ns-portal sshd[2231]: Failed password for root from 203.0.113.45", False),
]
failed = 0
for line, expected in tests:
    got = AUTH.match(line) is not None
    if got != expected:
        failed += 1
    print("ok  " if got == expected else "FAIL", expected, line[:60])
print(failed, "failed")
PY
# Run the tests
python3 test_auth.py
```

Expected: four lines that start with `ok`, then `0 failed`.

If it differs: a `FAIL` line means the pattern and your expectation disagree. Decide which one is wrong before you change anything, and never change an expectation just to make a test pass.

**Part 3: count with a jq filter.**

Purpose: answer a question about JSON with `jq` alone.

Do: count the failures that targeted accounts that don't exist. The outer square brackets collect the selected elements into a new array, so `length` can count them.

**Linux**

```bash
# Count failures marked invalid (invalid user)
jq '[.[] | select(.invalid)] | length' failures.json
```

Expected: one number, the count of `invalid user` failures.

If it differs: `jq: command not found` means `jq` isn't installed (see the note above). A result of 6 means `select(...)` is missing, or part 1 didn't store `bool(m["invalid"])`.

**Part 4: combine jq with shell tools.**

Purpose: feed `jq` output into a pipeline. `-r` prints the addresses without quotes, and `uniq -c` counts runs of identical lines that sit next to each other, which is why `sort` comes first.

Do:

**Linux**

```bash
# Print each failure's ip, sort, and count each address
jq -r '.[].ip' failures.json | sort | uniq -c
```

Expected: one line per source address, with its number of failures in front.

If it differs: the same address on two lines means `sort` is missing, because `uniq` only merges neighboring lines.

**Part 5: ask SQLite.**

Purpose: load records with `?` placeholders and answer a question with `GROUP BY` and `ORDER BY`, ties broken by name.

Do: create `failures_sql.py` and run it.

**Linux**

```bash
# Write failures_sql.py: load failures.json into SQLite and count failures per user with SQL
cat > failures_sql.py <<'PY'
import json
import sqlite3

with open("failures.json") as f:
    rows = json.load(f)

db = sqlite3.connect(":memory:")
db.execute("CREATE TABLE failures (user TEXT, ip TEXT, invalid INTEGER)")
db.executemany(
    "INSERT INTO failures VALUES (?, ?, ?)",
    [(r["user"], r["ip"], r["invalid"]) for r in rows],
)
for user, count in db.execute(
    "SELECT user, COUNT(*) FROM failures GROUP BY user ORDER BY COUNT(*) DESC, user"
):
    print(user, count)
db.close()
PY
# Run it
python3 failures_sql.py
```

Expected: four lines of user and count, highest count first, equal counts in alphabetical order.

If it differs: equal counts in another order means the second sort key `user` is missing; lowest first means `DESC` is missing. `sqlite3.OperationalError` points to a typo in the SQL text.

**Part 6: handle a bad line.**

Purpose: see a malformed line counted, reported on standard error and signaled with an exit code.

Do: copy `auth.log`, append the truncated last line of `auth-rotated.log`, and run `failed_logins.py` on the copy with the two output streams going to separate files.

**Linux**

```bash
# Copy the clean log
cp auth.log auth-copy.log
# Append the rotated log's last line (a messy one) to the copy
tail -1 auth-rotated.log >> auth-copy.log
# Run the tool on the copy: counts and warnings to two files, then show the exit status
python3 failed_logins.py auth-copy.log > copy-counts.txt 2> copy-warnings.txt; echo "exit=$?"
# Show the counts
cat copy-counts.txt
# Show the warnings
cat copy-warnings.txt
```

Expected: `exit=3`, the counts in `copy-counts.txt` and the skipped-line messages in `copy-warnings.txt`.

If it differs: `exit=0` means the appended line parsed, so check that `tail -1 auth-rotated.log` prints the truncated `oracle` line. `exit=1` with `No such file or directory` means a file name is wrong.

**Part 7: prove the output is deterministic.**

Purpose: show that two runs on the same input give byte-for-byte the same result.

Do:

**Linux**

```bash
# Run the SQL script once
python3 failures_sql.py > sql1.txt
# Run it again
python3 failures_sql.py > sql2.txt
# Print identical if the two runs match
diff sql1.txt sql2.txt && echo identical
```

Expected: `identical`.

If it differs: `diff` shows the lines that moved. Look for output that isn't sorted, or a sort with no tie-breaker.

**Checkable result:** part 1 reports 6 failures; part 3 prints 3; part 4 shows 5 for 203.0.113.45 and 1 for 198.51.100.23; part 5 prints `admin 2`, `root 2`, `jlee 1`, `test 1` in that order; part 6 exits with 3; part 7 prints `identical`.

**Part 8: write it from blank.**

This part is optional if you haven't read [Programming fundamentals](08-01_programming-basics.md) (Lesson 8.1), because it asks you to write Python yourself. The Python in the rest of this lesson is there to be read and run as given.

Purpose: read JSON, match with a regular expression and write CSV in one small module that you wrote alone, checked by a test file down to the last byte.

Do: The rules for every write-it-from-blank part in this module are the same. Start from an empty file and type the code yourself. You may look at this lesson's worked examples and at Python's own documentation; don't paste from either, and don't ask an AI assistant to write it, because the point is to find out what you can produce alone. Run the test file early and often: its cases are the specification, and its first run should fail.

Write a module, `sshcsv.py`, with three functions.

- `read_messages(path)` opens a JSON file that holds an array of objects and returns a list with each object's `msg` value, in order, using `""` for an object that has no `msg`.
- `extract(messages)` returns a list of dictionaries, one for each message that is a complete `Failed password for [invalid user ]USER from ADDRESS port NUMBER ssh2` line, with the keys `user`, `src` and `port`. The port is an integer. The address is the one after the last ` from ` on the line, so a user name that itself contains ` from ` doesn't fool it. Other messages are skipped.
- `write_csv(rows, path)` writes those rows as CSV with the header `user,src,port`, sorted by `src`, then `user`, then `port`, with every line ending in a single newline character, so that the same rows always give the same bytes.

Work in `~/m8lab/data-formats`. Save the test file below as `check_sshcsv.py` there, exactly as printed. Read its cases before you write anything.

```python
#!/usr/bin/env python3
"""check_sshcsv.py: tests for sshcsv.py (Lesson 8.3, Try it Part 8).
Run it from the folder that holds sshcsv.py:  python3 check_sshcsv.py
It writes its test files in a temporary folder and removes them."""
import json, os, sys, tempfile

try:
    import sshcsv
except ImportError:
    sys.exit("FAIL  there is no sshcsv.py in this folder yet")

EVENTS = [
    {"host": "ns-portal", "msg": "Failed password for invalid user admin from 203.0.113.45 port 51122 ssh2"},
    {"host": "ns-portal", "msg": "Accepted password for jdoe from 10.20.30.70 port 50514 ssh2"},
    {"host": "ns-portal", "msg": "Failed password for root from 203.0.113.45 port 51141 ssh2"},
    {"host": "ns-portal", "msg": "Failed password for invalid user jdoe from 10.20.30.70 from 198.51.100.77 port 40022 ssh2"},
    {"host": "ns-portal", "msg": "Failed password for invalid user test from 2001:db8:5::9 port 41000 ssh2"},
    {"host": "ns-portal", "msg": "Failed password for root from 203"},
    {"host": "ns-portal"},
]
failed = 0


def check(name, got, want):
    global failed
    if got == want:
        print("PASS  " + name)
    else:
        failed += 1
        print("FAIL  %s:\n      got    %r\n      wanted %r" % (name, got, want))


with tempfile.TemporaryDirectory() as tmp:
    src, out = os.path.join(tmp, "events.json"), os.path.join(tmp, "failures.csv")
    with open(src, "w", encoding="utf-8") as f:
        json.dump(EVENTS, f)
    messages = sshcsv.read_messages(src)
    check("read_messages returns every msg, and '' where an event has none",
          messages, [e.get("msg", "") for e in EVENTS])
    rows = sshcsv.extract(messages)
    check("extract finds the four complete failures, in input order", rows, [
        {"user": "admin", "src": "203.0.113.45", "port": 51122},
        {"user": "root", "src": "203.0.113.45", "port": 51141},
        {"user": "jdoe from 10.20.30.70", "src": "198.51.100.77", "port": 40022},
        {"user": "test", "src": "2001:db8:5::9", "port": 41000},
    ])
    check("the port is a number, not text", [type(r["port"]) for r in rows], [int] * len(rows))
    check("a truncated line and an accepted login are not failures",
          sshcsv.extract(["Failed password for root from 203", "Accepted password for jdoe from 10.20.30.70 port 5 ssh2"]), [])
    sshcsv.write_csv(rows, out)
    with open(out, "rb") as f:
        data = f.read()
    check("write_csv: header, rows sorted by src then user, lines end with \\n only", data,
          b"user,src,port\n"
          b"jdoe from 10.20.30.70,198.51.100.77,40022\n"
          b"test,2001:db8:5::9,41000\n"
          b"admin,203.0.113.45,51122\n"
          b"root,203.0.113.45,51141\n")
    sshcsv.write_csv(list(reversed(rows)), out)
    with open(out, "rb") as f:
        check("write_csv gives the same bytes whatever order the rows arrive in", f.read(), data)
print("%d of 6 passed" % (6 - failed))
sys.exit(1 if failed else 0)
```

Run it once before you have written a line, then write `sshcsv.py` and run it until everything passes:

**Linux**

```bash
# Go to the lesson folder
cd ~/m8lab/data-formats
# Run the lesson's checker against your sshcsv.py
python3 check_sshcsv.py
```

Expected: the first run ends with `FAIL  there is no sshcsv.py in this folder yet`. When your code is right, the last line is `6 of 6 passed`. Note how many runs it took you and which case held out longest; that case is what to practice.

If it differs: If the `jdoe from 10.20.30.70` case fails, your pattern stops at the first ` from `. A greedy `.+` for the user name runs up to the last ` from ` instead. If the CSV case fails on a file that looks right, the difference is invisible: the `csv` module writes `\r\n` line endings unless you pass `lineterminator="\n"`, and the file must be opened with `newline=""`. If the port case fails, you returned the text `"51122"` instead of the number.

## Summary

- CSV quotes any field containing a comma, quote or line break; JSON is a strict format of objects, arrays and typed values. Read and write both with Python's `csv` and `json` modules, never by splitting.
- `jq` filters JSON on the command line: `.[]`, `select(...)`, field names, `group_by`, `length`.
- Regular expressions with anchors and named groups extract log fields by their shape. Test every pattern against lines it must and must not match.
- SQLite through Python's `sqlite3` module lets you query parsed records with `SELECT`, `WHERE`, `GROUP BY`, `HAVING` and `ORDER BY`, passing values through `?` placeholders.
- Handle bad input with exceptions: count and report skipped lines on standard error, and give results and errors different exit codes.
- Deterministic output needs explicit sorting with tie-breakers, UTC timestamps in ISO 8601 form, and no reliance on set or dictionary-from-set order.
- A parser that silently drops lines hides exactly the unusual lines attackers produce.

### Key terms

- **CSV (comma-separated values):** A text format for tables with one record per line and fields separated by commas, quoting any field that contains a comma, quote or line break.
- **Header row:** The first line of a CSV file, holding the column names.
- **JSON (JavaScript Object Notation):** A strict text format for nested data made of objects, arrays, strings, numbers, booleans and null.
- **JSON object:** An unordered set of name and value pairs in curly braces.
- **Array:** In JSON, an ordered list of values in square brackets.
- **jq:** A command-line program that filters and reshapes JSON.
- **Regular expression:** A pattern that describes a set of strings, used to test text's shape and extract parts of it.
- **Anchor:** A part of a regular expression, such as `^` or `$`, that matches a position rather than a character.
- **Named group:** A part of a regular expression, written `(?P<name>...)`, whose matched text can be retrieved by name.
- **Combined log format:** The common web server access log layout: client, identity, user, time, request line, status, size, Referer and User-Agent.
- **SQL (Structured Query Language):** The standard language for asking questions of data stored in tables.
- **Query:** One request to a database, such as a `SELECT` statement.
- **SQLite:** A small database engine that keeps a whole database in one file or in memory, built into Python as `sqlite3`.
- **Placeholder:** A `?` in a query that the database fills with a value passed separately from the query text.
- **Exception:** Python's signal that something went wrong while a program was running.
- **Traceback:** The report Python prints for an unhandled exception, showing the calls that led to it and the error.
- **Standard output (stdout):** The output stream a program uses for its results.
- **Standard error (stderr):** The separate output stream a program uses for warnings and error messages.
- **Deterministic output:** Output that is exactly the same every time a tool runs on the same input.

## Check your answers

1. `"Lab 3, ""north"" door"`. The field contains a comma and quotes, so it is enclosed in double quotes, and each quote inside it is doubled.
2. **Because `split` doesn't know about quoting.** It cuts at every comma, including the one inside `"Server room, rack 2"`, which gives those rows an extra field and leaves quote marks in the data. `csv.DictReader` follows the quoting rules, so the quoted field stays whole, and it also uses the header row to key each record by column name.
3. `jq -r '.[] | select(.location == "Lab 3") | .ip' hosts.json` prints `10.20.30.70`.
4. **`(\w+)` matched the word `invalid`, then the pattern expected ` from` but found ` user`.** So the whole line didn't match and was skipped without warning. It's a security problem because those lines are exactly what password guessing against non-existent accounts produces: the tool under-reported an attack and gave the analyst false confidence.
5. **A double quote, then any run of characters that aren't double quotes, then a closing double quote**, capturing the middle as `agent`. Spaces aren't special inside `[^"]*`, so the whole user agent is captured up to its closing quote, however many words it has.
6. **`WHERE` filters rows before grouping; `HAVING` filters groups after grouping**, so it can test `COUNT(*)`. To keep addresses with more than 100 requests, use `GROUP BY ip HAVING COUNT(*) > 100`.
7. **Because silence hides exactly the lines you most need to see.** A skipped line may be a new attack pattern, a format change that breaks every future count, or a tampered log. The safe behavior is to skip, count, report the line on standard error, and signal it with a non-zero exit code.
8. **Exit status 3.** The email should say the counts (5 failures from 203.0.113.45, 1 from 198.51.100.23) are incomplete because one line couldn't be parsed, and include that line so someone can look at it.
9. **Iterating over a set (or anything built from one)**, whose order changes between Python runs: fix by sorting explicitly. **Sorting on a key that ties**, such as count alone: fix by adding a tie-breaker such as the address. (Unsorted directory listings and local timestamps are other possible causes.)

**Try it answers.**

1. The script reports 6 failures, one for each `Failed password` line in `auth.log`, and the CSV's first line is the header `user,ip,invalid`, followed by one row per failure. Captured run:

    ```text
    wrote 6 failures
    user,ip,invalid
    admin,203.0.113.45,True
    admin,203.0.113.45,True
    ```

2. All four tests print `ok`, then `0 failed`. The padded day is handled by ` +`, any method word by `\S+`, and the two bad lines fail because the pattern needs `Failed` or `Accepted` after the PID and needs `port` after the address. Captured run:

    ```text
    ok   True Oct  9 23:59:59 ns-portal sshd[77]: Failed publickey for jdo
    ok   True Oct 28 02:40:00 ns-portal sshd[2300]: Failed none for invali
    ok   False Oct 28 02:31:30 ns-portal sshd[2230]: Connection closed by i
    ok   False Oct 28 02:31:31 ns-portal sshd[2231]: Failed password for ro
    0 failed
    ```

3. `jq '[.[] | select(.invalid)] | length' failures.json` prints `3`.
4. `jq -r '.[].ip' failures.json | sort | uniq -c` prints `1 198.51.100.23` and `5 203.0.113.45`.
5. The query `SELECT user, COUNT(*) FROM failures GROUP BY user ORDER BY COUNT(*) DESC, user` prints `admin 2`, `root 2`, `jlee 1`, `test 1`. `admin` and `root` tie at 2 and `jlee` and `test` tie at 1, so the second key, `user`, decides their order. Captured run:

    ```text
    admin 2
    root 2
    jlee 1
    test 1
    ```

6. The exit status is 3. The counts went to standard output and the `line 9: skipped: ...` and `warning: 1 line(s) skipped` messages went to standard error. (The line number is 9 because the copy has eight lines before it.) Captured run:

    ```text
    exit=3
    203.0.113.45 5
    198.51.100.23 1
    line 9: skipped: looks like an sshd failure but does not parse: 'Oct 28 08:15:44 ns-portal sshd[3190]: Failed password for invalid user oracle from 203.0.11'
    warning: 1 line(s) skipped
    ```

7. `identical`: the query sorts on every column it prints, so nothing is left to chance. Captured run:

    ```text
    identical
    ```

8. All six cases pass. One working answer is below. The pattern is anchored at both ends, so a truncated line can't match; `.+` is greedy, so the user name runs up to the last ` from `; and the sort key is a tuple, which is the tie-breaker deterministic output needs.

```python
"""sshcsv.py: failed SSH passwords from a JSON event file to a CSV table."""
import csv, json, re

FAILED = re.compile(r"^Failed password for (?:invalid user )?(?P<user>.+) from (?P<src>\S+) port (?P<port>\d+) ssh2$")


def read_messages(path):
    with open(path, encoding="utf-8") as f:
        events = json.load(f)
    return [event.get("msg", "") for event in events]


def extract(messages):
    rows = []
    for message in messages:
        m = FAILED.match(message)
        if m:
            rows.append({"user": m["user"], "src": m["src"], "port": int(m["port"])})
    return rows


def write_csv(rows, path):
    ordered = sorted(rows, key=lambda r: (r["src"], r["user"], r["port"]))
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["user", "src", "port"])
        for r in ordered:
            w.writerow([r["user"], r["src"], r["port"]])
```

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- [RFC 4180, Common Format and MIME Type for Comma-Separated Values (CSV) Files (Informational)](https://www.rfc-editor.org/rfc/rfc4180)
- [RFC 8259, The JavaScript Object Notation (JSON) Data Interchange Format (STD 90)](https://www.rfc-editor.org/rfc/rfc8259)
- [RFC 5737, IPv4 Address Blocks Reserved for Documentation](https://www.rfc-editor.org/rfc/rfc5737)
- [Python documentation, `csv`](https://docs.python.org/3/library/csv.html)
- [Python documentation, `json`](https://docs.python.org/3/library/json.html)
- [Python documentation, `re` (regular expressions)](https://docs.python.org/3/library/re.html)
- [Python documentation, `sqlite3` (placeholders and the SQL injection warning)](https://docs.python.org/3/library/sqlite3.html)
- [Python documentation, `sys.exit`](https://docs.python.org/3/library/sys.html#sys.exit)
- [Python documentation, command line and environment (`PYTHONHASHSEED`)](https://docs.python.org/3/using/cmdline.html)
- [Python documentation, `datetime` (`strptime` and `%z`)](https://docs.python.org/3/library/datetime.html)
- [Python documentation, `ipaddress`](https://docs.python.org/3/library/ipaddress.html)
- [Apache HTTP Server 2.4, Log Files (Common and Combined Log Format)](https://httpd.apache.org/docs/2.4/logs.html)
- [Apache HTTP Server 2.4, mod_log_config (escaping in format strings)](https://httpd.apache.org/docs/2.4/mod/mod_log_config.html)
- [jq 1.7 manual](https://jqlang.org/manual/v1.7/)
- [SQLite documentation, SELECT](https://www.sqlite.org/lang_select.html)
- [SQLite documentation, In-Memory Databases](https://www.sqlite.org/inmemorydb.html)

Further reading:

- [Python Regular Expression HOWTO](https://docs.python.org/3/howto/regex.html)

---

Previous: [Bash scripting](08-02_bash-scripting.md) (Lesson 8.2)

[Module 8 overview](00_Module_overview.md)

Next: [Talking to APIs](08-04_apis.md) (Lesson 8.4)

# Lesson 3.9: Reading Python and Bash scripts

Module 3: Linux fundamentals · about 90 minutes · status: reviewed · facts checked 2026-12-18

## Why this matters

From Module 4 on, almost every lab hands you a script before it asks you to run anything. [Routing and translation](../04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5) builds a router out of a ten-line shell script and starts a test web server written in Python. [HTTP and the web](../05_Core_network_services/05-03_http.md) (Lesson 5.3) gives you a small web portal in Python with a login form. [Proxies and load balancers](../06_Network_defenses/06-02_proxies.md) (Lesson 6.2) gives you a forward proxy whose whole security policy is one line of Python. You won't write programs until Module 8, but you will run these, and a security engineer never runs a script they can't explain.

Northstar Research has the same rule for its staff. Tomas, the junior analyst, inherited two files from an engineer who left: `lab.sh`, which "starts the test site", and `gate.py`, which "decides which names get through". His lead asks three questions before either one runs again. What does each script take in? What does it change or send out? And which single line decides what happens? This lesson teaches you to answer those questions about a script you didn't write, using only the shell you already know and a careful way of reading.

Reading isn't the same as writing. You don't need to remember how to spell a loop; you need to recognize one when you see it, follow it, and check your understanding by running the script, changing one thing and predicting the result before you look.

## Before you start

This lesson builds on:

- [The shell and the filesystem](03-01_linux-shell.md) (Lesson 3.1): commands and arguments, pipes, redirection with `>` and `2>`, quoting, exit status, and the here-document (`cat > file <<'EOF'`) that writes a file from the lines that follow.
- [Processes and services](03-04_linux-services.md) (Lesson 3.4): processes, process IDs, running a command in the background, and sending a signal with `kill`.
- [Shell environment, scheduling and archives](03-07_linux-ops.md) (Lesson 3.7): variables, `$PATH`, `sed` and `diff`.

Run the commands in your WSL2 Ubuntu 24.04 terminal from Module 1, or in your Ubuntu lab guest, as your ordinary account. Nothing here needs `sudo` or installs anything: `bash`, `python3`, `curl`, `grep`, `sed`, `diff`, `ss` and `ip` come with Ubuntu 24.04, and the two test servers listen on 127.0.0.1 only. Everything the lesson writes goes in one folder, `~/reading`. The outputs were captured on December 18, 2026 on Ubuntu 24.04.5 with Bash 5.2.21 and Python 3.12.3, the versions Ubuntu 24.04 ships. Process IDs, times, and the home folder in Python's error messages will differ on your machine.

**If you have not read one of these, this is enough to start:**

- [Processes and services](03-04_linux-services.md) (Lesson 3.4): A process is a running program, and its process ID (PID) is its number. `kill` with that number sends the process a signal, a short message from the system. By default the signal asks it to end cleanly.
- [Shell environment, scheduling and archives](03-07_linux-ops.md) (Lesson 3.7): `NAME=value` stores text in a variable, and `$NAME` puts it back. PATH is the variable that lists the folders searched for commands. `sed 's/old/new/'` replaces text. `diff` shows the lines that differ between two files.

## What you'll be able to do

- Read a Bash script and say what it takes in (arguments, defaults, files), what it runs in the background, and what it cleans up when it exits.
- Read a Python script and find its imports, its functions, where it starts, what it reads and what it writes.
- Find the one line that decides what a script does, and test that line on its own without starting the whole program.
- Predict the effect of changing one value, run the script to check, and read a Python traceback or a Bash error from the bottom up.

## Reading a Bash script

### The problem

A shell script is the commands you'd type, saved in a file so they run the same way every time. That makes it easy to read line by line, but a script also uses a few things you rarely type at a prompt: arguments, default values, functions, background processes and cleanup. Once you can spot those, most lab scripts in this course read like a recipe.

### The parts you'll meet

A **shell script** is a text file of shell commands. The Bash manual says that when you give Bash a file name, as in `bash lab.sh`, it reads and runs the commands from that file and then exits. If the first line starts with the two characters `#!`, that line is the **shebang**: it names the program that should run the file when you start it directly as `./lab.sh`. `#!/usr/bin/env bash` means "find `bash` on my PATH and use it". Running `bash lab.sh` ignores the shebang and doesn't need the file to be executable, which is why this course's labs always run scripts that way. Every other line that starts with `#` is a comment for the reader.

Arguments arrive as **positional parameters**. In `bash lab.sh 8732`, the script sees `8732` as `$1`; a second argument would be `$2`. The manual lists a few special ones you'll see often: `$0` is the script's own name, `$#` is how many arguments there are, `"$@"` is all of them, `$?` is the exit status of the last command, and `$!` is the process ID of the job most recently put in the background.

Four more pieces of syntax cover most of what remains:

- **`${1:-8731}`** means "the value of `$1`, or `8731` if `$1` is unset or empty". The manual calls this a default value. It's how a script gets sensible settings when you give it no arguments.
- **`$(command)`** is command substitution: the shell runs the command and puts its output in that place.
- **`&` at the end of a line** runs the command in the background. The manual says the shell doesn't wait for it and carries straight on. A background server keeps running until something stops it.
- **`name() { ...; }`** defines a **shell function**: a named group of commands you call like a command, with its own `$1`, `$2` for the arguments you pass it.

Two commands deal with errors and cleanup. `set -u`, as `help set` puts it, treats unset variables as an error, so a misspelled variable name stops the script instead of quietly becoming empty. `trap 'COMMAND' EXIT` registers a **trap**: `help trap` says a command set for EXIT runs when the shell exits. Lab scripts use it to stop the servers they started, even when something goes wrong halfway.

Finally, `if`, `for` and `while` work as their English meanings suggest. `if [ ! -d site ]; then ... fi` runs the middle part when there's no folder called `site` (`[` is the `test` command; `-d` means "is a directory" and `!` means "not"). `for page in / /secret.txt; do ... done` runs the middle part once for each word, with `$page` set to that word.

### Worked example: what does lab.sh do?

Start by building the folder and the files. The site gets one page, and a file that shouldn't be served is kept outside it. Then a here-document writes `lab.sh`. Read the script before you run it; the explanation follows the block.

**Linux**

```bash
# Make the lesson folder and, if that worked, move into it
mkdir -p ~/reading && cd ~/reading
# Make a tiny site folder with a home page, and keep one file outside the site
mkdir -p site && echo "Northstar lab portal" > site/index.html && echo "do not serve" > secret.txt
# Write lab.sh (up to SH): serve the site on 127.0.0.1, ask for two pages, stop the server
cat > lab.sh <<'SH'
#!/usr/bin/env bash
# lab.sh: serve ./site on 127.0.0.1, ask for two pages, then stop the server.
# usage: bash lab.sh [PORT]
set -u
PORT=${1:-8731}
LOG=web.log

fetch() {
    # print the path asked for and the status code the server answered
    code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT$1")
    echo "$1 -> $code"
}

if [ ! -d site ]; then
    echo "no site folder here; run lab.sh from the lesson folder" >&2
    exit 1
fi

python3 -m http.server --bind 127.0.0.1 --directory site "$PORT" 2>>"$LOG" &
pid=$!
trap 'kill "$pid"' EXIT

for try in 1 2 3 4 5 6 7 8 9 10; do
    curl -s -o /dev/null "http://127.0.0.1:$PORT/" && break
    sleep 0.5
done

for page in / /secret.txt; do
    fetch "$page"
done
echo "server process $pid answered on port $PORT"
SH
```

Read it top to bottom, the way the shell does, and sort each line into input, action or output:

1. **Inputs.** `PORT=${1:-8731}` takes the first argument, or 8731 without one. `LOG=web.log` is a fixed file name. The `if` block checks for the `site` folder and, if it's missing, prints a message to standard error (`>&2`) and stops with exit status 1.
2. **The background job.** The `python3 -m http.server` line starts Python's built-in web server, bound to 127.0.0.1, serving only the `site` folder, with its log appended to `web.log` (`2>>`). The `&` puts it in the background. `pid=$!` saves its process ID, and the `trap` line promises to `kill` that process when the script exits, however it exits.
3. **Waiting.** The first `for` loop tries up to ten times to fetch the home page, half a second apart. `&& break` leaves the loop as soon as one `curl` succeeds. The server takes a moment to start, and this loop is how the script avoids asking too early.
4. **Outputs.** The second `for` loop calls the `fetch` function once for `/` and once for `/secret.txt`. Inside `fetch`, `$1` is the path passed to it, not the script's first argument. `curl -s -o /dev/null -w '%{http_code}'` throws the page away and prints only the HTTP status code, and `$(...)` captures it into `code`. The last line reports the process ID and port.

So the line that matters for security is `--directory site`: it decides what the world can read. Now predict before you run: `/` should answer 200 (found), and `/secret.txt` should answer 404 (not found), because `secret.txt` sits outside `site`. Run it twice, once with no argument and once with a port, then check that the trap really stopped both servers:

**Linux**

```bash
# Go to the lesson folder
cd ~/reading
# Run the script with no argument, so PORT falls back to 8731
bash lab.sh
# Run it again with one argument: $1 is 8732
bash lab.sh 8732
# The trap stopped both servers: count the listening sockets on those ports (0)
ss -ltn | grep -c ':873[12] '
# The last two lines of the log: one line per request, written by the server to standard error
tail -n 2 web.log
```

Real output:

```text
/ -> 200
/secret.txt -> 404
server process 5739 answered on port 8731
/ -> 200
/secret.txt -> 404
server process 5749 answered on port 8732
0
127.0.0.1 - - [18/Dec/2026 03:50:37] code 404, message File not found
127.0.0.1 - - [18/Dec/2026 03:50:37] "GET /secret.txt HTTP/1.1" 404 -
```

The prediction held. Notice two things the script didn't tell you. The server writes two log lines for a 404, an explanation and then the request line. And the count of listening sockets is 0: the servers are gone even though the script never ran `kill` on a line of its own. That's the trap.

When you can't tell what a line does, ask Bash. `bash -n` reads a script and checks its syntax without running anything. `bash -x` runs it and prints each command, after the shell has filled in the variables, with a `+` in front:

**Linux**

```bash
# Go to the lesson folder
cd ~/reading
# Check the syntax only (-n reads the script but runs nothing)
bash -n lab.sh; echo "syntax check exit status: $?"
# Trace it (-x prints each command, after expansion, with a + in front, on standard error); keep the first 12 lines
bash -x lab.sh 8733 2>&1 | head -n 12
# Run it from another folder: the if line finds no site folder and stops the script
cd /tmp && bash ~/reading/lab.sh; echo "exit status: $?"
```

Real output:

```text
syntax check exit status: 0
+ set -u
+ PORT=8733
+ LOG=web.log
+ '[' '!' -d site ']'
+ pid=5765
+ trap 'kill "$pid"' EXIT
+ for try in 1 2 3 4 5 6 7 8 9 10
+ curl -s -o /dev/null http://127.0.0.1:8733/
+ python3 -m http.server --bind 127.0.0.1 --directory site 8733
+ break
+ for page in / /secret.txt
+ fetch /
no site folder here; run lab.sh from the lesson folder
exit status: 1
```

The trace shows `PORT=8733`, the argument that replaced the default, and the exact `python3` command line with the variables filled in. The background server's trace line came out after the first `curl`, because the two ran at the same time; your order may differ, and you may see a failed `curl` and a `sleep 0.5` before the `break` if the server was slow to start. The last command proves the `if` block works: from `/tmp` there's no `site` folder, so the script printed its message and exited with status 1 before starting anything.

### Check your understanding

1. A script contains `HOST=${2:-127.0.0.1}`. What is `HOST` when you run `bash script.sh 8080`, and what is it when you run `bash script.sh 8080 10.20.40.10`?
2. In `lab.sh`, what would change if you deleted the `trap` line and ran the script?
3. Inside the `fetch` function, `$1` is `/secret.txt`. Why isn't it the port number you passed to the script?

## Reading a Python script

### The problem

Python scripts in this course are longer than the shell scripts, and they use a different shape: definitions first, then the code that actually starts. If you read a Python file strictly top to bottom you'll spend most of your time on functions that haven't been called yet. Reading it well means finding where it starts, then following the calls.

### The parts you'll meet

- **Comments and docstrings.** The part of a line after `#` is a comment. Text in triple quotes (`"""..."""`) at the top of a file or a function is a **docstring**, the author's description. A good one includes a usage line, which tells you the inputs before you read any code.
- **Indentation is structure.** Python groups lines by how far they're indented, not with braces or `done`. Everything indented under a line ending in `:` belongs to it. When the indentation goes back out, that block has ended.
- **`import`** loads a module, a file of ready-made code. `import sys` gives the script `sys.argv`, the list of command-line arguments; `sys.argv[0]` is the script's name and `sys.argv[1]` is the first argument, like `$0` and `$1` in Bash. `import http.server` loads the web server classes from Python's standard library, which comes with Python.
- **`def name(...):`** defines a **function**. Nothing inside runs until something calls `name(...)`. `return` hands a value back to the caller.
- **`class Name(Base):`** defines a class, a template for objects; here it's how you plug your own code into a library. Python's documentation for `http.server.BaseHTTPRequestHandler` says a request with the method SPAM is handled by a method called `do_SPAM()`, so a class with a `do_GET` method answers GET requests. Inside those methods, `self.path` is the path that was asked for and `self.client_address` is the client's address.
- **`with open(path) as f:`** opens a file and closes it again when the block ends. Python's built-in help for `open` says the mode defaults to `'r'` for reading; `'w'` writes, emptying the file first, and `'a'` appends to the end.
- **The entry point.** Python's `__main__` documentation explains the line `if __name__ == '__main__':`. When you run a file with `python3 file.py`, its `__name__` is `'__main__'`, so the code under that line runs. When another program imports the file, `__name__` is the file's name instead, so that code doesn't run, but every function is still defined and can be called. This is the **entry point**, and it's where to start reading.

You'll also see `set()`, a collection with no repeats where `x in names` asks whether `x` is in it; `for line in f:`, which loops over a file one line at a time; and **f-strings**, `f'...{value}...'`, which fill each `{...}` with a value.

### Worked example: what does gate.py decide?

This block writes `gate.py`, its allowlist and a small runner, `check.sh`. The gate is a teaching web server built the same way as the servers in Modules 4 to 6: it answers `GET /check/NAME` with `allowed` (status 200) or `blocked` (status 403) and writes one log line per request. It isn't for production.

**Linux**

```bash
# Go to the lesson folder
cd ~/reading
# Write gate.py (up to PY): a teaching web gate that answers 200 for allowlisted names and 403 for the rest, and logs each request
cat > gate.py <<'PY'
"""gate.py: a teaching web gate (standard library only). Not for production.
usage: python3 gate.py PORT ALLOWLIST_FILE LOGFILE
GET /check/NAME answers 200 if NAME is in the allowlist, otherwise 403.
Every request is written to LOGFILE.
"""
import http.server
import sys
import time


def load_allowlist(path):
    names = set()
    with open(path) as f:
        for line in f:
            line = line.strip().lower()
            if line and not line.startswith('#'):
                names.add(line)
    return names


def is_allowed(name, allowed):
    return name.lower() in allowed


def main():
    port, allow_file, log_file = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    allowed = load_allowlist(allow_file)

    class Gate(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass  # stay quiet: this script keeps its own log

        def do_GET(self):
            name = self.path.removeprefix('/check/')
            if is_allowed(name, allowed):
                status, body = 200, 'allowed\n'
            else:
                status, body = 403, 'blocked\n'
            data = body.encode()
            self.send_response(status)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            with open(log_file, 'a') as log:
                log.write(f'{time.strftime("%H:%M:%S")} {self.client_address[0]} {name} {status}\n')

    print(f'gate on 127.0.0.1:{port} with {len(allowed)} allowed names', flush=True)
    http.server.HTTPServer(('127.0.0.1', port), Gate).serve_forever()


if __name__ == '__main__':
    main()
PY
# Write allow.txt: a comment line, two names and a blank line
printf '# names the gate lets through\nportal.lab.test\nUPDATES.lab.test\n\n' > allow.txt
# Write check.sh (up to SH): start the gate, ask about three names, stop it, show what it printed and logged
cat > check.sh <<'SH'
# check.sh: start gate.py, ask about three names, stop it, show its output and log
python3 gate.py 8741 allow.txt gate.log > gate.out &
pid=$!
for try in 1 2 3 4 5 6 7 8 9 10; do
    grep -q 'gate on' gate.out 2>/dev/null && break
    sleep 0.5
done
for name in portal.lab.test Portal.Lab.Test files.example.net; do
    printf '%-18s %s\n' "$name" "$(curl -s http://127.0.0.1:8741/check/$name)"
done
kill "$pid"
cat gate.out
cat gate.log
SH
```

Read `gate.py` in this order, not top to bottom:

1. **The docstring.** The usage line names three inputs: a port, an allowlist file and a log file. It also says what the program does for each request.
2. **The entry point.** The last two lines say: when run directly, call `main()`. So `main` is the start.
3. **`main`.** Its first line unpacks `sys.argv` into `port`, `allow_file` and `log_file`; `int(...)` turns the port text into a number. The second line calls `load_allowlist`. Then it defines the `Gate` class, prints one line, and starts a server on 127.0.0.1 that runs forever, handing each request to `Gate`.
4. **`load_allowlist`.** It reads the file line by line, strips spaces and the line ending, lowercases each line, skips blank lines and lines starting with `#`, and collects the rest in a set.
5. **`do_GET`.** It takes the name from the path by removing `/check/` from the front, asks `is_allowed`, picks 200 or 403, sends the answer, and appends one line to the log: the time, the client address, the name and the status.
6. **`is_allowed`.** One line: `return name.lower() in allowed`. This is the line that decides everything. Both the allowlist and the name are lowercased, so case doesn't matter.

Predict, then run. `portal.lab.test` is listed, so 200. `Portal.Lab.Test` is the same name in different case, and both sides are lowercased, so also 200. `files.example.net` isn't listed, so 403. `UPDATES.lab.test` in the file becomes `updates.lab.test`, and the comment and the blank line are skipped, so the gate should report two allowed names.

**Linux**

```bash
# Go to the lesson folder
cd ~/reading
# Start from an empty log, then run the checks
rm -f gate.log && bash check.sh
```

Real output:

```text
portal.lab.test    allowed
Portal.Lab.Test    allowed
files.example.net  blocked
gate on 127.0.0.1:8741 with 2 allowed names
03:50:38 127.0.0.1 portal.lab.test 200
03:50:38 127.0.0.1 Portal.Lab.Test 200
03:50:38 127.0.0.1 files.example.net 403
```

Every prediction held, and the log shows one line per request, as the docstring promised. Notice that the log records the name exactly as the client sent it, `Portal.Lab.Test`, not the lowercased form the decision used. That's worth knowing when you later search a log for a name.

### Check your understanding

4. In `gate.py`, why doesn't anything happen when Python reads the `def load_allowlist(path):` line?
5. Which part of `gate.py` would you read first to learn its inputs without reading any code, and what does it list?
6. A request arrives for `/check/files.example.net`. Name the function that makes the decision and the status code it leads to.

## Run, change one value, predict, check

### The problem

Reading tells you what a script should do. Running it tells you what it does. The gap between the two is where you learn, and where bugs and security holes hide. The method in this section is short enough to use on every script in the course: find the inputs and outputs, find the one line that matters, change exactly one thing, write down what you expect, then run it and compare.

### Finding inputs, outputs and the line that matters

You don't have to read every line to find a script's inputs and outputs. They have recognizable words, and `grep -n` lists them with line numbers:

- **Inputs:** `sys.argv`, `open(` for reading, `input(`, `os.environ` in Python; `$1`, `$@`, `read` and `<` in Bash; and for a server, what it receives, such as `self.path`.
- **Outputs:** `print(`, `write(`, `open(..., 'a')` or `'w'`, a network reply such as `send_response`, and `sys.exit` in Python; `echo`, `printf`, `>`, `>>` and `exit` in Bash.

The **line that matters** is the one where the script makes its decision: a comparison, an `if`, a membership test. In a firewall script it's the rule; in a proxy it's the allowlist check; in `lab.sh` it's `--directory site`. Once you've found it, test it on its own. Because `gate.py` has an entry point guard, you can import it into a one-line Python program and call its functions without starting the server:

**Linux**

```bash
# Go to the lesson folder
cd ~/reading
# Inputs: every line that reads arguments, files, the environment or the request (-n prints line numbers)
grep -n -E 'sys.argv|open\(|input\(|os.environ|self.path' gate.py
# Outputs: every line that prints, writes, answers or exits
grep -n -E 'print\(|write\(|send_response|sys.exit' gate.py
# Import gate.py instead of running it: __name__ is "gate", so main() never starts a server; call the decision directly
python3 -c "import gate; a = gate.load_allowlist('allow.txt'); print(sorted(a)); print(gate.is_allowed('Portal.Lab.Test', a), gate.is_allowed('files.example.net', a))"
```

Real output:

```text
13:    with open(path) as f:
26:    port, allow_file, log_file = int(sys.argv[1]), sys.argv[2], sys.argv[3]
34:            name = self.path.removeprefix('/check/')
44:            with open(log_file, 'a') as log:
40:            self.send_response(status)
43:            self.wfile.write(data)
45:                log.write(f'{time.strftime("%H:%M:%S")} {self.client_address[0]} {name} {status}\n')
47:    print(f'gate on 127.0.0.1:{port} with {len(allowed)} allowed names', flush=True)
['portal.lab.test', 'updates.lab.test']
True False
```

The first search found three inputs: the allowlist file (line 13), the arguments (line 26) and the request path (line 34). Line 44 is a match too, but its `'a'` makes it an output, the log. The second search found the reply (lines 40 and 43), the log line (45) and the startup message (47). There's no `sys.exit`, so the script never stops on its own; it runs until something kills it. The import printed the allowlist and the two decisions without a server, which is a fast and safe way to test the line that matters.

![Reading a script as inputs such as arguments, files and the request, the one line that decides, and outputs such as prints, replies, log lines and background servers, then checking the reading by changing one value at a time](assets/03-09-script-reading.svg)

### Worked example: change one value

Now change exactly one thing and predict. Make a copy of `gate.py` with `.lower()` removed from the decision line, so the name is compared exactly as it arrives. The allowlist is still lowercased when it's loaded. Write your prediction first: `portal.lab.test` should still be allowed, and `Portal.Lab.Test` should now be refused, because its capital letters no longer match.

**Linux**

```bash
# Go to the lesson folder
cd ~/reading
# Make a copy with one change: drop .lower() from the decision line (gate.py itself stays as it was)
sed 's/return name.lower() in allowed/return name in allowed/' gate.py > gate_case.py
# Show exactly what changed between the two files
diff gate.py gate_case.py
# Test the changed decision on the same two names as before
python3 -c "import gate_case as g; a = g.load_allowlist('allow.txt'); print(g.is_allowed('portal.lab.test', a), g.is_allowed('Portal.Lab.Test', a))"
```

Real output:

```text
22c22
<     return name.lower() in allowed
---
>     return name in allowed
True False
```

`diff` confirms the copy differs in exactly one line, line 22, so whatever changed in the result came from that line. The prediction held: `True False`. On a real gate this small change would block every user who typed a capital letter, and the report would just say "the gate is broken". Changing one thing at a time is what lets you say which change caused which effect.

### Reading errors from the bottom up

Sometimes the check is an error message. Python's error report is a **traceback**: it lists the calls that were running, oldest first, as its first line says ("most recent call last"), and ends with the error's type and message. Read it from the bottom: the last line says what went wrong, and the `File ..., line N` entry just above it says where. Bash's errors are one line, with the script name or `line N` and the problem:

**Linux**

```bash
# Go to the lesson folder
cd ~/reading
# Run gate.py with no arguments: Python stops with a traceback (2>&1 shows it), exit status 1
python3 gate.py 2>&1; echo "exit status: $?"
# Name an allowlist file that doesn't exist
python3 gate.py 8741 missing.txt gate.log 2>&1 | tail -n 4
# A Bash typo: with set -u, a misspelled variable stops the script instead of expanding to nothing
bash -c 'set -u; PORT=8731; echo "port is $PROT"'; echo "exit status: $?"
```

Real output:

```text
Traceback (most recent call last):
  File "/home/learner/reading/gate.py", line 52, in <module>
    main()
  File "/home/learner/reading/gate.py", line 26, in main
    port, allow_file, log_file = int(sys.argv[1]), sys.argv[2], sys.argv[3]
                                     ~~~~~~~~^^^
IndexError: list index out of range
exit status: 1
  File "/home/learner/reading/gate.py", line 13, in load_allowlist
    with open(path) as f:
         ^^^^^^^^^^
FileNotFoundError: [Errno 2] No such file or directory: 'missing.txt'
bash: line 1: PROT: unbound variable
exit status: 127
```

The first traceback ends with `IndexError: list index out of range` at line 26, and the `^^^` marks point at `sys.argv[1]`: there was no first argument, so the list had nothing at that position. The second ends with `FileNotFoundError` naming `missing.txt`, at line 13 in `load_allowlist`. Neither error needs you to understand all of Python; the bottom two lines tell you which input was wrong. The Bash line names the misspelled variable, `PROT`. Without `set -u` the script would have printed "port is " and carried on.

### Check your understanding

7. You change two values in a script at once and the output changes. Why is that weaker evidence than changing one?
8. A traceback ends with `FileNotFoundError: [Errno 2] No such file or directory: 'zone.json'`. Where do you look first, and what do you check?
9. Why could the lesson test `is_allowed` with `python3 -c "import gate; ..."` without starting a web server?

## Common mistakes

**Running a script before reading it.** A script runs with your account's rights. Read the usage line, the entry point and every line that writes, deletes or listens before the first run, even in a lab.

**Reading a Python file strictly top to bottom.** Definitions come first and do nothing until called. Find `if __name__ == '__main__':` or the last lines, then follow the calls.

**Changing several things at once.** If the output changes, you can't tell which change caused it. Copy the script, change one value, and use `diff` to confirm that only that line differs.

**Reading a traceback from the top.** The first lines are the oldest calls. The error's type and message are on the last line, and the line that failed is just above it.

**Leaving a background server running.** A script that starts a server with `&` and has no `trap` or `kill` leaves it listening after the script ends. Check with `ss -ltn` and stop it with `kill` and its process ID.

## Try it

This takes about 35 minutes, in `~/reading` after the worked examples. Each part uses a script that a later lesson really runs, or the gate from this lesson. Write your prediction in a notes file before every run. Nothing here needs `sudo`.

**Part 1: Predict a Python script from Module 4.**

Purpose: read a short Python script you'll meet again and predict its output before running it.

Do: write the script, then count the addresses it will check:

**Linux**

```bash
# Go to the lesson folder
cd ~/reading
# Write scope.py, the script Lesson 4.2 runs, unchanged
cat > scope.py <<'PY'
import ipaddress as ia
for a in ["10.20.30.70","172.16.5.4","192.168.1.20","127.0.0.1","169.254.12.7","203.0.113.50","::1","fe80::94c8:b6ff:feea:a141","fd12:3456:789a::10","2001:db8:30::70","ff02::1"]:
    x=ia.ip_address(a); print(f"{a:26} private={x.is_private!s:5} global={x.is_global!s:5} loopback={x.is_loopback!s:5} link_local={x.is_link_local!s:5} multicast={x.is_multicast}")
PY
# Count the addresses in the list without running it (the list items are the quoted strings on line 2)
sed -n 2p scope.py | grep -o '"[^"]*"' | wc -l
```

Read it: the `for` line loops over the list, and for each address the `print` writes one line of five True or False answers. Write down how many lines it will print, and what you expect `loopback=` and `private=` to say for `127.0.0.1` and for `203.0.113.50`. Then run it:

**Linux**

```bash
# Go to the lesson folder
cd ~/reading
# Run it and keep only the two lines you predicted
python3 scope.py | grep -E '^(127.0.0.1|203.0.113.50) '
```

Expected: the count is 11, so the script prints 11 lines; then the two lines you asked for. Compare each value with your prediction and write one sentence on any that surprised you.

If it differs: `SyntaxError` means a line was cut while pasting; paste the whole block again, from `cat` to the closing `PY`.

**Part 2: Read a network script from Module 5.**

Purpose: predict what a lab script builds, then check it, without needing to know networking yet.

Do: write the script and check its syntax:

**Linux**

```bash
# Go to the lesson folder
cd ~/reading
# Write lab.sh from Lesson 5.3 as m5lab.sh, unchanged
cat > m5lab.sh <<'SH'
for ns in ws rtr portal; do ip netns add $ns; ip -n $ns link set lo up; done
ip link add ws0 netns ws type veth peer name r30 netns rtr
ip link add r40 netns rtr type veth peer name p0 netns portal
ip -n rtr addr add 10.20.30.1/24 dev r30; ip -n rtr addr add 10.20.40.1/24 dev r40
ip -n rtr link set r30 up; ip -n rtr link set r40 up
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1
ip -n ws addr add 10.20.30.70/24 dev ws0; ip -n ws link set ws0 up
ip -n ws route add default via 10.20.30.1
ip -n portal addr add 10.20.40.10/24 dev p0; ip -n portal link set p0 up
ip -n portal route add default via 10.20.40.1
SH
# Check its syntax without running anything
bash -n m5lab.sh; echo "syntax check exit status: $?"
```

Read it without worrying about the networking. `ip netns add` makes a pretend host, `ip link add ... peer name ...` joins two of them with a virtual cable, and `addr add ADDRESS dev NAME` gives a cable end an address. In your notes, write how many pretend hosts the `for` loop makes and their names, and which address each cable end gets. Then build it inside a private namespace, as in [Storage, kernel, network and services](03-08_linux-system.md) (Lesson 3.8), and list the addresses:

**Linux**

```bash
# Go to the lesson folder
cd ~/reading
# Build the lab in a private namespace (Lesson 3.8 explained unshare), wait a second for the links to come up, then list each host's addresses in brief form (-br)
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash m5lab.sh && sleep 1 && for h in ws rtr portal; do echo "== $h"; ip -n $h -br addr; done'
```

Expected: `syntax check exit status: 0`, then three groups headed `== ws`, `== rtr` and `== portal`, each with a loopback line and the addresses the script gave that host. Mark each address in your notes as predicted correctly or not.

If it differs: `Operation not permitted` from `unshare` means your system blocks unprivileged namespaces, as on a stock Ubuntu lab guest ([Hardening Linux](03-06_linux-hardening.md) (Lesson 3.6)); use WSL2, or check your prediction against the answers.

**Part 3: Change one value in the allowlist.**

Purpose: practice the one-change method on the gate.

Do: before running anything, write what you expect each of the three lines from `check.sh` and the startup line to say once `files.example.net` is added to `allow.txt`. Then run:

**Linux**

```bash
# Go to the lesson folder
cd ~/reading
# Change one value: add files.example.net to the allowlist
echo 'files.example.net' >> allow.txt
# Start from an empty log and run the same three checks
rm -f gate.log && bash check.sh
```

Expected: three answers, a startup line with the number of allowed names, and three log lines. Compare them with your prediction, line by line.

If it differs: `curl` printing nothing means the gate hadn't started; read `gate.out` for a traceback and fix the cause it names.

**Part 4: Read an error you caused.**

Purpose: read an error message you haven't seen before, from the bottom.

Do:

**Linux**

```bash
# Go to the lesson folder
cd ~/reading
# Start one gate in the background and give it a second to start
python3 gate.py 8741 allow.txt gate.log > /dev/null & sleep 1
# Start a second gate on the same port and keep the last line of its traceback
python3 gate.py 8741 allow.txt gate.log 2>&1 | tail -n 1
# Try again and keep only the traceback lines that point into gate.py itself
python3 gate.py 8741 allow.txt gate.log 2>&1 | grep 'File.*gate.py'
# Stop the first gate (%1 is the shell's first background job)
kill %1
```

Expected: one error line, then two traceback lines that name `gate.py`. Write what the error type is, what it says, and in one sentence why it happened. Then note the line numbers in `gate.py` and look at those lines. The traceback's other lines point into Python's own library files; for a script you're reading, the last entry in that script is usually the line to look at.

If it differs: no error means the first gate hadn't started yet; run the block again. `kill: %1: no such job` means the first gate had already stopped.

## Summary

- A Bash script's inputs are its positional parameters (`$1`, `$2`), defaults such as `${1:-8731}`, and the files it reads; `&` starts a background job, `$!` saves its process ID, and `trap '...' EXIT` cleans up when the script ends.
- `bash -n` checks a script's syntax without running it, and `bash -x` prints each command after the variables are filled in.
- Read a Python script from its docstring and its entry point (`if __name__ == '__main__':`), then follow the calls; definitions do nothing until called.
- `sys.argv` holds the arguments, `open()` reads or writes files, and in a web server built on `http.server`, `do_GET` handles each GET request.
- Find inputs and outputs by their words with `grep -n`, then find the line that makes the decision and test it on its own by importing the script.
- Change one value at a time, write the prediction first, confirm the change with `diff`, then run and compare.
- Read a traceback from the bottom: the last line is the error, the line above it is where; `set -u` turns a Bash typo into an error instead of an empty value.

### Key terms

- **Docstring:** A text in triple quotes at the top of a Python file or function that describes it.
- **F-strings:** Python strings written `f'...'` whose `{...}` parts are filled with values.
- **Line that matters:** The line where a script makes its decision, such as a comparison or an allowlist check.

## Check your answers

1. **`127.0.0.1` the first time, and `10.20.40.10` the second.** With one argument, `$2` is unset, so the default after `:-` is used; with two, `$2` is set and its value is used.
2. **The web server would keep running after the script ended.** Nothing else stops the background job, so it would keep holding port 8731, and `ss -ltn` would show it listening. Worse, the next `bash lab.sh` would look normal: its own server can't get the port (the error goes to `web.log`), but the old server answers the requests, so you'd be testing a server you didn't mean to run.
3. **Because a function gets its own positional parameters.** `fetch "$page"` passes one argument, the path, so inside `fetch` `$1` is that path. The script's own `$1` is only used once, on the `PORT=` line.
4. **Because `def` only defines the function.** The code inside runs when something calls `load_allowlist(...)`, which `main` does on its second line.
5. **The docstring at the top.** Its usage line lists three inputs: `PORT`, `ALLOWLIST_FILE` and `LOGFILE`, and it says each request for `/check/NAME` gets 200 or 403.
6. **`is_allowed`, which `do_GET` calls.** `files.example.net` isn't in the allowlist, so it returns False and `do_GET` answers 403, `blocked`.
7. **Because you can't tell which change caused the effect, or whether one change hid the effect of the other.** With one change, the difference in the output can only have come from that line.
8. **The bottom line names the missing file, and the line above it says where it was opened.** Check the arguments you gave the script and the folder you ran it from: the file name is probably misspelled, or you're in the wrong folder.
9. **Because of the entry point guard.** When a file is imported, its `__name__` is its module name (`gate`), not `'__main__'`, so `main()` isn't called and no server starts; the functions are defined and can be called directly.

**Try it answers.**

1. The count is 11, so `scope.py` prints 11 lines. In this run the two lines were `127.0.0.1 ... private=True global=False loopback=True ...` and `203.0.113.50 ... private=True global=False loopback=False ...`. Most people predict `loopback=True` for 127.0.0.1 correctly. The surprise is `private=True` for 203.0.113.50: it isn't a home or office address, but it is a documentation address, and *IP addressing and subnets* in Module 4 explains that Python's `is_private` means "not globally reachable". That's the point of predicting first: you notice the line where your model and the program disagree.
2. Syntax check exit status 0. The loop makes three hosts: `ws`, `rtr` and `portal`. In this run `ws` had `ws0` with 10.20.30.70/24; `rtr` had `r30` with 10.20.30.1/24 and `r40` with 10.20.40.1/24; `portal` had `p0` with 10.20.40.10/24; and each had `lo` with 127.0.0.1/8, from the `link set lo up` part of the loop. The `@if2` and `@if3` after a name show the other end of its virtual cable. The router is the only host with two addresses, one on each network, which is what makes it a router.
3. All three names now say `allowed`, the startup line says `gate on 127.0.0.1:8741 with 3 allowed names`, and all three log lines end in `200`. Only the third line changed, and only because of the one line you added.
4. The line is `OSError: [Errno 98] Address already in use`. The first gate already holds port 8741 on 127.0.0.1, so the second can't listen there. In this run the two `gate.py` lines were line 52 (`main()`, the entry point) and line 48 (the `HTTPServer(...)` line in `main`). Line 48 is where the script asks for the port, so that's the line to read; the entries below it are inside Python's `socketserver` library, which was doing what `gate.py` asked.

## Sources and further reading

Sources and facts checked as of December 18, 2026. Versions and behavior change; recheck anything time-sensitive before relying on it.

- GNU Bash Reference Manual: [Shell Scripts](https://www.gnu.org/software/bash/manual/html_node/Shell-Scripts.html) (`bash file`, the `#!` line, `#!/usr/bin/env bash`), [Special Parameters](https://www.gnu.org/software/bash/manual/html_node/Special-Parameters.html) (`$@`, `$#`, `$?`, `$!`, `$0`), [Shell Parameter Expansion](https://www.gnu.org/software/bash/manual/html_node/Shell-Parameter-Expansion.html) (`${parameter:-word}`), [Command Substitution](https://www.gnu.org/software/bash/manual/html_node/Command-Substitution.html), [Lists of Commands](https://www.gnu.org/software/bash/manual/html_node/Lists.html) (`&`, `&&`, `||`) and [Redirections](https://www.gnu.org/software/bash/manual/html_node/Redirections.html) (here-documents), accessed December 18, 2026.
- Bash 5.2.21's built-in help, read with `help set` (`-e`, `-n`, `-u`, `-x`), `help trap` (EXIT), `help test` (`-d`, `!`), `help wait` and `help kill`, on Ubuntu 24.04.5, December 18, 2026.
- Python 3.12 documentation, [`__main__`: Top-level code environment](https://docs.python.org/3.12/library/__main__.html) (`if __name__ == '__main__':`), accessed December 18, 2026.
- Python 3.12.3's installed documentation, read with `python3 -m pydoc` for `http.server.BaseHTTPRequestHandler` (a request SPAM is handled by `do_SPAM()`, `client_address`), `open` (modes `'r'`, `'w'` and `'a'`) and `sys` (`argv`) and `sys.exit`, on Ubuntu 24.04.5, December 18, 2026.
- Python 3.12 documentation, [Lexical analysis](https://docs.python.org/3.12/reference/lexical_analysis.html) (comments, indentation and f-strings), accessed December 18, 2026.

---

Previous: [Storage, kernel, network and services](03-08_linux-system.md) (Lesson 3.8)

[Module 3 overview](00_Module_overview.md)

Next: [Mission 3](99_Mission.md)

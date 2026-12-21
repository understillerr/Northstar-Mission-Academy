# Lesson 8.2: Bash scripting

Module 8: Scripting, automation and version control · about 140 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

Every morning a Northstar analyst opens the portal's SSH log and types the same pipeline to rank the addresses that failed to log in. It works, so someone suggests saving it as a script and running it from a scheduled job as root, so the ranking is waiting when the analyst arrives. That is how most security automation starts. It is also where it goes wrong.

A pipeline you type by hand has you watching it. A script runs alone, often with more privilege than you have, on files you didn't name, and a script that fails quietly is worse than no script. A real bug report on Valve's public steam-for-linux tracker (issue 3671) describes the extreme: a user moved their Steam folder, ran Steam, and its Linux launcher script deleted every file their account owned, including a mounted backup drive. The script contained the line `rm -rf "$STEAMROOT/"*`, and after the move `STEAMROOT` came out empty, so the command became `rm -rf "/"*`: delete everything under `/` the user could delete. Nothing checked the variable first. Valve shipped a one-line fix.

Two security problems follow. First, a script that hits an error and keeps going produces a confident wrong answer, such as "no failed logins today" when it never read the log. Second, file names and arguments are input, and input can be hostile: in this lesson a file named `-v` turns `grep` inside out and makes 16 failed logins look like 4. This lesson teaches the Bash you need to write small tools, then how to make them fail loudly and refuse bad input.

## Before you start

- [The shell and the filesystem](../03_Linux_fundamentals/03-01_linux-shell.md) (Lesson 3.1): a pipe (`|`) sends one command's output into the next; quoting controls how the shell splits and expands words (double quotes still expand `$` variables, single quotes keep everything literal); every command ends with an exit status, 0 for success, and `grep` returns 1 for "no match" and 2 for "error".
- That lesson also noted that a pipeline's exit status is its *last* command's. This lesson shows why that matters and fixes it.
- Your terminal is WSL2 Ubuntu 24.04 from Module 1, or your Ubuntu lab guest. Everything here works in one folder, `~/m8lab/scripting`, and reads only a sample log that the first block creates. Run the blocks in order in the same terminal: later blocks rely on files and the folder that earlier ones set up. The outputs shown here were captured in WSL2 Ubuntu 24.04 (GNU Bash 5.2.21) in November 2026.
- One section checks scripts with ShellCheck (Ubuntu 24.04 offers version 0.9.0), which WSL2 Ubuntu 24.04 doesn't include. If `shellcheck --version` says the command isn't found, install it once from Ubuntu's universe repository with the command below. It adds the `shellcheck` program and starts nothing at boot. If apt says it can't locate the package, run `sudo apt update` first and try again. If you can't install software, skip the ShellCheck runs and read the captured reports in this lesson instead.

This command changes the system and needs `sudo`: run it in WSL2 or the lab guest only.

**Linux**
```
# Install ShellCheck
sudo apt install shellcheck
```

## What you'll be able to do

- Write a Bash script with a shebang that uses variables, command substitution and positional parameters.
- Use `[[ ]]` tests, `if`, `for` and `while read -r` loops and functions to make decisions over log data.
- Explain three ways a one-liner fails silently (unquoted expansions, hidden pipeline failures, hostile file names) and demonstrate each.
- Turn a one-liner into a script that uses `set -euo pipefail`, checks its input, prints a usage message, cleans up its temporary file and reports its result through its exit code.

## Variables, loops and conditionals in Bash

### The problem

The pipeline from [The shell and the filesystem](../03_Linux_fundamentals/03-01_linux-shell.md) (Lesson 3.1) answers one question about one file. The analyst wants more: run it on any log, flag addresses over a limit, and treat internal addresses differently from outside ones. That needs a place to keep values, a way to make decisions and a way to repeat work. Bash, the shell you already use, has all three.

### Scripts and the shebang

A **shell script** is a text file of shell commands that Bash runs from top to bottom, as if you had typed them. The first line should be a **shebang**: `#!` followed by the program that runs the file. This lesson uses `#!/usr/bin/env bash`, which asks `env` to find `bash` on the `PATH`. Lines starting with `#` after that are comments. Make the file executable with `chmod +x` and run it as `./name.sh`, or run it with `bash name.sh` without changing permissions.

In this lesson each script is created by a block that uses a **heredoc**: `cat > name.sh <<'SH'` writes every line up to the closing `SH` into the file. The quotes around `'SH'` stop the shell from expanding `$` inside the script while it writes it. You could type the same lines into an editor; the heredoc just makes the block copy-and-paste safe.

Bash documents its own built-in commands. `help trap`, `help read` and `help set` print the official help text without a web connection, which is handy when you're not sure what an option does.

### Variables and command substitution

A **shell variable** is a name that holds a string. You set it with `name=value` and no spaces around the `=`, and read it with `$name`, which is best written `"$name"` inside double quotes. **Command substitution**, written `$(command)`, runs a command and puts its output in place, so `count=$(grep -c 'Failed password' "$log")` stores a number in `count`.

Bash variables have no types. `5` and `five` are both just text. Comparisons decide how the text is treated: `-gt` (greater than) compares as whole numbers, and `==` compares as text.

### Arguments: positional parameters

When you run `./script.sh auth.log 3`, Bash puts the arguments in **positional parameters**: `$1` is `auth.log`, `$2` is `3`, and `$#` is the number of arguments, 2. `"$@"` expands to all the arguments, each as its own word, exactly as the user typed them. The Bash manual defines `"$@"` as equivalent to `"$1" "$2" ...`, which is why it's the safe way to loop over file names that may contain spaces. `${2:-5}` means "the value of `$2`, or `5` if it's empty or missing", a simple way to set a default.

### Tests and if

`[[ ... ]]` is a **Bash test**: a conditional expression that returns status 0 when it's true and 1 when it's false. `if` runs its `then` block when the test returns 0, otherwise the `elif` or `else` block. Useful tests:

- `[[ $n -gt 10 ]]` compares whole numbers (`-lt`, `-ge`, `-eq` and so on).
- `[[ $ip == 10.* ]]` matches a pattern: an unquoted right side is a wildcard pattern, so this is true for any text starting with `10.`.
- `[[ $x =~ ^[0-9]+$ ]]` matches a regular expression, a more precise pattern language that [Working with data: CSV, JSON, regex and SQL](08-03_data-formats.md) (Lesson 8.3) covers in depth. Here `[0-9]` means one digit, `+` means one or more of it, and `^` and `$` mark the start and end, so the whole string must be digits. Leave the right side unquoted: quoted, it's compared as plain text.
- `[[ -f $file && -r $file ]]` is true when the file exists, is a regular file and is readable.

The manual notes that words inside `[[ ]]` aren't split at spaces or expanded into file names, so `$file` with a space still works there. That is a property of `[[ ]]` only; everywhere else you still quote.

### Loops: for and while read

`for f in "$@"; do ... done` runs the body once for each argument. `while read -r n ip; do ... done` reads input one line at a time and splits each line into the named variables: the first word goes into `n` and the rest into `ip`. Always add `-r`; without it, `read` treats backslashes in the input as escape characters and changes your data (`help read`: "do not allow backslashes to escape any characters").

### Functions

A **shell function** is a named block of commands you can call like a command. Inside it, `$1` and `$2` are the function's own arguments, and `local` keeps a variable from leaking into the rest of the script. A function "returns" text by printing it, and the caller captures that with `$( )`.

### Worked example: from counting to labeling

This block makes the lesson folder, moves into it and creates `auth.log`, 20 lines in the Ubuntu SSH log format from [Linux logging and auditing](../03_Linux_fundamentals/03-05_linux-logging.md) (Lesson 3.5):

**Linux**

```bash
# Make the lesson folder (-p: no error if it exists) and move into it
mkdir -p ~/m8lab/scripting && cd ~/m8lab/scripting
# Write the sample SSH log every script in this lesson reads (data: leave it as is)
cat > auth.log <<'EOF'
Oct 28 02:31:05 ns-portal sshd[2210]: Failed password for invalid user admin from 203.0.113.45 port 51122 ssh2
Oct 28 02:31:09 ns-portal sshd[2212]: Failed password for invalid user admin from 203.0.113.45 port 51130 ssh2
Oct 28 02:31:14 ns-portal sshd[2215]: Failed password for root from 203.0.113.45 port 51141 ssh2
Oct 28 02:31:20 ns-portal sshd[2218]: Failed password for invalid user oracle from 203.0.113.45 port 51150 ssh2
Oct 28 02:31:27 ns-portal sshd[2221]: Failed password for invalid user test from 203.0.113.45 port 51163 ssh2
Oct 28 02:31:33 ns-portal sshd[2224]: Failed password for root from 203.0.113.45 port 51170 ssh2
Oct 28 03:12:40 ns-portal sshd[2301]: Failed password for invalid user ubuntu from 192.0.2.77 port 60210 ssh2
Oct 28 03:12:46 ns-portal sshd[2304]: Failed password for invalid user ubuntu from 192.0.2.77 port 60222 ssh2
Oct 28 03:12:51 ns-portal sshd[2307]: Failed password for invalid user pi from 192.0.2.77 port 60231 ssh2
Oct 28 07:58:02 ns-portal sshd[2410]: Accepted publickey for jdoe from 10.20.30.70 port 50514 ssh2: ED25519 SHA256:Vb1yq0lJm3hX6Qp2gk8T4sR9uZcNw5aE7dF0iLoPqYs
Oct 28 08:05:17 ns-portal sshd[2433]: Failed password for jlee from 198.51.100.23 port 40022 ssh2
Oct 28 08:05:29 ns-portal sshd[2436]: Failed password for jlee from 198.51.100.23 port 40031 ssh2
Oct 28 08:05:41 ns-portal sshd[2439]: Accepted password for jlee from 198.51.100.23 port 40040 ssh2
Oct 28 09:14:02 ns-portal sshd[2502]: Failed password for jdoe from 10.20.30.70 port 50601 ssh2
Oct 28 09:14:10 ns-portal sshd[2505]: Accepted publickey for jdoe from 10.20.30.70 port 50610 ssh2: ED25519 SHA256:Vb1yq0lJm3hX6Qp2gk8T4sR9uZcNw5aE7dF0iLoPqYs
Oct 28 11:40:03 ns-portal sshd[2610]: Failed password for invalid user admin from 203.0.113.45 port 52011 ssh2
Oct 28 11:40:08 ns-portal sshd[2613]: Failed password for invalid user guest from 203.0.113.45 port 52019 ssh2
Oct 28 11:40:15 ns-portal sshd[2616]: Failed password for invalid user admin from 203.0.113.45 port 52030 ssh2
Oct 28 13:22:51 ns-portal sshd[2701]: Connection closed by 192.0.2.77 port 60400 [preauth]
Oct 28 13:23:02 ns-portal sshd[2704]: Failed password for invalid user deploy from 192.0.2.77 port 60412 ssh2
EOF
```

This is the one-liner the analyst types every morning. Every failure line ends `from ADDRESS port N ssh2`, so the address is always the fourth field from the end, which `awk` writes as `$(NF-3)` (`NF` is the number of fields). After that, `sort | uniq -c` counts identical lines and `sort -rn` puts the biggest count first.

**Linux**

```bash
# Keep failure lines, print the 4th field from the end (the address, $(NF-3)), sort, count repeats (uniq -c), biggest count first (sort -rn)
grep 'Failed password' auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn
```

```text
      9 203.0.113.45
      4 192.0.2.77
      2 198.51.100.23
      1 10.20.30.70
```

**Step 1: a variable, command substitution and an if.** This block creates `count-failed.sh`:

**Linux**

```bash
# Write count-failed.sh, the one-liner turned into a script (its own # lines explain it)
cat > count-failed.sh <<'SH'
#!/usr/bin/env bash
# Count failed SSH logins in one log file.
log="auth.log"
count=$(grep -c 'Failed password' "$log")
echo "Log file: $log"
echo "Failed logins: $count"
if [[ $count -gt 10 ]]; then
  echo "More than 10 failures: review today"
else
  echo "Within normal range"
fi
SH
```

**Linux**

```bash
# Mark the script executable (+x)
chmod +x count-failed.sh
# Run it from this folder (./)
./count-failed.sh
```

```text
Log file: auth.log
Failed logins: 16
More than 10 failures: review today
```

`grep -c` printed `16`, command substitution put it in `count`, and the test `16 -gt 10` was true, so the `then` block ran.

**Step 2: arguments and a for loop.** This block makes a folder named `portal logs` (with a space, which is exactly the case `"$@"` exists for), copies the log into it and creates `per-file.sh`:

**Linux**

```bash
# Make a folder whose name has a space, and copy the log into it
mkdir -p "portal logs" && cp auth.log "portal logs/"
# Write per-file.sh: print the failed-login count for every file named on the command line
cat > per-file.sh <<'SH'
#!/usr/bin/env bash
# Print the failed-login count for every file named on the command line.
echo "You gave $# file(s)"
for f in "$@"; do
  n=$(grep -c 'Failed password' "$f")
  echo "$f: $n"
done
SH
```

**Linux**

```bash
# Make it executable
chmod +x per-file.sh
# Run it on two files; the quotes keep the space inside one name
./per-file.sh auth.log "portal logs/auth.log"
```

```text
You gave 2 file(s)
auth.log: 16
portal logs/auth.log: 16
```

`$#` was 2, and the loop ran twice. `"portal logs/auth.log"` stayed one argument because both the caller and the script quoted it.

**Step 3: a function and while read.** This block creates `by-source.sh`:

**Linux**

```bash
# Write by-source.sh: read "count address" pairs and label each address internal or external
cat > by-source.sh <<'SH'
#!/usr/bin/env bash
# Read "count address" pairs and label each address as internal or external.
label() {
  local ip="$1"
  if [[ $ip == 10.* ]]; then
    echo "internal"
  else
    echo "external"
  fi
}

grep 'Failed password' auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn |
while read -r n ip; do
  echo "$ip $n $(label "$ip")"
done
SH
```

**Linux**

```bash
# Make it executable
chmod +x by-source.sh
# Run it
./by-source.sh
```

```text
203.0.113.45 9 external
192.0.2.77 4 external
198.51.100.23 2 external
10.20.30.70 1 internal
```

Each line of the ranking, such as `      9 203.0.113.45`, was split by `read` into `n=9` and `ip=203.0.113.45`. `label` matched the pattern `10.*` only for the Northstar workstation. The labels change what the analyst does next: one failure from a staff workstation is a typo; nine from an outside address is password guessing.

### Check your understanding

1. A script contains `count = 5`. What goes wrong, and how do you fix it?
2. A user runs `./per-file.sh "q3 report.log"`. Explain to a classmate how many times the loop runs with `for f in "$@"` and with `for f in $@`, and why they differ.
3. In `by-source.sh`, why does `[[ $ip == 10.* ]]` work as a pattern match, and what would change if you wrote `[[ $ip == "10.*" ]]`?

## Turning a one-liner into a safe script

### The problem

Saving the one-liner in a file doesn't make it a tool. By default Bash keeps going after errors, treats a missing variable as empty text, reports only the last command of a pipeline and lets file names act as options. On the command line you'd notice. In a scheduled job running as root, nobody is watching. This section breaks the one-liner on purpose, five ways, then builds the safe version.

### Five ways the one-liner lies

**1. An unquoted variable splits at a space.** In the blocks below, `echo "status: $?"` prints the exit status of the command just before it: Bash keeps the last command's status in the special variable `$?`. The log copy sits in the folder named `portal logs`:

**Linux**

```bash
# Put a path with a space into the variable log
log="portal logs/auth.log"
# Unquoted $log splits into two words, so grep looks for two files; then print the exit status ($?)
grep -c 'Failed password' $log; echo "status: $?"
# Quoted "$log" stays one path; count the failures and print the status
grep -c 'Failed password' "$log"; echo "status: $?"
```

```text
grep: portal: No such file or directory
grep: logs/auth.log: No such file or directory
status: 2
16
status: 0
```

Unquoted, `$log` became two arguments, `portal` and `logs/auth.log`, and neither exists. Quoted, it stayed one.

**2. A pipeline hides its first failure.** Run the ranking on a log that doesn't exist, first without and then with `pipefail`. The block's last line turns `pipefail` off again, because it's a setting on your terminal's shell, not just on one command:

**Linux**

```bash
# Run the pipeline on a file that doesn't exist: the status shown is the last command's (0)
grep 'Failed password' missing.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn; echo "status: $?"
# Make a pipeline's status the last non-zero status of any command in it
set -o pipefail
# Same pipeline again: now the status reports grep's failure
grep 'Failed password' missing.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn; echo "status: $?"
# Turn pipefail back off for this shell
set +o pipefail
```

```text
grep: missing.log: No such file or directory
status: 0
grep: missing.log: No such file or directory
status: 2
```

Without `pipefail`, the pipeline's status was `sort`'s, 0, so a script checking it would report success with an empty ranking. **pipefail** is the Bash option that makes a pipeline's status the status of the rightmost command that failed, or 0 if all succeeded. With it on, `grep`'s 2 came through.

The picture traces the same run: `grep` fails with 2, every later command succeeds on empty input, and the status you see depends on `pipefail`.

![A pipeline run on a log file that doesn't exist. grep fails with status 2 and prints an error, so nothing flows down the pipe. awk, sort, uniq -c and sort -rn each get empty input and succeed with status 0. Without pipefail, the pipeline's status is the last command's, 0, which looks like success. With set -o pipefail, it is the rightmost non-zero status, grep's 2.](assets/08-02-pipeline-status.svg)

**3. The script keeps going after an error.** This block creates `oops.sh`, which has the classic mistake of spaces around `=`:

**Linux**

```bash
# Write oops.sh: "count = 5" (spaces make bash run a command named count) and a line after it
cat > oops.sh <<'SH'
#!/usr/bin/env bash
count = 5
echo "count is $count"
SH
```

**Linux**

```bash
# Run it and print its exit status: the error doesn't stop the script
bash oops.sh; echo "status $?"
```

```text
oops.sh: line 2: count: command not found
count is 
status 0
```

Bash tried to run a command named `count`, failed, printed an error and carried on to the next line. The script exited 0, so a scheduler would record success. **errexit**, turned on with `set -e`, makes Bash exit as soon as a command fails. This block creates `oops-e.sh`, the same script with `set -e` added as line 2:

**Linux**

```bash
# Write the same script with set -e (stop at the first failing command)
cat > oops-e.sh <<'SH'
#!/usr/bin/env bash
set -e
count = 5
echo "count is $count"
SH
```

**Linux**

```bash
# Run it: it stops at the failing line
bash oops-e.sh; echo "status $?"
```

```text
oops-e.sh: line 3: count: command not found
status 127
```

The run stopped at the error. Status 127 is Bash's "command not found". The manual lists exceptions where `-e` does *not* exit: a command tested by `if` or `while`, any command in a `&&` or `||` list except the last, any command in a pipeline except the last (unless `pipefail` is on) and a command negated with `!`. That's why `set -e` and `pipefail` go together.

**4. A typo becomes an empty value.** This block creates `typo.sh`, which misspells `threshold`, and `typo-u.sh`, the same script with `set -u` added as line 2:

**Linux**

```bash
# Write typo.sh, which misspells a variable name
cat > typo.sh <<'SH'
#!/usr/bin/env bash
threshold=5
echo "Flagging at $treshold or more"
SH
# Write the same script with set -u (an unset variable is an error)
cat > typo-u.sh <<'SH'
#!/usr/bin/env bash
set -u
threshold=5
echo "Flagging at $treshold or more"
SH
```

Run the first one the same way:

**Linux**

```bash
# Run it: the misspelled variable is silently empty
bash typo.sh; echo "status $?"
```

```text
Flagging at  or more
status 0
```

`$treshold` was never set, so Bash substituted nothing. **nounset**, turned on with `set -u`, treats an unset variable as an error. Now the version with `set -u`:

**Linux**

```bash
# Run the set -u version: it stops and names the unbound variable
bash typo-u.sh; echo "status $?"
```

```text
typo-u.sh: line 4: treshold: unbound variable
status 1
```

**5. A file name becomes an option.** This is the one that makes a script lie about evidence. A folder holds the copied log, and someone (or something) has also left an empty file named `-v`. This block makes the folder, moves into it, counts, adds the file and counts again (the `--` in `touch -- -v` is explained just below):

**Linux**

```bash
# Make an evidence folder, copy the log in and move into it
mkdir -p evidence && cp auth.log evidence/ && cd evidence
# Count failures in every file here (* expands to the file names)
grep -c 'Failed password' *
# Create an empty file named -v (-- ends options, so -v is taken as a name)
touch -- -v
# List the folder: the -v file is there
ls
# Same command: * now expands to "-v auth.log" and grep reads -v as an option
grep -c 'Failed password' *
```

```text
16
-v
auth.log
4
```

Before the extra file, the count was 16. After it, the shell expanded `*` to `-v auth.log`, `grep` read `-v` as its "invert the match" option, and counted the 4 lines that *don't* contain "Failed password". Nothing printed an error. A file name can be created by anyone who can write to the folder, including an attacker on the box, so a script that feeds file names to commands without protection can be steered. Two fixes, still inside `evidence`; the block's last line goes back up to the lesson folder:

**Linux**

```bash
# Put -- before the names so grep treats all of them as files
grep -c 'Failed password' -- *
# Or prefix each name with ./ so none can start with a dash
grep -c 'Failed password' ./*
# Go back up to the lesson folder
cd ..
```

```text
-v:0
auth.log:16
./-v:0
./auth.log:16
```

The **end-of-options marker**, `--`, tells a command that everything after it is an argument, never an option; the Bash manual uses the same convention for its own builtins. It's a convention each program has to implement (POSIX, the standard for Unix-like tools, recommends it), so `grep`, `rm` and most tools honor it, but check a command's manual before relying on it. Prefixing `./` works too, because a name that starts with `./` can't start with a dash.

### The safety settings

Put `set -euo pipefail` on the line after the shebang of every script you write. It turns on errexit, nounset and pipefail at once. It is not magic: it catches the failures above, and it changes how some ordinary commands behave. The big one for log work is `grep`: "no match" is exit status 1, which `set -e` and `pipefail` treat as a failure.

This block shows it. It creates `clean.log`, the sample log with every failure line removed (you'll use it again later), and `noguard.sh`, which ranks failures under `set -euo pipefail` and then prints a last line. Then it runs the script on the clean log:

**Linux**

```bash
# Write a log with no failure lines (-v keeps lines that don't match)
grep -v 'Failed password' auth.log > clean.log
# Write noguard.sh: strict mode (set -euo pipefail) and a grep that may find nothing
cat > noguard.sh <<'SH'
#!/usr/bin/env bash
set -euo pipefail
grep -- 'Failed password' "$1" | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn
echo "ranking done"
SH
# Run it on the clean log and print the status: grep finding nothing ends the script
bash noguard.sh clean.log; echo "status $?"
```

```text
status 1
```

No ranking, no "ranking done" and status 1. A log with no failed logins is good news, but the script died silently on the first `grep`, and a caller can't tell that from a real failure. The fix is to say on purpose that "no match" is fine: `{ grep -- 'Failed password' "$log" || true; }`. A `||` list is one of the exceptions to `-e`, and `|| true` (`true` is a command that does nothing and exits 0) turns a failing status into 0 for that one command. It turns *every* failure into 0, including `grep`'s 2 for a file it can't read, which is why the safe script checks that the log is readable before it gets this far.

### Quoting and checking input

Quote every expansion: `"$log"`, `"$1"`, `"$@"`, `"$(command)"`. The exceptions inside `[[ ]]` don't make unquoted habits safe anywhere else. Put `--` before file names you pass to commands.

Then check input before using it, and say what you expected.

A **usage message** is a short line telling the user how to call the script, printed to standard error when the arguments are wrong. Standard error is a second output stream meant for messages: it still shows in your terminal, but a pipe or `$( )` doesn't capture it (*Working with data: CSV, JSON, regex and SQL* covers it properly). `>&2` at the end of a command sends its output there.

Check the number of arguments with `$#`, check the file with `[[ -f $log && -r $log ]]`, and check that a number is a number with `[[ $threshold =~ ^[0-9]+$ ]]`. The safe script then compares numbers with `(( ))`, Bash's arithmetic test: inside it, variable names need no `$`, and it returns 0 (true) when the result isn't zero and 1 when it is. So `(( n >= threshold ))` compares two numbers, and `if (( flagged ))` means "if flagged isn't 0".

The number check is more than tidiness: Bash evaluates the value of a variable used in arithmetic, in `(( ))` and in `-gt`-style comparisons inside `[[ ]]` alike, and it will run a command hidden in that value:

**Linux**

```bash
# Put text that looks like an array index containing a command into x
x='a[$(echo RAN-A-COMMAND >&2)]'
# Use x in arithmetic: bash evaluates the index, so the hidden command runs; print the status
(( 1 >= x )); echo "status $?"
```

```text
RAN-A-COMMAND
status 0
```

Here the command was a harmless `echo`. An allowlist pattern (digits only) refuses that value before it reaches the arithmetic. One catch: Bash reads a number with a leading 0 as octal (base 8), so `010` means 8 and `08` is an error. The safe script therefore rewrites the checked value with `$((10#$threshold))`: `$(( ))` puts the result of arithmetic in place, the way `$( )` does with a command's output, and `10#` says "read this in base 10". *Injection: when data becomes code* takes this idea much further.

### Temporary files and cleanup

Scripts often need a scratch file. `mktemp` creates a temporary file safely, with a random name of the form `/tmp/tmp.XXXXXXXXXX` (ten random characters; if `$TMPDIR` is set, its folder replaces `/tmp`), readable and writable only by its owner (minus your umask), and prints its name. Never invent a fixed name like `/tmp/ranking.txt`: anyone on the system can create files in `/tmp`, so a predictable name invites another user to create that name first, and your script then fails or uses a file someone else controls. The sticky bit on `/tmp` ([Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2)) stops others deleting your files there; it doesn't stop them taking a name before you do.

Clean up with an **EXIT trap**: `trap 'rm -f -- "$tmp"' EXIT` tells Bash to run that command whenever the script exits, whether it finishes normally or `set -e` stops it early. Bash's help puts it simply: "If a SIGNAL_SPEC is EXIT (0) ARG is executed on exit from the shell."

The safe script needs a temporary file for a second reason. The manual says each command in a multi-command pipeline runs in its own **subshell**, a separate copy of the shell process. A `while` loop at the end of a pipeline therefore sets variables in that copy, and they vanish when the loop ends. This block creates `pipe-loop.sh`, which pipes the ranking into `while read` and sets `flagged=1` inside the loop:

**Linux**

```bash
# Write pipe-loop.sh: a while loop fed by a pipe that sets a flag
cat > pipe-loop.sh <<'SH'
#!/usr/bin/env bash
flagged=0
grep 'Failed password' auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn |
while read -r n ip; do
  if (( n >= 5 )); then
    flagged=1
    echo "inside the loop: flagged=$flagged ($ip)"
  fi
done
echo "after the loop:  flagged=$flagged"
SH
```

**Linux**

```bash
# Run it: the loop ran in a subshell, so its flag is lost after the loop
bash pipe-loop.sh
```

```text
inside the loop: flagged=1 (203.0.113.45)
after the loop:  flagged=0
```

The loop set `flagged` to 1, and the main script still saw 0. Writing the ranking to the temporary file and reading it with `done < "$tmp"` keeps the loop in the main shell, so `flagged` survives.

### Exit codes as an answer

A script's exit status is how other programs read its result. `grep`'s convention (0 found, 1 not found, 2 error) is worth copying, and the safe script uses it: 0 means no address reached the threshold, 1 means at least one did, 2 means bad input. A scheduled job or another script can then act with `if ./failed-logins.sh auth.log; then ...` without parsing any text; remember that `then` runs on status 0, which here means nothing was flagged. One limit: if `set -e` stops the script early, the status is whatever the failing command returned, which can be 1, so treat any error message as a failure too. Write the meanings in a comment at the top so nobody has to guess. If you schedule it, give the log as a full path: cron sets only a few variables for a job (`SHELL`, `LOGNAME` and `HOME`), not your terminal's settings, and the job doesn't start in your lab folder, so a relative name like `auth.log` won't find the file.

### Checking your work with ShellCheck

**ShellCheck** is a free, open-source (GPLv3) static analysis tool that reads a script without running it and reports likely bugs. Install it first if you haven't (see Before you start). This block creates `unquoted.sh`, the first of the five failures saved as a script (`printf '%s\n'` prints each quoted argument on its own line, and `\$log` stops the shell expanding `$log` while writing it), then checks it together with two scripts you've already run, `oops.sh` and `pipe-loop.sh`:

**Linux**

```bash
# Write a three-line script, unquoted.sh, one printf argument per line (\$ keeps $log literal)
printf '%s\n' '#!/usr/bin/env bash' 'log="portal logs/auth.log"' "grep -c 'Failed password' \$log" > unquoted.sh
# Lint three scripts with ShellCheck and print its status
shellcheck oops.sh pipe-loop.sh unquoted.sh; echo "status $?"
```

```text

In oops.sh line 2:
count = 5
      ^-- SC2283 (error): Remove spaces around = to assign (or use [ ] to compare, or quote '=' if literal).


In oops.sh line 3:
echo "count is $count"
               ^----^ SC2154 (warning): count is referenced but not assigned.


In pipe-loop.sh line 6:
    flagged=1
    ^-----^ SC2030 (info): Modification of flagged is local (to subshell caused by pipeline).


In pipe-loop.sh line 10:
echo "after the loop:  flagged=$flagged"
                               ^------^ SC2031 (info): flagged was modified in a subshell. That change might be lost.


In unquoted.sh line 3:
grep -c 'Failed password' $log
                          ^--^ SC2086 (info): Double quote to prevent globbing and word splitting.

Did you mean: 
grep -c 'Failed password' "$log"

For more information:
  https://www.shellcheck.net/wiki/SC2283 -- Remove spaces around = to assign ...
  https://www.shellcheck.net/wiki/SC2154 -- count is referenced but not assig...
  https://www.shellcheck.net/wiki/SC2030 -- Modification of flagged is local ...
status 1
```

Each finding names the file, the line and a column marker, then a code, a severity (error, warning or info) and a one-line explanation, and the end of the report links codes to their pages on the ShellCheck wiki (this run listed three of the five). Read them against what you saw when these scripts ran: SC2283 is the `count = 5` mistake that `oops.sh` ran past with status 0, and SC2154 the empty `$count` that followed; SC2030 and SC2031 are the lost `flagged=1` from `pipe-loop.sh`; SC2086 is the unquoted `$log` that split at the space, with the fix under "Did you mean". ShellCheck found all three without running anything, and it exits 1 when it reports something, so a script or a scheduled check can test its status. A clean report doesn't prove a script correct, but it catches most of the quoting mistakes in this lesson before they bite. You'll run it on the finished tool at the end of the next worked example.

### Worked example: failed-logins.sh

Here is the one-liner turned into a tool. Read it top to bottom: each block is one of the fixes above. This block creates `failed-logins.sh` in the lesson folder:

**Linux**

```bash
# Write failed-logins.sh: the finished tool with usage message, file and threshold checks, strict mode and ranked, flagged output
cat > failed-logins.sh <<'SH'
#!/usr/bin/env bash
# failed-logins.sh: rank source addresses by failed SSH logins and flag
# every address at or above a threshold.
# Usage:  failed-logins.sh LOGFILE [THRESHOLD]
# Exit:   0 = no address reached the threshold
#         1 = at least one address reached it
#         2 = usage or input error
set -euo pipefail

usage() {
  echo "Usage: $(basename "$0") LOGFILE [THRESHOLD]" >&2
  echo "Flags addresses with THRESHOLD or more failed SSH logins (default 5)." >&2
}

if [[ $# -lt 1 || $# -gt 2 ]]; then
  usage
  exit 2
fi

log="$1"
threshold="${2:-5}"

if [[ ! -f "$log" || ! -r "$log" ]]; then
  echo "Error: cannot read log file: $log" >&2
  exit 2
fi

if [[ ! $threshold =~ ^[0-9]+$ ]]; then
  echo "Error: threshold must be a whole number, got: $threshold" >&2
  exit 2
fi
# Read the number as base 10: a leading 0 would otherwise mean octal.
threshold=$((10#$threshold))

tmp=$(mktemp)
trap 'rm -f -- "$tmp"' EXIT

# grep exits 1 when nothing matches; that is a valid answer here, not an error.
{ grep -- 'Failed password' "$log" || true; } |
  awk '{print $(NF-3)}' | sort | uniq -c | sort -rn > "$tmp"

flagged=0
while read -r n ip; do
  if (( n >= threshold )); then
    echo "FLAG  $ip  $n"
    flagged=1
  else
    echo "ok    $ip  $n"
  fi
done < "$tmp"

if (( flagged )); then
  exit 1
fi
exit 0
SH
```

Three pieces are new. `$0` holds the name the script was started with, and `basename` strips the folder part, so the usage line says `failed-logins.sh` however you call it. `{ ...; }` groups commands so the pipe takes their combined output; Bash needs the space after `{` and the `;` before `}`. `exit 0` and `exit 1` end the script with that status.

Now test it the way an attacker or a bad morning would. Every run below is real.

**Linux**

```bash
# Make it executable
chmod +x failed-logins.sh
# Run it with the default threshold
./failed-logins.sh auth.log; echo "status $?"
# Run it with threshold 10
./failed-logins.sh auth.log 10; echo "status $?"
# Run it on the path with a space, threshold 3
./failed-logins.sh "portal logs/auth.log" 3; echo "status $?"
```

```text
FLAG  203.0.113.45  9
ok    192.0.2.77  4
ok    198.51.100.23  2
ok    10.20.30.70  1
status 1
ok    203.0.113.45  9
ok    192.0.2.77  4
ok    198.51.100.23  2
ok    10.20.30.70  1
status 0
FLAG  203.0.113.45  9
FLAG  192.0.2.77  4
ok    198.51.100.23  2
ok    10.20.30.70  1
status 1
```

The default threshold of 5 flagged one address and returned 1. At 10, nothing was flagged and it returned 0. The path with a space worked. Now the bad input:

**Linux**

```bash
# No arguments: expect the usage message
./failed-logins.sh; echo "status $?"
# A missing file: expect an error
./failed-logins.sh missing.log; echo "status $?"
# A threshold that isn't a number: expect an error
./failed-logins.sh auth.log five; echo "status $?"
# The injection text from earlier as the threshold: the script must refuse it, not run it
./failed-logins.sh auth.log 'a[$(echo RAN-A-COMMAND >&2)]'; echo "status $?"
```

```text
Usage: failed-logins.sh LOGFILE [THRESHOLD]
Flags addresses with THRESHOLD or more failed SSH logins (default 5).
status 2
Error: cannot read log file: missing.log
status 2
Error: threshold must be a whole number, got: five
status 2
Error: threshold must be a whole number, got: a[$(echo RAN-A-COMMAND >&2)]
status 2
```

Every bad call was refused with a clear message and status 2, and the hidden command never ran. Finally, `clean.log` from earlier (no failures) and a look at the cleanup. `bash -x` traces each command as it runs and writes the trace to standard error; `2>&1` sends standard error into the pipe as well, and `tail -3` keeps only the last three lines, which show the trap removing the temporary file:

**Linux**

```bash
# A log with no failures: expect no output and status 0
./failed-logins.sh clean.log; echo "status $?"
# Run it with tracing (-x prints each command as it runs), merge errors into output (2>&1), show the last 3 lines
bash -x ./failed-logins.sh clean.log 2>&1 | tail -3
```

```text
status 0
+ ((  flagged  ))
+ exit 0
+ rm -f -- /tmp/tmp.QOI0VdbJzO
```

No failures, no output, status 0: the correct answer, where `noguard.sh` died with 1. The trace shows `rm` running *after* `exit 0`, which is the EXIT trap at work. The temporary file's name is random, so yours will differ.

Last, check the finished tool with ShellCheck:

**Linux**

```bash
# Lint the finished script
shellcheck failed-logins.sh; echo "status $?"
```

```text
status 0
```

No findings, status 0.

What this script still doesn't do: it trusts that every failure line has the address four fields from the end, and it reads only one log format. *Working with data: CSV, JSON, regex and SQL* handles messy lines properly with regular expressions and structured output, and when a tool outgrows about a page of Bash, Python is usually the better language. Passing untrusted text to commands is a bigger topic than one arithmetic trick: you'll go deeper in [Injection: when data becomes code](08-05_injection.md) (Lesson 8.5).

### Check your understanding

4. A script runs `grep 'Failed password' "$log" | wc -l` and checks `$?` to decide whether the log was read. Why can't it trust that status, and what one setting fixes it?
5. Why does `failed-logins.sh` wrap its first `grep` in `{ ... || true; }`, and what happened without it?
6. A cleanup script runs `rm $dir/*` as root on a folder that users can write to. Name two things that can go wrong and how to fix each.

## Common mistakes

**Spaces around `=`.** `count = 5` runs a command named `count`. Write `count=5`, with no spaces, and remember that without `set -e` the script carries on after the error.

**Leaving expansions unquoted.** `$log`, `$@` and `$(cmd)` split at spaces and expand wildcards when unquoted. Quote them all: `"$log"`, `"$@"`, `"$(cmd)"`. The only place you may skip it is inside `[[ ]]`, and quoting there is still harmless, except on the right side of `==` or `=~`, where quotes turn a pattern into literal text.

**Adding `set -e` and assuming you're safe.** Errexit doesn't fire in `if` tests, `&&` and `||` lists, or non-final pipeline commands without `pipefail`, and it does fire on harmless "no match" results from `grep`. Use `set -euo pipefail` together, then test the empty-input case and guard expected non-zero results with `|| true` only after checking your input, because it hides real errors too.

**Piping into a `while` loop and expecting variables afterward.** The loop runs in a subshell and its variables are lost. Read from a file or temporary file with `done < "$file"` instead.

**Using fixed temporary file names.** `/tmp/out.txt` can be created by another user before your script runs. Use `tmp=$(mktemp)` and `trap 'rm -f -- "$tmp"' EXIT`.

## Try it

This takes about 45 minutes and uses only this lesson. Work in `~/m8lab/scripting` with the `auth.log`, `clean.log` and `portal logs` folder from this lesson. If you opened a new terminal, run `cd ~/m8lab/scripting` first; if the files are missing, rerun the worked-example blocks that create them. Answers for every part are under Check your answers.

**Part 1: Write a counting script.**

Purpose: practice a shebang, `set -euo pipefail`, positional parameters, `$#`, a usage message, a `for` loop over `"$@"` and command substitution.

Do: write `count-users.sh` in the lesson folder, with a heredoc (`cat > count-users.sh <<'SH'`, your lines, then `SH`) or an editor. It must start with `#!/usr/bin/env bash` and `set -euo pipefail`. If `$#` is less than 1, it prints a usage line to standard error with `>&2` and exits 2. Otherwise it loops over `"$@"` and prints `FILE: COUNT` for each file, where COUNT comes from `grep -c -- 'invalid user' "$f"` guarded with `|| true` (`grep -c` exits 1 when the count is 0). Quote every expansion. Then make it executable:

**Linux**

```bash
# Make your count-users.sh executable
chmod +x count-users.sh
```

Expected: `chmod` prints nothing.

If it differs: if you wrote the file in a Windows editor, save it with Linux (LF) line endings; Windows line endings add an invisible character to every line, and the shebang line then fails. If you're stuck, compare with `count-users-answer.sh` under Check your answers.

**Part 2: Run it three ways.**

Purpose: check the usage path, a real count and the "no match" case, by output and by exit status.

Do:

**Linux**

```bash
# No arguments: expect your usage line and status 2
./count-users.sh; echo "status $?"
# Count invalid-user lines in auth.log
./count-users.sh auth.log; echo "status $?"
# Count them in the clean log (0)
./count-users.sh clean.log; echo "status $?"
```

Expected: your usage line and `status 2`; `auth.log: 11` and `status 0`; `clean.log: 0` and `status 0`.

If it differs: if `clean.log` prints nothing and gives status 1, the `|| true` guard is missing, so `set -e` stopped the script on `grep`'s "no match". `Permission denied` means `chmod +x` didn't run. A count other than 11 means your pattern isn't exactly `invalid user` (lowercase, one space).

**Part 3: Watch two silent failures.**

Purpose: demonstrate an unquoted expansion splitting a path, and a pipeline hiding its first failure. `wc -l` counts the lines it receives.

Do:

**Linux**

```bash
# Put the path with a space into f
f="portal logs/auth.log"
# Unquoted: the path splits in two; print the status
grep -c -- 'invalid user' $f; echo "status $?"
# Quoted: one path; print the count and status
grep -c -- 'invalid user' "$f"; echo "status $?"
# Pipeline on a missing file without pipefail: wc's status (0) hides grep's error
grep -- 'invalid user' missing.log | wc -l; echo "status $?"
# Turn on pipefail
set -o pipefail
# Same pipeline: the status now shows the failure
grep -- 'invalid user' missing.log | wc -l; echo "status $?"
# Turn pipefail off again
set +o pipefail
```

Expected: unquoted, `grep` complains that `portal` and `logs/auth.log` don't exist and the status is 2; quoted, it prints 11 with status 0. Without `pipefail`, the missing log gives a `grep` error, a count of 0 and status 0, a confident wrong answer; with `pipefail`, the status is 2.

If it differs: if the unquoted line printed 11, you typed quotes around `$f`. If commands later in your terminal report odd statuses, `pipefail` may still be on: run `set +o pipefail`.

**Part 4: Feed it a hostile file name.**

Purpose: see a file name act as an option, and `--` stop it.

Do: make a test folder with a copy of `auth.log` and an empty file named `-c`, and run your script from there on `*`. The `printf ... |` part feeds one test line to the script's input, so a run that reads input instead of a file can't sit waiting for you to type.

**Linux**

```bash
# Make a test folder, copy the log in and move into it
mkdir -p try4 && cp auth.log try4/ && cd try4
# Create an empty file named -c
touch -- -c
# Run your script on every file here, with one line waiting on standard input
printf 'one invalid user line\n' | ../count-users.sh *
# Go back up
cd ..
```

Then remove the `--` from the `grep` line in `count-users.sh`, run the same four lines again, and put the `--` back.

Expected: with `--`, `-c: 0` and `auth.log: 11`. Without it, the line for `-c` changes to `-c: 1`: `grep` took `-c` as its count option and counted the piped test line, not the file.

If it differs: if the run seems to hang, you left out the `printf ... |` part: press Ctrl+C. If both runs print `-c: 0`, the `--` wasn't removed for the second run.

**Part 5: Close the hole that `|| true` leaves.**

Purpose: see that `|| true` hides a missing file as well as "no match", and fix it with an input check.

Do: run your script on a file that doesn't exist:

**Linux**

```bash
# Run it on a missing file and print the status
./count-users.sh missing.log; echo "status $?"
```

Then add the readable-file check from `failed-logins.sh` as the first thing inside your loop: `if [[ ! -f $f || ! -r $f ]]; then`, an error message sent to standard error with `>&2`, `exit 2`, `fi`. Run the same line again, then repeat part 2's three runs.

Expected: before the fix, a `grep` error, then `missing.log: ` with no number and status 0: success reported on a file the script never read. After it, your error message and status 2, and part 2's results unchanged.

If it differs: if the fixed script still says status 0, the check is after the `grep` line or its test is missing a `!`.

**Part 6: Add a function, a temporary file and an exit-status answer.**

Purpose: practice a function, `while read -r` from a file, `mktemp` with an EXIT trap, and an exit status that carries the result.

Do: write `users-by-source.sh LOGFILE`. It checks for exactly one argument (usage message, exit 2) and a readable file (exit 2). It makes a temporary file with `mktemp` and removes it with `trap 'rm -f -- "$tmp"' EXIT`. It writes the ranking of source addresses for `invalid user` lines into that file, using the pipeline from `failed-logins.sh` with `invalid user` in place of `Failed password`. It reads the file with `while read -r n ip; do ... done < "$tmp"` and prints `ADDRESS COUNT LABEL`, where the `label` function from `by-source.sh` gives internal or external. It exits 1 if any address is external and 0 otherwise. Then run:

**Linux**

```bash
# Make your users-by-source.sh executable
chmod +x users-by-source.sh
# Run it on the sample log
./users-by-source.sh auth.log; echo "status $?"
# Run it on the clean log
./users-by-source.sh clean.log; echo "status $?"
# Run it with no arguments
./users-by-source.sh; echo "status $?"
```

Expected: for `auth.log`, two external addresses, 203.0.113.45 with 7 and 192.0.2.77 with 4 (together the 11 from part 2), and status 1; for `clean.log`, no lines and status 0; with no argument, your usage line and status 2.

If it differs: status 0 on `auth.log` with the right lines means the loop's variable was lost: read from the temporary file with `done < "$tmp"`, not from a pipe. No output and status 1 on `clean.log` means the `grep` guard is missing. An entry for 10.20.30.70 means you matched `Failed password` instead of `invalid user`.

**Part 7: Check your scripts with ShellCheck.**

Purpose: catch quoting and subshell mistakes before they run.

Do:

**Linux**

```bash
# Lint both scripts
shellcheck count-users.sh users-by-source.sh; echo "status $?"
```

Expected: no findings and `status 0`.

If it differs: SC2086 means an unquoted variable: add double quotes. SC2030 or SC2031 means a variable set in a piped loop: read from the temporary file instead. Fix and run again. If `shellcheck` isn't installed and you can't install it, compare your scripts with the answer scripts, which ShellCheck passes.

You've succeeded when the counts are 11 for `auth.log` and 0 for `clean.log`, the no-argument runs exit 2, with `--` the empty file `-c` counts 0, `missing.log` is refused with status 2, `users-by-source.sh` exits 1 on `auth.log` and 0 on `clean.log`, and ShellCheck reports nothing.

**Part 8: Write it from blank, against a test.**

Purpose: write a whole script to a specification and let a test script judge it, including its exit statuses and what it writes to standard error.

Do: The rules for every write-it-from-blank part in this module are the same. Start from an empty file and type the code yourself. You may look at this lesson's worked examples and at Bash's own help (`help set`, `help read`, `man bash`); don't paste from either, and don't ask an AI assistant to write it, because the point is to find out what you can produce alone. Run the test file early and often: its cases are the specification, and its first run should fail.

Write `down-hosts.sh FILE`. Each line of FILE is a host name, one space, and `up` or `down`. The script prints the names of the hosts that are down, one per line, sorted, and nothing else on standard output. It exits 0 if no host is down, 1 if at least one is, and 2 if it was not given exactly one argument or cannot read the file; in both of those cases it writes a message to standard error. It must start with `#!/usr/bin/env bash` and `set -euo pipefail`, quote every expansion, and cope with a file name that contains a space.

Work in `~/m8lab/scripting`. Save the test file below as `check-down-hosts.sh` there, exactly as printed. Read its cases before you write anything.

**Linux**

```bash
#!/usr/bin/env bash
# check-down-hosts.sh: tests for down-hosts.sh (Lesson 8.2, Try it). Run: bash check-down-hosts.sh
# It works in a temporary folder and removes it at the end.
set -u
# The script under test: down-hosts.sh in the current folder
script="$PWD/down-hosts.sh"
# Stop with FAIL if that file doesn't exist yet
if [[ ! -f "$script" ]]; then echo "FAIL  there is no down-hosts.sh in this folder yet"; exit 1; fi
# Make a private temporary folder, and delete it when this script exits (trap ... EXIT)
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
# Count of failed checks
failed=0
# check NAME STATUS OUTPUT ARGS: run the script with ARGS and compare its status and output with the wanted ones
check() {   # check NAME WANT_STATUS WANT_OUTPUT ARGUMENTS...
  # Take the first three arguments as name, wanted status and wanted output; shift 3 leaves only the script's arguments
  local name=$1 want_status=$2 want_out=$3; shift 3
  # Variables private to this function
  local out status
  # Run the script, keep its output in out and its errors in a file, and save its status
  out=$(bash "$script" "$@" 2>"$tmp/stderr"); status=$?
  # Both match: print PASS
  if [[ $status -eq $want_status && "$out" == "$want_out" ]]; then echo "PASS  $name"
  # Otherwise add one to failed and print what came back and what was wanted
  else failed=$((failed + 1)); echo "FAIL  $name: status $status (wanted $want_status), output '$out' (wanted '$want_out')"; fi
}
# Test file 1: a mix of up and down hosts
printf 'web02 down\nweb01 up\ndb01 down\nmail01 up\n' > "$tmp/mixed.txt"
# Test file 2: all up, with a space in its name
printf 'web01 up\ndb01 up\n' > "$tmp/all up.txt"
# Test file 3: a host whose name contains "down" but is up
printf 'downtown01 up\nweb01 down\n' > "$tmp/tricky.txt"
# Test file 4: empty (: does nothing; > creates the file)
: > "$tmp/empty.txt"
# Down hosts come out sorted and the status is 1
check "lists down hosts in sorted order, status 1" 1 $'db01\nweb02' "$tmp/mixed.txt"
# Nothing down: no output, status 0
check "nothing down: no output, status 0 (file name has a space)" 0 "" "$tmp/all up.txt"
# Only the real down host is listed
check "a host NAMED like 'down' is not down" 1 "web01" "$tmp/tricky.txt"
# An empty file: no output, status 0
check "an empty file: no output, status 0" 0 "" "$tmp/empty.txt"
# No argument: status 2 and nothing on standard output
check "no argument: status 2, nothing on standard output" 2 ""
# PASS if that run wrote something to standard error (-s: file not empty)
if [[ -s "$tmp/stderr" ]]; then echo "PASS  no argument: a usage message goes to standard error"
# Otherwise count a failure
else failed=$((failed + 1)); echo "FAIL  no argument: nothing was written to standard error"; fi
# A missing file: status 2, nothing on standard output
check "a missing file: status 2, nothing on standard output" 2 "" "$tmp/no-such-file.txt"
# Print the score
echo "$((7 - failed)) of 7 passed"
# End with status 0 only if every check passed
[[ $failed -eq 0 ]]
```

Run it once before you have written a line, then write `down-hosts.sh` and run it until everything passes:

**Linux**

```bash
# Go to the lesson folder
cd ~/m8lab/scripting
# Run the checker against your down-hosts.sh
bash check-down-hosts.sh
```

Expected: the first run ends with `FAIL  there is no down-hosts.sh in this folder yet`. When your code is right, the last line is `7 of 7 passed`. Note how many runs it took you and which case held out longest; that case is what to practice.

If it differs: If the case with the host named `downtown01` fails, your pattern matches the word down anywhere on the line instead of the status at the end. If "nothing down" exits 1 or the script stops early, remember that `grep` exits 1 when it finds nothing and `set -e` with `pipefail` treats that as a failure: guard it, as part 1 did. If the count of down hosts is always zero inside a `while read` loop fed by a pipe, reread the note on the subshell in this lesson. Finish by running ShellCheck on your script.

## Summary

- A shell script is a file of commands with a shebang such as `#!/usr/bin/env bash`; scripts often run unattended and with privilege, so their failures matter more than typed commands'.
- Variables hold text (`name=value`, read as `"$name"`); command substitution `$(cmd)` captures output; `$1`, `$#` and `"$@"` carry the arguments.
- `[[ ]]` tests numbers, patterns, regular expressions and files; `if`, `for`, `while read -r` and functions make decisions and repeat work.
- By default Bash keeps going after errors, treats unset variables as empty and reports only a pipeline's last command; `set -euo pipefail` fixes all three, and `|| true` marks expected non-zero results.
- File names and arguments are input: quote every expansion, put `--` before file names, and validate values against an allowlist pattern before using them.
- Use `mktemp` for scratch files and an EXIT trap to remove them, and read loops from files, not pipes, when you need variables afterward.
- Make the exit status the answer (0, 1, 2 with documented meanings), and check scripts with ShellCheck.

### Key terms

- **Shell script:** A text file of shell commands that Bash runs from top to bottom, as if you had typed them.
- **Shebang:** The first line of a script, `#!` followed by the program that should run it, such as `#!/usr/bin/env bash`.
- **Shell variable:** A name that holds a string, set with `name=value` and read with `"$name"`.
- **Command substitution:** `$(command)`, which runs a command and puts its output in place.
- **Positional parameters:** The script's arguments: `$1`, `$2` and so on, with `$#` as their count and `"$@"` as all of them.
- **Bash test:** A conditional expression in `[[ ... ]]` that returns status 0 when true and 1 when false.
- **Shell function:** A named block of commands you can call like a command, with its own `$1`, `$2` and `local` variables.
- **pipefail:** The Bash option that makes a pipeline's status that of the rightmost command that failed, or 0 if all succeeded.
- **errexit:** The Bash option, `set -e`, that makes a script exit as soon as a command fails, with documented exceptions.
- **nounset:** The Bash option, `set -u`, that treats a reference to an unset variable as an error.
- **End-of-options marker:** `--`, which tells a command that everything after it is an argument, never an option.
- **Usage message:** A short message, printed to standard error, telling the user how to call a script correctly.
- **EXIT trap:** A command registered with `trap '...' EXIT` that Bash runs whenever the script exits.
- **Subshell:** A separate copy of the shell process; each command in a multi-command pipeline runs in one, so variables set there are lost.
- **ShellCheck:** A free, open-source static analysis tool that reads shell scripts and reports likely bugs such as unquoted variables.

## Check your answers

1. **Bash runs `count` as a command with the arguments `=` and `5`.** The real run printed `count: command not found` and, without `set -e`, kept going with `count` empty. Write `count=5` with no spaces.
2. **Once with `"$@"`, twice with `$@`.** Quoted, `"$@"` keeps each argument as typed, so `q3 report.log` stays one word. Unquoted, it splits at the space into `q3` and `report.log`, and `grep` fails on both.
3. **An unquoted right side of `==` inside `[[ ]]` is a wildcard pattern,** so `10.*` matches anything starting with `10.`. Quoting it, `"10.*"`, makes it literal text: it would match only an address that is literally `10.*`, so every address would be labeled external.
4. **A pipeline's status is its last command's, and `wc -l` succeeds even when `grep` couldn't read the file.** The real run with `sort` at the end showed status 0 for a missing log; `wc -l` behaves the same way. `set -o pipefail` (part of `set -euo pipefail`) makes the pipeline return `grep`'s status 2 instead.
5. **`grep` exits 1 when nothing matches, and with `set -e` plus `pipefail` that kills the script.** Without the guard, `noguard.sh` on a log with no failed logins printed nothing and returned status 1, which `failed-logins.sh`'s own rules say means "flagged". `|| true` declares "no match" a valid answer, and the fixed script returned 0.
6. **Two of these:** an unquoted `$dir` with a space splits into two paths, so `rm` may delete files in the wrong place (quote it: `"$dir"/*`); if `$dir` is unset, it becomes `rm /*` (use `set -u`, and check the variable is set and is a directory before deleting); if the script instead runs `cd "$dir"` and then `rm *`, a user's file named `-rf` becomes options (use `rm -- *` or `rm ./*`). In `rm $dir/*` itself every name starts with the folder path, such as `/srv/drop/-rf`, so that trap needs a bare `*`.

**Try it answers.** Parts 1 and 2: a working core is below. This block saves it as `count-users-answer.sh`, so it doesn't overwrite your own `count-users.sh`, plus `count-users-nodash.sh`, the same script without `--`, for part 4:

**Linux**

```bash
# Write the answer script count-users-answer.sh (counts invalid-user lines per file, with -- before the pattern)
cat > count-users-answer.sh <<'SH'
#!/usr/bin/env bash
set -euo pipefail
if [[ $# -lt 1 ]]; then
  echo "Usage: $(basename "$0") LOGFILE..." >&2
  exit 2
fi
for f in "$@"; do
  n=$(grep -c -- 'invalid user' "$f" || true)
  echo "$f: $n"
done
SH
# Write the same script without the -- (to show what breaks)
cat > count-users-nodash.sh <<'SH'
#!/usr/bin/env bash
set -euo pipefail
if [[ $# -lt 1 ]]; then
  echo "Usage: $(basename "$0") LOGFILE..." >&2
  exit 2
fi
for f in "$@"; do
  n=$(grep -c 'invalid user' "$f" || true)
  echo "$f: $n"
done
SH
```

This block runs parts 2 and 4: the three runs in the lesson folder, then the test folder with the empty `-c` file, and back up again at the end:

**Linux**

```bash
# Make both executable
chmod +x count-users-answer.sh count-users-nodash.sh
# No arguments: usage and status 2
./count-users-answer.sh; echo "status $?"
# Count in auth.log
./count-users-answer.sh auth.log; echo "status $?"
# Count in clean.log
./count-users-answer.sh clean.log; echo "status $?"
# Make the test folder, copy the log in and move into it
mkdir -p try4 && cp auth.log try4/ && cd try4
# Create the empty file named -c
touch -- -c
# Run the answer on every file here (the -c file is read as a file)
printf 'one invalid user line\n' | ../count-users-answer.sh *
# Run the no-dash version: grep takes -c as an option and reads standard input
printf 'one invalid user line\n' | ../count-users-nodash.sh *
# Go back up
cd ..
```

```text
Usage: count-users-answer.sh LOGFILE...
status 2
auth.log: 11
status 0
clean.log: 0
status 0
-c: 0
auth.log: 11
-c: 1
auth.log: 11
```

The runs print `auth.log: 11` and `clean.log: 0`, both with status 0, and the no-argument run prints the usage line with status 2. `grep -c` prints `0` and exits 1 when nothing matches, so `|| true` keeps `set -e` from stopping the script. In step 4, with `--` the output is `-c: 0` (the empty file, read correctly) and `auth.log: 11`. Without `--`, `grep` reads the file name `-c` as its count option, has no file left to read, and counts standard input instead: it prints `-c: 1`, counting the piped test line. In a terminal with nothing piped in, it would sit waiting for you to type. Either way the script reported on data that wasn't the file it was given.

Part 3. The block prints this:

```text
grep: portal: No such file or directory
grep: logs/auth.log: No such file or directory
status 2
11
status 0
grep: missing.log: No such file or directory
0
status 0
grep: missing.log: No such file or directory
0
status 2
```

Unquoted, `$f` split into `portal` and `logs/auth.log`, two files that don't exist, so `grep` exits 2; quoted, it counts 11. Without `pipefail`, the pipeline's status is `wc -l`'s 0, although `grep` never read a file; with `pipefail`, `grep`'s 2 comes through.

Part 5. This block saves the fixed script as `count-users-checked.sh`, then runs the unfixed answer and the fixed one on the missing file, and the fixed one on both real logs:

**Linux**

```bash
# Write count-users-checked.sh: the answer plus a readable-file check inside the loop
cat > count-users-checked.sh <<'SH'
#!/usr/bin/env bash
set -euo pipefail
if [[ $# -lt 1 ]]; then
  echo "Usage: $(basename "$0") LOGFILE..." >&2
  exit 2
fi
for f in "$@"; do
  if [[ ! -f $f || ! -r $f ]]; then
    echo "Error: cannot read file: $f" >&2
    exit 2
  fi
  n=$(grep -c -- 'invalid user' "$f" || true)
  echo "$f: $n"
done
SH
# Make it executable
chmod +x count-users-checked.sh
# Old answer on a missing file
./count-users-answer.sh missing.log; echo "status $?"
# Checked version on a missing file
./count-users-checked.sh missing.log; echo "status $?"
# Checked version on two good files
./count-users-checked.sh auth.log clean.log; echo "status $?"
```

```text
grep: missing.log: No such file or directory
missing.log:
status 0
Error: cannot read file: missing.log
status 2
auth.log: 11
clean.log: 0
status 0
```

In the first run `|| true` swallowed `grep`'s status 2, so the script printed a line with no count and claimed success. The check refuses the file before `grep` runs, and the real logs still count 11 and 0.

Part 6. A working version, saved as `users-by-source-answer.sh`, with its runs and a ShellCheck pass:

**Linux**

```bash
# Write the answer users-by-source-answer.sh: rank sources of invalid-user attempts and label each internal or external
cat > users-by-source-answer.sh <<'SH'
#!/usr/bin/env bash
# Rank source addresses of invalid-user login attempts and label each one.
# Exit: 0 = no external address, 1 = at least one external, 2 = usage or input error
set -euo pipefail

label() {
  local ip="$1"
  if [[ $ip == 10.* ]]; then
    echo "internal"
  else
    echo "external"
  fi
}

if [[ $# -ne 1 ]]; then
  echo "Usage: $(basename "$0") LOGFILE" >&2
  exit 2
fi
log="$1"
if [[ ! -f $log || ! -r $log ]]; then
  echo "Error: cannot read log file: $log" >&2
  exit 2
fi

tmp=$(mktemp)
trap 'rm -f -- "$tmp"' EXIT

{ grep -- 'invalid user' "$log" || true; } |
  awk '{print $(NF-3)}' | sort | uniq -c | sort -rn > "$tmp"

external=0
while read -r n ip; do
  where=$(label "$ip")
  echo "$ip $n $where"
  if [[ $where == external ]]; then
    external=1
  fi
done < "$tmp"

exit "$external"
SH
# Make it executable
chmod +x users-by-source-answer.sh
# Run it on the sample log
./users-by-source-answer.sh auth.log; echo "status $?"
# Run it on the clean log
./users-by-source-answer.sh clean.log; echo "status $?"
# Run it with no arguments
./users-by-source-answer.sh; echo "status $?"
# Lint it
shellcheck users-by-source-answer.sh; echo "status $?"
```

```text
203.0.113.45 7 external
192.0.2.77 4 external
status 1
status 0
Usage: users-by-source-answer.sh LOGFILE
status 2
status 0
```

Both addresses are outside `10.`, so `external` ends at 1 and that is the exit status; `clean.log` gives an empty ranking, so the loop never runs and the status is 0. Because the loop reads `< "$tmp"`, it runs in the main shell and `external` survives it.

For part 7, ShellCheck has nothing to report on either answer script:

**Linux**

```bash
# Lint both answer scripts
shellcheck count-users-answer.sh count-users-nodash.sh; echo "status $?"
```

```text
status 0
```

Status 0 for both, although `count-users-nodash.sh` has the missing-`--` bug part 4 exposed: ShellCheck didn't flag it, which is why a clean report isn't proof. If yours reports SC2086, a variable such as `$f` or `$1` is unquoted: add the double quotes and run it again.

Part 8: all seven cases pass, and ShellCheck reports nothing for the answer below. It avoids a loop altogether: `grep` keeps lines that end in ` down`, `cut` takes the first field, `sort` orders them, and `|| true` stops an empty result from ending the script under `set -e`.

**Linux**

```bash
#!/usr/bin/env bash
# down-hosts.sh FILE: print the hosts marked down, sorted. Exit 0 none, 1 some, 2 error.
set -euo pipefail

# Exactly one argument ($#) is required
if [[ $# -ne 1 ]]; then
  # Otherwise print the usage on standard error
  echo "usage: down-hosts.sh FILE" >&2
  # and exit with status 2
  exit 2
fi
# The file to read
file=$1
# If the file can't be read
if [[ ! -r "$file" ]]; then
  # say so on standard error
  echo "down-hosts.sh: cannot read $file" >&2
  # and exit with status 2
  exit 2
fi

# Lines ending in " down", first field (the host), sorted; || true keeps a no-match grep from ending the script
down=$(grep -- ' down$' "$file" | cut -d' ' -f1 | sort || true)
# If any host is down
if [[ -n "$down" ]]; then
  # print them
  echo "$down"
  # and exit with status 1
  exit 1
fi
```

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- GNU Bash Reference Manual, [The Set Builtin](https://www.gnu.org/software/bash/manual/html_node/The-Set-Builtin.html): `-e` and its exceptions, `-u`, and `-o pipefail` (off by default).
- GNU Bash Reference Manual, [Conditional Constructs](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html): `if`, `[[ ]]`, no word splitting or filename expansion inside it, `==` patterns and `=~` regular expressions.
- GNU Bash Reference Manual, [Bash Conditional Expressions](https://www.gnu.org/software/bash/manual/html_node/Bash-Conditional-Expressions.html): with `[[`, the operands of `-eq`, `-lt`, `-gt` and the rest are evaluated as arithmetic expressions.
- GNU Bash Reference Manual, [Pipelines](https://www.gnu.org/software/bash/manual/html_node/Pipelines.html): each command in a multi-command pipeline runs in its own subshell; pipeline exit status with and without `pipefail`.
- GNU Bash Reference Manual, [Exit Status](https://www.gnu.org/software/bash/manual/html_node/Exit-Status.html): `$?`, 127 for a command not found, 126 for one that isn't executable, 2 for incorrect use of a builtin.
- Linux manual, [bash(1)](https://man7.org/linux/man-pages/man1/bash.1.html): `"$@"` equivalent to `"$1" "$2" ...`; `--` signals the end of options; `((expression))` returns 0 when the value is non-zero; constants with a leading 0 are octal.
- Bash built-in help, `help trap`, `help read` and `help exit` (also in the manual's [Shell Builtin Commands](https://www.gnu.org/software/bash/manual/html_node/Shell-Builtin-Commands.html) chapter): EXIT traps, `read -r`, `exit [n]`.
- Ubuntu manual, [crontab(5)](https://manpages.ubuntu.com/manpages/noble/en/man5/crontab.5.html): the variables cron sets for a job (`SHELL`, `LOGNAME`, `HOME`).
- Linux manual, [mktemp(1)](https://man7.org/linux/man-pages/man1/mktemp.1.html): safe creation, the `tmp.XXXXXXXXXX` template, `$TMPDIR` or `/tmp`, files created u+rw minus umask.
- The Open Group, POSIX.1-2024, [Utility Conventions](https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap12.html): options start with `-` (Guideline 4); `--` ends the options (Guideline 10).
- [ShellCheck](https://www.shellcheck.net/) and its [GitHub README](https://github.com/koalaman/shellcheck): open-source static analysis for shell scripts, GPLv3, `sudo apt install shellcheck`, `shellcheck yourscript`.
- Ubuntu Packages, [Details of package shellcheck in noble](https://packages.ubuntu.com/noble/shellcheck): ShellCheck 0.9.0-1 in Ubuntu 24.04's universe component.
- Valve, [steam-for-linux issue 3671](https://github.com/ValveSoftware/steam-for-linux/issues/3671): the user report of the launcher script deleting the user's files, and Valve's one-line fix.
- The Register, [Scary code of the week: Valve Steam CLEANS Linux PCs (if you're not careful)](https://www.theregister.com/2015/01/17/scary_code_of_the_week_steam_cleans_linux_pcs): the `rm -rf "$STEAMROOT/"*` line in `steam.sh` and why the variable could end up empty.
- Further reading: Greg Wooledge's [BashPitfalls](https://mywiki.wooledge.org/BashPitfalls), a long list of real mistakes like the ones in this lesson.

---

Previous: [Programming fundamentals](08-01_programming-basics.md) (Lesson 8.1)

[Module 8 overview](00_Module_overview.md)

Next: [Working with data: CSV, JSON, regex and SQL](08-03_data-formats.md) (Lesson 8.3)

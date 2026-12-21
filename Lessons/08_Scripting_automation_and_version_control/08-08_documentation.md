# Lesson 8.8: Documentation and reproducibility

Module 8: Scripting, automation and version control · about 80 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

Northstar's security analyst writes a small script that counts failed SSH logins on the portal. On Monday it flags 203.0.113.45 with seven failures, and the IT lead blocks the address. On Wednesday a teammate is asked to confirm the finding before it goes into an incident report. She finds a file called `failed_logins.py` and a README that says "Run it on the log." She doesn't know which log, which Python, or what the numbers mean. She gets a different count, and nobody can say why.

That is a security problem, not a tidiness problem, for two reasons.

First, a result nobody else can repeat isn't evidence. An incident report, a block decision or a finding handed to a manager has to survive a second person checking it. If the only way to get the number is "ask the analyst who wrote it," the number is an opinion.

Second, a tool with no stated purpose and no stated limits gets used for things it was never approved or built for. Someone points the script at a log from a system Northstar doesn't own, or trusts it to catch an attack it can't see. A short, honest README is the control that stops both.

## Before you start

This lesson builds on these:

- Your terminal is WSL2 Ubuntu 24.04 from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7), or the Ubuntu lab guest from Module 1. Run the blocks in order, in one terminal; each one relies on files the earlier ones made. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3) in November 2026.
- Scope of authorization, the assets, activities, time window and limits an approval covers, from [Law, ethics and permission](../01_Security_orientation/01-04_law-and-ethics.md) (Lesson 1.4). A README states the tool's approved scope in the same terms.
- Reproducing a problem and keeping records another person can follow and get the same result, from [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5). This lesson applies that idea to tools instead of investigations.
- Writing for a reader who wasn't there, from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6).
- The tool you'll document, `failed_logins.py`, from [Working with data: CSV, JSON, regex and SQL](08-03_data-formats.md) (Lesson 8.3). This lesson recreates it, so you don't need the old files.
- Unit tests, pinned versions and exit codes as part of a tool's interface, from [Writing reliable tools](08-06_reliable-tools.md) (Lesson 8.6), and keeping a project in a Git repository, from [Git fundamentals](08-07_git.md) (Lesson 8.7).

## What you'll be able to do

- Write a README for a security tool that covers purpose, scope and authorization, data handling, requirements, usage, inputs and outputs, tests, limitations and license.
- Explain why a stated scope and honest limitations are security controls, not paperwork.
- Ship sample data, an expected output file and a checksum file so another person can confirm your result.
- Run a fresh-copy test that proves the README alone is enough to reproduce the tool's output.

## README and reproducibility

### The problem

The tool is [Working with data: CSV, JSON, regex and SQL](08-03_data-formats.md) (Lesson 8.3)'s `failed_logins.py`, unchanged, with the `logparse.py` module it imports. This block makes the lesson folder, `~/m8lab/documentation`, and the tool's own folder, `failed-logins`, inside it, and creates both files there:

**Linux**

```bash
# Make the tool's folder and move into it
mkdir -p ~/m8lab/documentation/failed-logins && cd ~/m8lab/documentation/failed-logins
# Write logparse.py: the AUTH regex from Lesson 8.3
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
# Write failed_logins.py: count failures per source in the log named on the command line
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

Here is the README the analyst first wrote. This block creates it as `README.md`:

**Linux**

```bash
# Write the analyst's first, too-thin README
cat > README.md <<'EOF'
# script

Finds the brute force guys. Run it on the log.

    python3 failed_logins.py
EOF
```

And here's what happened when a teammate followed it exactly:

**Linux**

```bash
# Run the tool the way that README says (no log file given)
python3 failed_logins.py
# Show its exit status
echo "exit status: $?"
```

```text
usage: failed_logins.py AUTH_LOG
exit status: 2
```

The one command in the README doesn't work. The teammate can work out from the error that a log file is needed, but the README still leaves every important question open:

- **Which log, from which system?** Is she allowed to run this on the mail server's log? On a log a partner company sent over?
- **What does it count?** Failed passwords only? Failed keys? Connections dropped before login?
- **What does the output mean, and is it right?** She has no known-good result to compare against.
- **What version of Python?** If her result differs, is that a bug, a different Python, or a different log?
- **What can't it see?** If it reports zero failures, does that mean no attack, or an attack the tool doesn't recognize?

Each unanswered question is a way to get a wrong result, or a right result nobody trusts.

### What a README is

A **README** is the plain-text file at the top of a project that tells a new reader what the project is, whether they may use it, and how to run it and check it. By convention it's called `README.md` (Markdown) and sits in the project's top folder. GitHub, for example, looks for a README in a hidden `.github` folder, the repository root or a `docs` folder, and shows it on the project's front page; if there's more than one, the `.github` copy wins, then the root, then `docs`. GitHub's own guidance says a README usually covers what the project does, why it's useful, how to get started, where to get help and who maintains it.

**Markdown** is a plain-text format with a few marks that a site such as GitHub turns into formatting. A line starting with `#` is a heading, and more `#` signs make a smaller heading (`##` is one level down). A line starting with `- ` is a list item. Text between single backticks, like `MIT`, is shown as code. A line indented four or more spaces is shown as a block of code, which is how the README below shows its commands. The file still reads fine as plain text, so someone in a terminal can just `cat` it.

A security tool's README needs more than that, because the reader also has to know what they're authorized to point it at, how to handle what it reads, and when not to trust it.

### The sections of a security tool's README

Here's the README the analyst rewrote. Every line in it was checked by running it, and the rest of this lesson runs the checks. This block replaces `README.md` with it and adds the `LICENSE` file the README points to:

**Linux**

```bash
# Replace it with the full README (purpose, requirements, usage, inputs and outputs, ...)
cat > README.md <<'EOF'
# failed-logins

Counts failed SSH login attempts (password or public key) per source address in an Ubuntu auth log, so the morning log review starts from a ranked list instead of a scroll.

## Scope and authorization

Run this only on logs from systems Northstar Research owns and that the security team is authorized to review (currently `ns-portal`). Approval: IT lead, ticket SEC-114.
The logs contain user names and IP addresses. Keep copies on the analysis workstation, delete them after 30 days, and don't paste them into outside services.

## Requirements

- Python 3 (tested with Python 3.12.3; older versions are untested). Standard library only; nothing to install.
- Input must be OpenSSH `sshd` lines in the traditional syslog format, which starts with a date like `Oct 28 02:31:05`, as in the sample. Ubuntu 23.04 and later write an RFC 3339 timestamp such as `2026-10-28T02:31:05.123456+00:00` by default instead; the tool skips those lines with a warning and exits with status 3.

## Install

Copy this folder. There is nothing else to install.

## Usage

    python3 failed_logins.py LOGFILE

Example, using the sample data in this folder:

    $ python3 failed_logins.py sample/auth.log
    203.0.113.45 7
    192.0.2.77 3
    10.20.30.70 1
    198.51.100.23 1

## Inputs and outputs

- Input: one auth log file.
- Output: one line per source address on standard output, the address then the count, sorted by count (highest first), then by address as text, character by character (so `10.0.0.9` comes before `9.9.9.9`).
- Exit status: 0 clean run; 1 the log can't be read; 2 wrong arguments; 3 counts printed but some lines skipped. Errors and warnings go to standard error.

## Check that it works

    sha256sum -c SHA256SUMS
    python3 -m unittest -v
    python3 failed_logins.py sample/auth.log | diff - expected/report.txt && echo MATCH

All three must succeed. `MATCH` means your output is identical to the published one.

## Known limitations

- Counts only `sshd` lines that report a `Failed` attempt. `Invalid user` lines without an attempt and `[preauth]` disconnects are not counted.
- Reads one file. It doesn't include rotated logs (`auth.log.1`) on its own and can't read compressed ones (`auth.log.2.gz`).
- A line that looks like an `sshd` failure but doesn't parse, such as one cut off mid-address, is skipped with a warning on standard error and the run exits with status 3. The counts are then incomplete.
- Traditional syslog lines have no year or time zone, so the tool reports counts, not times.

## License

MIT (SPDX: `MIT`). See LICENSE.

## Changelog

- 1.0.0 (2026-10-30): first release.
EOF
# Write the MIT license file
cat > LICENSE <<'EOF'
MIT License

Copyright (c) 2026 Northstar Research

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
EOF
```

Walk through it section by section, and notice which of the teammate's questions each one answers.

**Purpose (the first paragraph).** One sentence on what the tool does and why it exists. "Counts failed SSH login attempts" is precise. "Finds the brute force guys" is a claim the tool can't back up: it counts failures, and a person decides whether that's an attack.

**Scope and authorization.** This is where the tool's README meets the law. In [Law, ethics and permission](../01_Security_orientation/01-04_law-and-ethics.md) (Lesson 1.4) you saw that what you may do depends on what an empowered owner approved. The README names the approved systems, who approved it and where the approval is recorded. A teammate who wants to run it on another system now knows she needs a new approval first, not just a different file name.

The second paragraph is a **data-handling note**: a statement of what sensitive data the tool reads or produces and how to store, share and delete it. Logs aren't harmless. This one holds user names, the addresses staff log in from, and the times they work. Saying so in the README means nobody has to guess whether it's fine to email the output around.

**Requirements and install.** The exact Python version the author tested with, taken from `python3 --version`, and the input format the tool expects. Be exact about the format. You met RFC 3339 timestamps in [Linux logging and auditing](../03_Linux_fundamentals/03-05_linux-logging.md) (Lesson 3.5): since Ubuntu 23.04, rsyslog writes them by default, so a real Ubuntu 24.04 `auth.log` doesn't use the older `Oct 28 02:31:05` style this tool and its sample use. Pointed at such a log, the tool would skip every failure line and exit with status 3. Saying so in Requirements saves the reader that surprise. "Older versions are untested" is honest: the author didn't try them, so the README doesn't promise them. "Nothing to install" is worth saying too: it tells the reader there's no hidden dependency to hunt for.

**Usage.** The command's shape and one real example with its real output. The example isn't decoration. It shows the reader what success looks like before they try.

**Inputs and outputs.** What goes in, what comes out, how it's sorted and what each exit status means. Another script, or the Mission's tool, may call this one, so this section is a promise about its interface.

**Check that it works.** The commands that prove a copy of the tool gives the published answer. The next subsection explains each one.

**Known limitations.** A **known limitations** section lists what the tool can't detect, can't read or gets wrong, as found by the author. This is the most important section for a security tool and the one most often left out. A report of "zero failures" from this tool doesn't mean nobody attacked: an attacker who only probes for user names, or whose connections drop before any password is tried, wouldn't show up at all, and neither would yesterday's rotated log. Writing that down stops a reader from treating silence as safety. It's also honest about the rough edge the author found while testing the README: a damaged line means incomplete counts.

**License.** A **software license** is the legal permission that says what others may do with the code: use it, change it, share it. Without one, people outside the author's organization have no clear right to reuse it. The README names the license by its **SPDX license identifier**, a short standard name from the SPDX License List, such as `MIT` for the MIT License. Two others you'll often see are `Apache-2.0` and `GPL-3.0-or-later`. Many projects also put a one-line comment such as `# SPDX-License-Identifier: MIT` at the top of each source file, the convention SPDX recommends, so a file copied on its own still says its license. The MIT License permits use, change and distribution, including commercial and private use, on the condition that the copyright and license notice are kept, and it comes with no warranty and no liability for the authors. The full text goes in the `LICENSE` file beside the README. Inside an organization, the right license may be decided by policy; ask before you publish internal tools anywhere public.

**Changelog.** A **changelog** is a file or section listing the notable changes in each version, newest first, with dates. The Keep a Changelog guidance recommends ISO 8601 dates (YYYY-MM-DD) to avoid confusion between date formats. It also suggests a separate file named `CHANGELOG.md`, an `Unreleased` section at the top for changes not yet released, and grouping each version's changes under Added, Changed, Deprecated, Removed, Fixed and Security. A one-line section in the README, as here, is enough for a tool this small. The version number `1.0.0` follows Semantic Versioning, MAJOR.MINOR.PATCH: raise MAJOR for a change that breaks how people use the tool (a new output format, say), MINOR for a new feature that doesn't, and PATCH for a bug fix. When a result changes between Monday and Wednesday, the changelog is the first place a reader looks to see whether the tool changed.

### Making a result reproducible

In [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5) you met reproducibility: a record another person can follow to get the same result. For a tool, three ingredients make that possible.

1. **Fixed sample data.** The folder ships `sample/auth.log`, a small log made for the tool with known contents. Everyone runs against the same input.
2. **An expected output file.** An **expected output file** is the saved, known-good output of a tool on its sample data, kept so later runs can be compared against it. Here it's `expected/report.txt`.
3. **A checksum file.** A **checksum** is a short value computed from a file's exact bytes; change one byte and the checksum changes. A **checksum file** lists the checksum of each file the author chose to cover, so a reader can confirm their copy of those files is identical to the author's. Here it's `SHA256SUMS`, made with `sha256sum`. It covers the sample log and the expected output, not the code: `sha256sum -c` checks only the files listed in it and says nothing about any other file in the folder. Adding the `.py` files to the list would also catch a changed tool.

The picture shows how the pieces fit: the checksums vouch for the data, and the comparison vouches for the tool.

![What the failed-logins folder ships so another person can trust its result. README.md says what the tool does, where it may be run, how to run it, what it outputs and what it can't see. LICENSE holds the MIT text. sample/auth.log is fixed input and expected/report.txt is the known-good output. SHA256SUMS lists the checksums of those two files. A reader runs sha256sum -c to confirm the data is the published data, then runs the tool on the sample and compares its output with the expected file using diff.](assets/08-08-reproducible-result.svg)

This block creates the sample log and the unit tests. The log is sample data written for this course, using documentation addresses that never belong to real computers, plus one private address. It deliberately includes lines the tool must not count: successful logins, an `Invalid user` probe and a `[preauth]` disconnect. The tests check `parse_failure` on three lines the author chose, including a successful login that must not count.

**Linux**

```bash
# Make folders for the sample input and its expected output
mkdir -p sample expected
# Write the sample log (data: its checksum is recorded below, leave it exactly as is)
cat > sample/auth.log <<'EOF'
Oct 28 02:31:05 ns-portal sshd[2210]: Failed password for invalid user admin from 203.0.113.45 port 51122 ssh2
Oct 28 02:31:09 ns-portal sshd[2212]: Failed password for invalid user admin from 203.0.113.45 port 51130 ssh2
Oct 28 02:31:14 ns-portal sshd[2215]: Failed password for root from 203.0.113.45 port 51141 ssh2
Oct 28 02:31:20 ns-portal sshd[2219]: Failed password for invalid user test from 203.0.113.45 port 51150 ssh2
Oct 28 02:31:26 ns-portal sshd[2222]: Failed password for root from 203.0.113.45 port 51163 ssh2
Oct 28 02:31:31 ns-portal sshd[2225]: Invalid user oracle from 203.0.113.45 port 51170
Oct 28 02:31:33 ns-portal sshd[2225]: Failed password for invalid user oracle from 203.0.113.45 port 51170 ssh2
Oct 28 02:31:40 ns-portal sshd[2228]: Failed password for root from 203.0.113.45 port 51182 ssh2
Oct 28 02:33:40 ns-portal sshd[2290]: Failed password for jlee from 198.51.100.23 port 40112 ssh2
Oct 28 02:33:52 ns-portal sshd[2291]: Accepted password for jlee from 198.51.100.23 port 40118 ssh2
Oct 28 02:40:11 ns-portal sshd[2301]: Failed password for root from 192.0.2.77 port 60111 ssh2
Oct 28 02:40:17 ns-portal sshd[2303]: Failed password for root from 192.0.2.77 port 60125 ssh2
Oct 28 02:40:24 ns-portal sshd[2305]: Failed password for admin from 192.0.2.77 port 60140 ssh2
Oct 28 02:40:30 ns-portal sshd[2307]: Connection closed by 192.0.2.77 port 60152 [preauth]
Oct 28 08:02:10 ns-portal sshd[3101]: Failed publickey for jdoe from 10.20.30.70 port 50510 ssh2: ED25519 SHA256:7mZq3f1kL0bVt2cXr9sYw4uEo8pNdA6hJgK5iR1TxQc
Oct 28 08:02:17 ns-portal sshd[3105]: Accepted publickey for jdoe from 10.20.30.70 port 50514 ssh2: ED25519 SHA256:7mZq3f1kL0bVt2cXr9sYw4uEo8pNdA6hJgK5iR1TxQc
EOF
# Write test_failed_logins.py: unit tests that run the tool on the sample and compare
cat > test_failed_logins.py <<'PY'
import unittest

from failed_logins import parse_failure


class CountFailures(unittest.TestCase):
    def test_counts_valid_and_invalid_users(self):
        valid = ("Oct 28 02:40:11 ns-portal sshd[2301]: "
                 "Failed password for root from 192.0.2.77 port 60111 ssh2")
        invalid = ("Oct 28 02:31:05 ns-portal sshd[2210]: "
                   "Failed password for invalid user admin from 203.0.113.45 port 51122 ssh2")
        self.assertEqual(parse_failure(valid), "192.0.2.77")
        self.assertEqual(parse_failure(invalid), "203.0.113.45")

    def test_ignores_successful_logins(self):
        accepted = ("Oct 28 02:33:52 ns-portal sshd[2291]: "
                    "Accepted password for jlee from 198.51.100.23 port 40118 ssh2")
        self.assertIsNone(parse_failure(accepted))


if __name__ == "__main__":
    unittest.main()
PY
```

The author made the expected output and the checksum file with these commands, once, before publishing:

**Linux**

```bash
# Run the tool on the sample and save the result as the expected output
python3 failed_logins.py sample/auth.log > expected/report.txt
# Show it
cat expected/report.txt
# Record both files' SHA-256 checksums in SHA256SUMS
sha256sum sample/auth.log expected/report.txt > SHA256SUMS
# Show the checksum file
cat SHA256SUMS
# Record the Python version the outputs came from
python3 --version
```

```text
203.0.113.45 7
192.0.2.77 3
10.20.30.70 1
198.51.100.23 1
00d5af07e471652e776a477d77a11d183ce895b4d69f658b87840cfc39b0f5ad  sample/auth.log
65a9bfb4b597ea5d25849cd395441c82e6b4da3468032fb44e409dd88b1778ef  expected/report.txt
Python 3.12.3
```

Line by line: the report has one line per address, most failures first. Two addresses tie at 1, so the second sort key (the address itself) decides their order; without it, the order could change between runs and a comparison would fail for no real reason. Each `SHA256SUMS` line is a checksum, two spaces and a file name. The last line is the version that goes into the README's Requirements.

Now a reader runs `sha256sum -c SHA256SUMS`. The `-c` option reads the checksum file, recomputes each checksum and says whether each file matches. To see why that matters, here's what happens when someone adds one line to the sample log. This block does it in a separate copy of the folder, `tampered`, so the original stays clean. `cp -r` copies a folder and everything inside it (`-r` means recursive), and `>>` adds a line to the end of a file instead of replacing it, as `>` would:

**Linux**

```bash
# Go up to the documentation folder
cd ~/m8lab/documentation
# Copy the whole tool folder (-r) to tampered
cp -r failed-logins tampered
# Into the copy
cd tampered
# Append one extra line to the copy's sample log
echo "Oct 28 09:12:00 ns-portal sshd[2370]: Failed password for root from 192.0.2.77 port 60300 ssh2" >> sample/auth.log
# Check the files against the recorded checksums (-c)
sha256sum -c SHA256SUMS
# Show the status (1: a checksum didn't match)
echo "exit $?"
# Run the tool and compare its output (- = standard input) with the expected file; print MATCH only if equal
python3 failed_logins.py sample/auth.log | diff - expected/report.txt && echo MATCH
# Show the status
echo "exit $?"
```

```text
sample/auth.log: FAILED
expected/report.txt: OK
sha256sum: WARNING: 1 computed checksum did NOT match
exit 1
2c2
< 192.0.2.77 4
---
> 192.0.2.77 3
exit 1
```

The checksum check names the changed file and exits with status 1. The `diff` then shows the effect: the new output's line for 192.0.2.77 says 4 (lines starting `<`) where the expected file says 3 (lines starting `>`). `2c2` is diff's way of saying line 2 of the first input was changed into line 2 of the second, and `---` separates the two sides. The second `exit 1` is diff's status: 0 means no differences, 1 means differences were found, and 2 means trouble, such as a missing file. Because diff failed, `&& echo MATCH` didn't run. Without the checksum, a reader seeing a different count wouldn't know whether the tool was broken or the data had changed. With it, the first command answers that.

A checksum file catches accidental changes and copying errors. On its own it doesn't stop someone who changes a file *and* rewrites the checksum file to match; that needs a signature or a checksum published somewhere the attacker can't edit. You'll learn how hash functions and signatures provide that in [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1).

### Traps that break reproducibility

A tie-breaker in the sort and no current time in the output aren't the only things that make the same tool give different output on two machines. Check for these before you publish an expected output file:

- **Python version.** Record it, as the README does. If a reader's result differs, the version line tells them whether that's a possible cause.
- **Locale.** The locale is the language and region setting held in environment variables such as `LANG` and `LC_ALL`. The shell's `sort` command orders lines by the locale's rules, so the same file can sort differently on two machines; `LC_ALL=C sort` gives the traditional byte order everywhere. This tool is safe: Python's `sorted()` compares strings by their Unicode code points, whatever the locale.
- **Time zone.** Any output that prints local times changes with the machine's time zone setting. Print UTC, or keep times out of the compared output, as this tool does.
- **Random values.** If a tool picks anything at random, fix the starting value (the seed) for the sample run, or keep random values out of the compared output.
- **Absolute paths.** Output that includes a path such as `/home/analyst/...` won't match on a machine where the home folder has a different name. Run the tool from the project folder with relative paths, such as `sample/auth.log`, as the README does.

### Worked example: the fresh-copy test

A README is only proven when someone uses it with nothing else. A **fresh-copy test** is copying a project to a new place and following only its README, to prove that the README alone is enough to reproduce the published result. Ideally a teammate does it on their own machine. The analyst does the cheapest version first: a fresh copy of the untouched `failed-logins` folder in a new folder, using only the commands under "Check that it works."

**Linux**

```bash
# Go to the documentation folder
cd ~/m8lab/documentation
# Copy the untouched tool, as a newcomer would get it
cp -r failed-logins fresh-copy
# Into the copy
cd fresh-copy
# Check the checksums
sha256sum -c SHA256SUMS
# Run every test file here, one line per test
python3 -m unittest -v
# Run the tool and compare with the expected output
python3 failed_logins.py sample/auth.log | diff - expected/report.txt && echo MATCH
```

```text
sample/auth.log: OK
expected/report.txt: OK
test_counts_valid_and_invalid_users (test_failed_logins.CountFailures.test_counts_valid_and_invalid_users) ... ok
test_ignores_successful_logins (test_failed_logins.CountFailures.test_ignores_successful_logins) ... ok

----------------------------------------------------------------------
Ran 2 tests in 0.000s

OK
MATCH
```

Read it in three steps:

1. **`OK` for both files.** The copy holds exactly the data and expected output the author published.
2. **Two tests, both `ok`.** With no file names, `python3 -m unittest` searches the current folder for files whose names match `test*.py`, so it found `test_failed_logins.py`; `-v` (verbose) prints one line per test. The unit tests check the parsing logic on lines the author chose deliberately, including a successful login that must not count. The time on the `Ran 2 tests` line varies from run to run.
3. **`MATCH`.** `diff - expected/report.txt` compares the tool's output with the expected file: a file name of `-` tells diff to read standard input, which here is the pipe. `diff` prints nothing and succeeds when they're identical, so `&& echo MATCH` runs only on a perfect match.

That run proves the README's own instructions work on an unchanged copy. It doesn't prove they work on a different machine or Python version, so the next step is to ask a teammate to repeat it on theirs and record what they used. If her result differs, the README's version line and the checksums tell her where to look first.

The test also improved the README. Its first draft listed exit statuses 0, 1 and 2. While checking every claim, the analyst fed the tool a copy of the sample log whose last line was cut off mid-address, the kind of damage a log rotation or a bad copy can leave. This block makes that file, `cut.log`, in the fresh copy and runs the tool on it, throwing the counts away so only the messages and the status show:

**Linux**

```bash
# Copy the sample log
cp sample/auth.log cut.log
# Append a line cut off in the middle
echo "Oct 28 08:15:44 ns-portal sshd[3190]: Failed password for invalid user oracle from 203.0.11" >> cut.log
# Run the tool, hide the counts, and show the exit status (the warning still shows on stderr)
python3 failed_logins.py cut.log > /dev/null; echo "exit $?"
```

```text
line 17: skipped: looks like an sshd failure but does not parse: 'Oct 28 08:15:44 ns-portal sshd[3190]: Failed password for invalid user oracle from 203.0.11'
warning: 1 line(s) skipped
exit 3
```

The tool skipped the damaged line, said which line it was, and exited with status 3, which the first draft never mentioned. The counts it printed were real but incomplete. The analyst added status 3 to Inputs and outputs and the damaged-line case to Known limitations. That's the habit to build: every sentence in a README is a claim, and you check claims by running them.

### Check your understanding

1. The README's first line used to say "Finds the brute force guys." Why is "Counts failed SSH login attempts per source address" better, from a security point of view?
2. A colleague runs the tool on the shipped sample and gets `192.0.2.77 4` instead of 3. `sha256sum -c SHA256SUMS` reports `sample/auth.log: FAILED`. What does that tell you, and what doesn't it tell you?
3. The tool reports no failed logins for a day. A manager writes "no SSH attacks on Tuesday" in a report. Which README section should have stopped that, and what does it say?

## Common mistakes

**Writing the README from memory.** The author knows how the tool works, so the README skips steps that feel obvious, like which file to pass. The fix is to run every command in the README, exactly as written, in a fresh copy. If you didn't run it, don't publish it.

**Leaving out limitations because they look bad.** A tool that admits it can't see user-name probes or rotated logs feels weaker than one that says nothing. It isn't; it's safer, because readers stop treating silence as safety. List what the tool misses, and update the list when you find something new.

**No scope, or scope only in someone's head.** "Everyone knows it's for the portal" lasts until a new hire runs it on a partner's log. Write the approved systems, the approver and where the approval is recorded, using the same terms as the written authorization.

**Expected output that depends on luck.** If the output order changes between runs, or includes the current time, `diff` against the expected file fails even when nothing is wrong, and people learn to ignore failures. Sort with a tie-breaker and keep run-specific values out of the compared output.

**Publishing a checksum file and then editing the data.** Change the sample, regenerate the expected output, regenerate `SHA256SUMS`, and note the change in the changelog, in that order and all at once. A stale checksum file teaches readers that `FAILED` is normal.

## Try it

This takes about 40 minutes, in your terminal. You'll build, document and check a tiny tool of your own, the same way the analyst did. Everything runs as your ordinary user inside `~/m8lab`, with tools Ubuntu 24.04 already has: no sudo, no installs, no network. Run the parts in order, in one terminal; each part relies on files the earlier ones made. The Ubuntu lab guest behaves the same as WSL2 here.

**Part 1: Make the tool's folder and its sample data**

Purpose: give the tool fixed input that anyone can reproduce byte for byte.

Do: this block makes `~/m8lab/wordcount-tool` with a `sample` subfolder, moves into it and writes a five-line sample file. Your "tool" is one command, `wc -l -w`, which counts lines (`-l`) and words (`-w`).

**Linux**

```bash
# Make the Try it tool folder with a sample subfolder and move into it
mkdir -p ~/m8lab/wordcount-tool/sample && cd ~/m8lab/wordcount-tool
# Write the five-line sample input
cat > sample/notes.txt <<'EOF'
Check the portal log every morning.
Record the tool version you used.
Don't paste logs into outside services.
A well-known limit is worth writing down.
End of notes.
EOF
# Count its lines (-l) and words (-w)
wc -l -w sample/notes.txt
```

Expected: one line holding the line count, the word count, then the file name as you typed it. The line count is 5.

If it differs: if the line count isn't 5, the file doesn't hold exactly the five lines above. Run the block again; `cat >` replaces the file each time. If you see `No such file or directory`, check that the `mkdir` line ran and that you're in `wordcount-tool`.

**Part 2: Save the expected output, the checksums and the version**

Purpose: record the known-good result, a checksum for each file a reader must check, and the tool version you tested with.

Do: `> expected.txt` saves the tool's output in a file instead of printing it. `sha256sum` then writes one checksum line per file into `SHA256SUMS`. In `wc --version | head -1`, `head -1` keeps only the first line of the version text.

**Linux**

```bash
# Save that result as the expected output
wc -l -w sample/notes.txt > expected.txt
# Show it
cat expected.txt
# Record both files' checksums
sha256sum sample/notes.txt expected.txt > SHA256SUMS
# Show the checksum file
cat SHA256SUMS
# Show wc's version line
wc --version | head -1
```

Expected: the `wc` line from Part 1 again, two checksum lines (a checksum, two spaces and a file name), then one version line. On Ubuntu 24.04 it names GNU coreutils 9.4.

If it differs: Part 1 wrote a fixed file, so your two checksums should match the ones under "Check your answers" exactly. If the one for `sample/notes.txt` differs, your file isn't byte for byte the same: a typo, an extra space or a missing line. That's exactly the kind of change a checksum catches. Fix the file with Part 1, then run this whole part again. On a system other than Ubuntu 24.04 the version can differ; record whatever yours prints.

**Part 3: Write the README**

Purpose: practice every section a security tool's README needs, including scope, data handling and limitations.

Do: this block writes `README.md` in pieces. `cat > README.md` starts the file; `cat >> README.md` and `printf ... >> README.md` add to its end (`>>` appends, while `>` would wipe what's there). Each `printf '    %s\n\n' "$(...)"` runs the command inside `$( )` (command substitution, from [Bash scripting](08-02_bash-scripting.md) (Lesson 8.2)), puts its output where `%s` is, indents it four spaces and ends with a blank line (each `\n` ends a line), so Markdown shows it as code. That puts your real version line and your real example output into the README instead of something you retyped.

**Linux**

```bash
# Write the start of the README
cat > README.md <<'EOF'
# wordcount-tool

Counts the lines and words in a text file, so I can see whether a notes file has grown or shrunk.

## Scope and authorization

Only for text files I wrote myself, in ~/m8lab. Approval: me, for my own lab.
Data handling: the sample holds no personal data. Don't run this on files holding passwords or other people's data and then share the output.

## Requirements

GNU coreutils `wc`. Nothing to install. Tested with:

EOF
# Append wc's version line indented 4 spaces (a code block in Markdown)
printf '    %s\n\n' "$(wc --version | head -1)" >> README.md
# Append the Usage section
cat >> README.md <<'EOF'
## Usage

    wc -l -w FILE

Example, using the sample data in this folder:

    $ wc -l -w sample/notes.txt
EOF
# Append the real expected line, indented as a code block
printf '    %s\n\n' "$(cat expected.txt)" >> README.md
# Append the remaining sections
cat >> README.md <<'EOF'
## Inputs and outputs

- Input: one text file.
- Output: one line on standard output: the line count, the word count, then the file name as typed.
- Exit status: 0 on success; not 0 if the file can't be read.

## Check that it works

    sha256sum -c SHA256SUMS
    wc -l -w sample/notes.txt | diff - expected.txt && echo MATCH

Both must succeed. `MATCH` means your output is identical to the published one.

## Known limitations

- Counts a word as any run of characters between white space, so `Don't` and `well-known` each count as one word.
- Counts newline characters, so a last line with no newline at the end isn't counted as a line.
- The same counts don't prove the text is the same: swap one word for another and both counts stay put. Use the checksum for that.

## License

MIT (SPDX: `MIT`).

## Changelog

- 1.0.0 (2026-11-12): first release.
EOF
# Show the whole README
cat README.md
```

Expected: `cat README.md` prints the whole README, with your version line under Requirements and the real `wc` line under the example command, each indented four spaces.

If it differs: if the prompt changes to `>` and waits, a heredoc hasn't ended: the closing `EOF` must be alone on its line with no spaces. Press Ctrl+C and run the whole block again; `cat > README.md` starts the file over. If the README shows `$(wc --version | head -1)` as text, the `printf` line has single quotes around that part instead of double quotes.

**Part 4: Run the fresh-copy test**

Purpose: prove the README alone is enough to reproduce your result.

Do: copy the folder to a new one called `fresh` and run only the commands under "Check that it works". If you're repeating this part, remove the old copy first with `rm -r ~/m8lab/fresh`; otherwise `cp -r` puts the second copy inside the first.

**Linux**

```bash
# Go to the lab folder
cd ~/m8lab
# Copy the tool as a newcomer would get it
cp -r wordcount-tool fresh
# Into the copy
cd fresh
# Check the checksums
sha256sum -c SHA256SUMS
# Rerun the count and compare; MATCH if equal
wc -l -w sample/notes.txt | diff - expected.txt && echo MATCH
```

Expected: `OK` for both files, then `MATCH`.

If it differs: `FAILED` for a file means it changed after Part 2; run Part 2 again in `~/m8lab/wordcount-tool`, then repeat this part. If `diff` prints lines, the command in your README isn't the one that made `expected.txt`. The file name is part of `wc`'s output, so even `./sample/notes.txt` instead of `sample/notes.txt` breaks the match. That's also why the README uses a relative path: a path starting `/home/` would hold your user name and fail for anyone else.

**Part 5: Change the data and watch the checks catch it**

Purpose: see what a reader sees when a shipped file doesn't match.

Do: still in `~/m8lab/fresh`, add one line to the sample, then run both checks and print each exit status.

**Linux**

```bash
# Change the sample by appending a line
echo "One more line." >> sample/notes.txt
# Check the checksums again
sha256sum -c SHA256SUMS
# Show the status
echo "exit $?"
# Rerun and compare
wc -l -w sample/notes.txt | diff - expected.txt && echo MATCH
# Show the status
echo "exit $?"
```

Expected: `sample/notes.txt: FAILED`, `expected.txt: OK`, the line `sha256sum: WARNING: 1 computed checksum did NOT match` and `exit 1`. Then `diff` shows the new `wc` line (starting `<`), with 6 lines and 3 more words, and the old one (starting `>`). There's no `MATCH`, and the last line is `exit 1`.

If it differs: if `sample/notes.txt` shows `OK`, you're probably in the original folder, or you remade `SHA256SUMS` after the edit. Run `pwd`; it should end in `/m8lab/fresh`. If you run this part twice, the file grows by another line each time, so the counts go up again; that's expected.

**Part 6: Explain the controls**

Purpose: put into words why a stated scope and honest limitations protect people.

Do: answer each in two or three sentences, in your notes.

- (a) A teammate wants to run your tool on a folder of files that belong to another team. Which section of your README answers whether she may, and what should she do first?
- (b) Your tool gives the same counts for a file today as it did last week. A colleague writes "the file is unchanged." Which line of your README should stop that, and what should the colleague run instead?

Expected: each answer names a README section and an action.

If it differs: compare with "Check your answers". If you named a section your README doesn't have, add it.

**Checkable result:** Part 4 prints `OK` for both files and `MATCH`. Part 5 prints `sample/notes.txt: FAILED` and `exit 1`, and `diff` shows the old and new counts.

## Summary

- A README tells a new reader what a tool does, whether they may use it, how to run it and how to check it.
- For a security tool, the scope and authorization section and the data-handling note are controls: they stop the tool from being pointed at systems nobody approved and keep sensitive output from spreading.
- Known limitations are the most important section. They stop readers treating "nothing found" as "nothing happened."
- A license, named by its SPDX identifier, says what others may do with the code; a changelog says what changed and when.
- Fixed sample data, an expected output file, a checksum file and the recorded tool versions make a result reproducible.
- `sha256sum -c` confirms that the files listed in a checksum file are identical to the author's; `diff` against the expected file confirms the output is.
- A fresh-copy test, following only the README, is how you prove the README works. Every sentence in a README is a claim to check by running it.

### Key terms

- **README:** The plain-text file at the top of a project that tells a new reader what it is, whether they may use it, and how to run and check it.
- **Data-handling note:** A statement of what sensitive data a tool reads or produces and how to store, share and delete it.
- **Known limitations:** A README section listing what a tool can't detect, can't read or gets wrong.
- **Software license:** The legal permission that says what others may do with code, such as use, change and share it.
- **SPDX license identifier:** A short standard name for a license from the SPDX License List, such as `MIT`.
- **Changelog:** A list of the notable changes in each version of a project, newest first, with dates.
- **Expected output file:** The saved, known-good output of a tool on its sample data, kept so later runs can be compared against it.
- **Checksum:** A short value computed from a file's exact bytes that changes if any byte changes.
- **Checksum file:** A file listing the checksum of each shipped file so a reader can confirm their copy is identical.
- **Fresh-copy test:** Copying a project to a new place and following only its README to prove the README is enough to reproduce the result.

## Check your answers

1. **Because it's a claim the tool can actually back up.** The tool counts failures; it can't decide intent. "Finds the brute force guys" invites readers to treat every listed address as an attacker and every unlisted one as innocent. A precise purpose sets the right expectation and leaves the judgment to a person.
2. **The colleague's sample file isn't the one the author published, so the difference in counts says nothing about the tool.** That's the point of checking the data first. It doesn't tell you *why* the file changed (an accident, a bad copy, a deliberate edit), and a checksum file alone can't prove the published copy itself is authentic: someone who changes both the data and `SHA256SUMS` would pass the check.
3. **Known limitations.** It says the tool counts only `sshd` lines that report a `Failed` attempt and reads one file, so user-name probes, preauth disconnects and rotated or compressed logs are invisible to it, and a damaged line makes the counts incomplete (exit status 3). "Zero failed attempts in this one auth.log" is the most the result supports.

**Try it answers.**

- Part 1 should print:

```text
  5  28 sample/notes.txt
```

- Part 2 should print the following. Your two checksums must match these exactly; only the version line may differ off Ubuntu 24.04.

```text
  5  28 sample/notes.txt
cef8f0dd1cf355d26856f7febfff743b546f18b003244b57888ca9e5e7525811  sample/notes.txt
7c6d1f74101d7d985af987349708270c4864c79e8958cb9af01136edad12f81f  expected.txt
wc (GNU coreutils) 9.4
```

- Part 3: your README has every section from the lesson's example: a one-sentence purpose, Scope and authorization with a data-handling line, Requirements with your real version line, Usage with your real example output, Inputs and outputs, Check that it works, Known limitations, License and Changelog. `MIT` is a valid SPDX identifier; so are `Apache-2.0` and `GPL-3.0-or-later`. A strong limitations line for `wc`: "Counts a word as any run of characters between white space (spaces, tabs or newlines), so `Don't` and `well-known` each count as one word." Any honest, specific limitation earns the mark; "None" does not.
- Part 4 should print the shape `sample/notes.txt: OK`, `expected.txt: OK`, then `MATCH`:

```text
sample/notes.txt: OK
expected.txt: OK
MATCH
```

If `diff` printed lines instead, your expected file was made from a different command than the one in your README.

- Part 5 should print:

```text
sample/notes.txt: FAILED
expected.txt: OK
sha256sum: WARNING: 1 computed checksum did NOT match
exit 1
1c1
<   6  31 sample/notes.txt
---
>   5  28 sample/notes.txt
exit 1
```

Read it from the top: `sample/notes.txt: FAILED` and the warning line say the data isn't what you published, and the first `exit 1` is `sha256sum`'s. In the `diff` part, the `<` line is the new output and the `>` line is the saved one; the second `exit 1` is diff's status for "differences found". If you see `OK` for the changed file, you probably regenerated `SHA256SUMS` after editing.
- Part 6 (a): **Scope and authorization.** It says the tool is only for text files you wrote yourself, so another team's files are out of scope. She needs that team's owner to approve it first, recorded where others can see it, the same way the analyst's README names an approver and a ticket.
- Part 6 (b): **Known limitations.** Your third limitation says the same counts don't prove the text is the same: swapping one word for another leaves both counts unchanged. The colleague should run `sha256sum -c SHA256SUMS`, which catches any changed byte. It's the same lesson as the SSH tool: "nothing found" isn't "nothing happened".

## Sources and further reading

Sources and facts checked as of October 30, 2026, except where a line gives a later date. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- GitHub Docs, [About READMEs](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-readmes) (what a README usually covers; where GitHub looks for it), accessed October 30, 2026.
- SPDX, [MIT License](https://spdx.org/licenses/MIT.html) on the SPDX License List (identifier `MIT` and license text), accessed October 30, 2026.
- choosealicense.com, [MIT License](https://choosealicense.com/licenses/mit/) (permissions, conditions and limitations), accessed October 30, 2026.
- Keep a Changelog, [version 1.1.0](https://keepachangelog.com/en/1.1.0/) (what a changelog is; newest first; ISO 8601 dates).
- GNU Coreutils manual, [sha2 utilities](https://www.gnu.org/software/coreutils/manual/html_node/sha2-utilities.html) and [cksum common options](https://www.gnu.org/software/coreutils/manual/html_node/cksum-common-options.html) (the shared `--check` behavior and exit status), accessed November 12, 2026.
- Python documentation, [unittest command-line interface](https://docs.python.org/3/library/unittest.html#command-line-interface) (test discovery and `-v`).
- Launchpad, [rsyslog 8.2210.0-3 changelog](https://launchpad.net/debian/+source/rsyslog/8.2210.0-3) (Debian's switch to high-precision timestamps with time zone, merged into Ubuntu from 23.04), accessed November 12, 2026.
- man7.org, [sha256sum(1)](https://man7.org/linux/man-pages/man1/sha256sum.1.html) (`--check` reads the checksums listed in a file and checks them), accessed November 12, 2026.
- GitHub Docs, [Basic writing and formatting syntax](https://docs.github.com/en/get-started/writing-on-github/getting-started-with-writing-and-formatting-on-github/basic-writing-and-formatting-syntax) (headings, lists, inline code) and the GitHub Flavored Markdown Spec, [Indented code blocks](https://github.github.com/gfm/#indented-code-blocks) (four spaces), accessed November 12, 2026.
- SPDX, [Handling License Info](https://spdx.dev/learn/handling-license-info/) (one `SPDX-License-Identifier:` line per source file), accessed November 12, 2026.
- [Semantic Versioning 2.0.0](https://semver.org/) (MAJOR.MINOR.PATCH), accessed November 12, 2026.
- The Open Group, POSIX [diff](https://pubs.opengroup.org/onlinepubs/9799919799/utilities/diff.html) (normal output format, `-` as standard input, exit status) and GNU Diffutils manual, [Invoking diff](https://www.gnu.org/software/diffutils/manual/html_node/Invoking-diff.html) (exit status 0, 1, 2), accessed November 12, 2026.
- GNU Coreutils manual, [sort invocation](https://www.gnu.org/software/coreutils/manual/html_node/sort-invocation.html) (locale and `LC_ALL=C`), and Python documentation, [Value comparisons](https://docs.python.org/3/reference/expressions.html#value-comparisons) (strings compare by Unicode code point), accessed November 12, 2026.
- GNU Coreutils manual, [wc invocation](https://www.gnu.org/software/coreutils/manual/html_node/wc-invocation.html) (what counts as a word and a line), accessed November 12, 2026.

---

Previous: [Git fundamentals](08-07_git.md) (Lesson 8.7)

[Module 8 overview](00_Module_overview.md)

Next: [Python in depth: building a tested tool](08-09_python-depth.md) (Lesson 8.9)

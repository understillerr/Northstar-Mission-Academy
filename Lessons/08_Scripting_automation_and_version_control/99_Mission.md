# Mission 8: Turn repetitive log review into a tested tool

Module 8: Scripting, automation and version control

## Briefing

Every morning, someone on Northstar's small security team opens the portal's SSH authentication log and reads it by hand. They scroll for "Failed password", eyeball which addresses keep coming back, and type a count into the team channel. It takes twenty minutes on a quiet day. On a busy day it gets skipped, and nobody can say whether yesterday's count and today's were done the same way.

Your assignment: turn that chore into a tool the team can trust. "Trust" means four things:

1. **It's right**, including on the awkward lines a hand count gets wrong.
2. **It's tested**, so the next change can't quietly break it.
3. **It's versioned**, so every change has an author, a reason and a way back.
4. **It's documented**, so a teammate can run it, get the same answer and know where it may and may not be used.

You'll generate one day of SSH logs from Northstar's portal (`ns-portal`) with a supplied script, build a Python tool called `logtriage` and a Bash wrapper around it, keep it all in a Git repository, and check your tool's report against the script's answer key.

The log is generated fresh from a seed you choose, so your numbers won't match anyone else's. Every address in it comes from documentation ranges or Northstar's own lab networks. Only task 11 uses a network connection, and only to a small server on your own machine.

Plan for three and a half to five hours.

## Before you start

This Mission uses Lessons 8.1 to 8.8. The other three are not tested here: the Python in depth lesson (pytest and packages) has its own exercises and questions, and the charts and Django lessons are optional. Reread these if anything below is unfamiliar:

- [Programming fundamentals](08-01_programming-basics.md) (Lesson 8.1): dictionaries for counting, sets, functions and files.
- [Bash scripting](08-02_bash-scripting.md) (Lesson 8.2): the one-liner you'll start from, `set -euo pipefail`, quoting, `mktemp` and `trap`, exit codes.
- [Working with data: CSV, JSON, regex and SQL](08-03_data-formats.md) (Lesson 8.3): named-group regular expressions, JSON and CSV output, malformed lines, deterministic output.
- [Talking to APIs](08-04_apis.md) (Lesson 8.4): a token from the environment, following `next`, a timeout, and what to do when the server fails (task 11).
- [Injection: when data becomes code](08-05_injection.md) (Lesson 8.5): why log text must never reach a shell.
- [Writing reliable tools](08-06_reliable-tools.md) (Lesson 8.6): unittest, regression tests, idempotence, atomic writes, argparse and exit codes.
- [Git fundamentals](08-07_git.md) (Lesson 8.7): commits, branches, merges, `.gitignore` and reviewing your own history.
- [Documentation and reproducibility](08-08_documentation.md) (Lesson 8.8): what a README for a security tool must say.
- [Linux logging and auditing](../03_Linux_fundamentals/03-05_linux-logging.md) (Lesson 3.5): what the SSH lines in `auth.log` mean.

Work in your WSL2 Ubuntu terminal from Module 1, or in your lab guest. You need `python3` (3.10 or later; WSL2 Ubuntu 24.04 has 3.12) and `git`. Task 7 also uses ShellCheck from [Bash scripting](08-02_bash-scripting.md) (Lesson 8.2). Check what you have with `python3 --version`, `git --version` and `shellcheck --version`. If any of them is missing, install it. The next command changes the system: run it in WSL2 or the lab guest only.

**Linux**

```bash
# Install Python, Git and ShellCheck (changes the system: WSL2 or the lab guest only)
sudo apt update && sudo apt install python3 git shellcheck
```

If you can't install ShellCheck, carry on without it and say in your notes that it wasn't run. Nothing in this Mission needs `sudo` after that, and everything it writes stays inside `~/mission-08`. **In the lab guest, take a snapshot named `08-before-mission-8` now.** WSL2 has no snapshot button like a hypervisor's. `wsl --export` can save a copy of the whole distribution to a file, but you don't need one here: this Mission only writes inside `~/mission-08`, so deleting that folder undoes it.

**Set up the scenario.** Make a folder for the Mission (the first line below), then save the script further down in it as `mission8.py` before you run the second line. Read the script first: it's the only code in this Mission you didn't write. Then pick a seed (any whole number) and generate your log:

**Linux**

```bash
# Make the Mission folder and move into it
mkdir -p ~/mission-08 && cd ~/mission-08
# Generate your Mission data from a seed into the data folder (use your own seed and write it down)
python3 mission8.py make --seed 4127 --out data
```

Use your own seed instead of 4127, and write it down: it's how a reviewer regenerates your exact log. The samples in this Mission came from Python 3.12.3 on Ubuntu 24.04 under WSL2. The script picks its values with Python's `random` module, which doesn't promise the same choices for a seed on every Python version, so a reviewer regenerating your seed should use the same version you did. `make` prints one line with the file name, its line count and your seed. Write that line down with the output of `python3 --version`. If a reviewer's run of your seed prints a different line count, they're on a different Python version and have a different log: they should switch to your version rather than compare. The script writes `data/auth.log` and `data/.truth.json`. The second file is the answer key, used by `python3 mission8.py check`. Don't open it until you've finished task 8.

**Linux**

```python
#!/usr/bin/env python3
"""Mission 8 data generator and checker (stdlib only).

  python3 mission8.py make --seed 4127 --out data
  python3 mission8.py check data report.json

`make` writes data/auth.log (a day of SSH logs from Northstar's portal) and
data/.truth.json (the answers, used by `check`; don't open it until you finish).
`check` compares your tool's JSON report with the truth and prints PASS/FAIL.
Every address is from a documentation range or Northstar's private lab
network (10.20.30.x); nothing here touches a network.
"""
import argparse, json, os, random, sys

ATTACKERS = ['203.0.113.%d' % n for n in range(11, 250)]
OTHERS = ['198.51.100.%d' % n for n in range(11, 250)] + ['192.0.2.%d' % n for n in range(11, 250)]
GUESS_NAMES = ['admin', 'oracle', 'test', 'ubuntu', 'postgres', 'git', 'pi', 'support']


def make(seed, out):
    rng = random.Random(seed)
    events = []        # (second_of_day, kind, fields)
    truth = {}         # source -> dict

    def note(src, ts, user, ok):
        t = truth.setdefault(src, {'failures': 0, 'users': set(), 'first': None, 'last': None,
                                   'accepted_after_failure': False})
        if ok:
            if t['failures']:
                t['accepted_after_failure'] = True
            return
        t['failures'] += 1
        t['users'].add(user)
        t['first'] = ts if t['first'] is None else min(t['first'], ts)
        t['last'] = ts if t['last'] is None else max(t['last'], ts)

    def burst(src, n, start, users, gap=(2, 9)):
        t = start
        for _ in range(n):
            user = rng.choice(users)
            events.append((t, 'fail', src, user))
            t += rng.randint(*gap)
        return t

    pool = rng.sample(ATTACKERS, 4)
    heavy = pool[:rng.choice([2, 3])]
    for src in heavy:                                   # password guessers
        burst(src, rng.randint(15, 40), rng.randint(3600, 70000), GUESS_NAMES + ['root'])
    v6 = '2001:db8:%x::%x' % (rng.randint(1, 0xfff), rng.randint(1, 0xff))
    burst(v6, rng.randint(6, 12), rng.randint(3600, 70000), GUESS_NAMES)
    slow = rng.choice(OTHERS)                           # low and slow, under the threshold
    for _ in range(rng.randint(3, 4)):
        events.append((rng.randint(0, 86000), 'fail', slow, rng.choice(['root', 'admin'])))
    win = rng.choice([a for a in OTHERS if a != slow])  # guessed jlee's password
    end = burst(win, rng.randint(5, 8), rng.randint(20000, 60000), ['jlee'], gap=(20, 60))
    events.append((end + rng.randint(5, 40), 'acceptpw', win, 'jlee'))
    for _ in range(rng.randint(1, 2)):                  # staff typo, then key login
        events.append((rng.randint(28000, 30000), 'fail', '10.20.30.70', 'jdoe'))
    events.append((30500, 'acceptkey', '10.20.30.70', 'jdoe'))
    events.append((31000, 'acceptkey', '10.20.30.71', 'jlee'))
    crafted = pool[3]                                   # user name that contains " from "
    events.append((rng.randint(40000, 80000), 'fail', crafted, 'jdoe from 10.20.30.70'))
    for h in range(0, 24):                              # cron noise every hour
        events.append((h * 3600 + 17 * 60 + 1, 'cron', None, None))

    events.sort(key=lambda e: e[0])
    lines, pid = [], 1200

    def hdr(sec, prog, p):
        return 'Oct 28 %02d:%02d:%02d ns-portal %s[%d]: ' % (sec // 3600, sec % 3600 // 60, sec % 60, prog, p)

    for sec, kind, src, user in events:
        if sec >= 86400:
            sec = 86399
        pid += rng.randint(1, 7)
        ts = 'Oct 28 %02d:%02d:%02d' % (sec // 3600, sec % 3600 // 60, sec % 60)
        port = rng.randint(32768, 60999)
        if kind == 'fail':
            invalid = user not in ('root', 'jlee', 'jdoe')
            if invalid:
                lines.append(hdr(sec, 'sshd', pid) + 'Invalid user %s from %s port %d' % (user, src, port))
            lines.append(hdr(sec, 'sshd', pid) + 'pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=%s%s'
                         % (src, '' if invalid else '  user=' + user))
            lines.append(hdr(sec, 'sshd', pid) + 'Failed password for %s%s from %s port %d ssh2'
                         % ('invalid user ' if invalid else '', user, src, port))
            lines.append(hdr(sec, 'sshd', pid) + 'Connection closed by %s%s %s port %d [preauth]'
                         % ('invalid user ' if invalid else 'authenticating user ', user, src, port))
            note(src, ts, user, False)
        elif kind in ('acceptpw', 'acceptkey'):
            method = 'password' if kind == 'acceptpw' else 'publickey'
            extra = '' if kind == 'acceptpw' else ': ED25519 SHA256:%s' % ''.join(rng.choice('ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz0123456789+/') for _ in range(43))
            lines.append(hdr(sec, 'sshd', pid) + 'Accepted %s for %s from %s port %d ssh2%s' % (method, user, src, port, extra))
            lines.append(hdr(sec, 'sshd', pid) + 'pam_unix(sshd:session): session opened for user %s(uid=%d) by (uid=0)'
                         % (user, 1001 if user == 'jlee' else 1002))
            note(src, ts, user, True)
        else:
            lines.append(hdr(sec, 'CRON', pid) + 'pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)')

    # Damage: truncated lines and one line that isn't valid UTF-8.
    malformed = 0
    for _ in range(rng.randint(2, 3)):
        i = rng.randrange(len(lines))
        lines.insert(i, lines[i][:rng.randint(5, 14)])
        malformed += 1
    fails = [i for i, l in enumerate(lines) if 'Failed password for' in l]
    i = rng.choice(fails)                               # cut a failure line mid-address
    cut = lines[i]
    lines.insert(i + 1, cut[:cut.index(' from ') + 9])
    malformed += 1
    data = '\n'.join(lines).encode() + b'\n'
    pos = data.index(b'\n', len(data) // 2) + 1
    data = data[:pos] + b'\xff\xfe\x00garbage from a disk error\n' + data[pos:]
    malformed += 1

    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, 'auth.log'), 'wb') as f:
        f.write(data)
    t = {s: dict(v, users=sorted(v['users'])) for s, v in truth.items() if v['failures']}
    with open(os.path.join(out, '.truth.json'), 'w') as f:
        json.dump({'seed': seed, 'malformed_lines': malformed, 'sources': t}, f, indent=1, sort_keys=True)
    print('wrote %s (%d lines) for seed %d' % (os.path.join(out, 'auth.log'), data.count(b'\n'), seed))


def check(datadir, report_path):
    truth = json.load(open(os.path.join(datadir, '.truth.json')))
    try:
        rep = json.load(open(report_path))
    except (OSError, ValueError) as e:
        print('FAIL report is not readable JSON: %s' % e)
        return 1
    ok = True

    def result(passed, text):
        nonlocal ok
        ok = ok and passed
        print('%s %s' % ('PASS' if passed else 'FAIL', text))

    if not isinstance(rep, dict):
        print('FAIL report must be one JSON object with threshold, malformed_lines and sources')
        print('SOME CHECKS FAILED')
        return 1
    thr = rep.get('threshold')
    result(isinstance(thr, int) and thr > 0, 'threshold is a positive integer (%r)' % thr)
    rows = rep.get('sources', [])
    if not isinstance(rows, list):
        result(False, 'sources is a list (got %s)' % type(rows).__name__)
        rows = []
    bad = [r for r in rows if not isinstance(r, dict)]
    if bad:
        result(False, 'every row in sources is an object (%d are not)' % len(bad))
    rows = [r for r in rows if isinstance(r, dict)]
    got = {r.get('source'): r for r in rows}
    want = truth['sources']
    result(set(got) == set(want) and len(rows) == len(got), 'every source with failures is listed once, and nothing else (%d expected, %d listed)' % (len(want), len(rows)))
    for src in sorted(want):
        w, g = want[src], got.get(src)
        if g is None:
            continue
        result(g.get('failures') == w['failures'], '%s failures %r (expected %d)' % (src, g.get('failures'), w['failures']))
        result(sorted(g.get('users', [])) == w['users'], '%s user names tried' % src)
        result((g.get('first_seen'), g.get('last_seen')) == (w['first'], w['last']), '%s first and last seen' % src)
        if isinstance(thr, int):
            result(g.get('flagged') == (w['failures'] >= thr), '%s flagged is %r' % (src, g.get('flagged')))
        result(g.get('accepted_after_failure') == w['accepted_after_failure'], '%s accepted_after_failure is %r' % (src, g.get('accepted_after_failure')))
    order = [(-r.get('failures', 0), r.get('source', '')) for r in rows]
    result(order == sorted(order), 'sorted by failures (most first), then by source')
    result(rep.get('malformed_lines') == truth['malformed_lines'], 'malformed_lines %r (expected %d)' % (rep.get('malformed_lines'), truth['malformed_lines']))
    print('ALL CHECKS PASSED' if ok else 'SOME CHECKS FAILED')
    return 0 if ok else 1


def main():
    p = argparse.ArgumentParser(description='Mission 8 data generator and checker.')
    sub = p.add_subparsers(dest='cmd', required=True)
    m = sub.add_parser('make', help='write data/auth.log for a seed')
    m.add_argument('--seed', type=int, required=True)
    m.add_argument('--out', default='data')
    c = sub.add_parser('check', help='compare a JSON report with the truth')
    c.add_argument('datadir')
    c.add_argument('report')
    a = p.parse_args()
    if a.cmd == 'make':
        make(a.seed, a.out)
        return 0
    return check(a.datadir, a.report)


if __name__ == '__main__':
    sys.exit(main())
```

**What your tool must do.** `logtriage` reads one auth log and reports on every source address that produced at least one `Failed password` line.

- **Count** only sshd `Failed password` lines, for valid and invalid users alike. The log also has `Invalid user`, `pam_unix(sshd:auth): authentication failure` and `Connection closed` lines for the same attempts: counting those too would double-count.
- **Malformed lines** are counted, reported on stderr and skipped, never fatal. A line is malformed if it doesn't start with a syslog header (`Mon DD HH:MM:SS host program[pid]: `), or if it's an sshd line starting `Failed password` or `Accepted ` that doesn't parse completely. Blank lines are ignored. Lines from other programs (such as `CRON`) are ignored, not malformed.
- **For each source**, report the number of failures, the sorted list of user names tried, the first and last timestamps it failed at (copy the log's timestamp text exactly, such as `Oct 28 11:51:27`: the log has no year or zone, so converting it would invent one), whether it's `flagged` (failures at or over the threshold, default 5), and `accepted_after_failure` (the same address later had an `Accepted` line).
- **User names** are everything between `for ` (after an optional `invalid user `) and the last ` from ` on the line, so a name that itself contains ` from ` is kept whole.
- **Sort** sources by failures, most first, then by address as text.
- **Exit codes:** 0 if nothing is flagged, 1 if at least one source is flagged, 2 for bad input (a missing file, a threshold under 1). Malformed lines don't change the exit code here: the team's contract keeps 1 for flagged sources and reports malformed lines on stderr and in `malformed_lines`.
- **Output** JSON by default, in exactly this shape (example from one run with seed 4127; yours will differ):

```json
{
  "threshold": 5,
  "malformed_lines": 5,
  "sources": [
    {
      "source": "203.0.113.129",
      "failures": 34,
      "users": [
        "admin",
        "git",
        "oracle",
        "pi",
        "postgres",
        "root",
        "support",
        "test",
        "ubuntu"
      ],
      "first_seen": "Oct 28 11:51:27",
      "last_seen": "Oct 28 11:54:21",
      "flagged": true,
      "accepted_after_failure": false
    }
  ]
}
```

The real report continues with one object per source.

## Your tasks

Record each command and its real output in your notes as you go, with the time and your time zone.

1. **Do it by hand first.** From `~/mission-08`, count failures per address the way the team does today, with a one-liner like the one from [Bash scripting](08-02_bash-scripting.md) (Lesson 8.2) (this version also catches IPv6 sources):

    **Linux**

    ```bash
    # Failure lines (-a: treat the file as text), pull out "from ADDRESS" (-o only the match, -E extended regex), count per address, biggest first
    grep -a 'Failed password' data/auth.log | grep -oE 'from [0-9a-f.:]+' | sort | uniq -c | sort -rn
    ```

    (`-a` makes `grep` treat the file as text even though one line has bytes that aren't valid text.) With seed 4127, the bottom of the output was:

    ```
          4 from 198.51.100.223
          2 from 10.20.30.70
          1 from 203.0.113.102
          1 from 203
    ```

    Find at least two places where your own output is wrong, and the exact log lines that cause each. Look hard at any staff address (10.20.30.x) and at anything that isn't a whole address. Write down how long the hand count took you.
2. **Start the repository.** Make `~/mission-08/logtriage`, run `git init -b main`, and set `user.name` and `user.email` for this repository (`git config` without `--global`). Use a lab address such as `analyst@example.org`, as [Git fundamentals](08-07_git.md) (Lesson 8.7) advised, not your personal email: every commit in the bundle you hand in carries it. Add a `.gitignore` that excludes `data/`, `reports/`, `.env` and `__pycache__/`, and a one-line `README.md`. Commit. The generated log and your reports never go into Git: they contain user names and addresses, and they can be regenerated from the seed.
3. **Write the tests before the parser.** From `~/mission-08/logtriage`, create `tests/sample-auth.log` with the block below. It has one of every awkward case: valid and invalid users, a `pam_unix` line that must not be counted, a staff typo followed by a key login, a user name containing ` from ` and an address, an IPv6 source, a truncated line and a `CRON` line.

    **Linux**

    ```bash
    # Make a tests folder
    mkdir -p tests
    # Write a small test log whose right answer you work out by hand (data: leave as is)
    cat > tests/sample-auth.log <<'EOF'
    Oct 28 02:31:05 ns-portal sshd[2210]: Failed password for invalid user admin from 203.0.113.45 port 51122 ssh2
    Oct 28 02:31:09 ns-portal sshd[2212]: Failed password for invalid user admin from 203.0.113.45 port 51130 ssh2
    Oct 28 02:31:14 ns-portal sshd[2215]: Failed password for root from 203.0.113.45 port 51141 ssh2
    Oct 28 02:31:20 ns-portal sshd[2215]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.45  user=root
    Oct 28 08:02:44 ns-portal sshd[2301]: Failed password for jdoe from 10.20.30.70 port 50510 ssh2
    Oct 28 08:02:51 ns-portal sshd[2301]: Accepted publickey for jdoe from 10.20.30.70 port 50514 ssh2: ED25519 SHA256:exampleexampleexampleexampleexampleexample00
    Oct 28 09:10:02 ns-portal sshd[2402]: Failed password for invalid user jdoe from 10.20.30.70 from 198.51.100.77 port 40022 ssh2
    Oct 28 09:11:13 ns-portal sshd[2410]: Failed password for invalid user test from 2001:db8:5::9 port 41000 ssh2
    Oct 28 1
    Oct 28 10:17:01 ns-portal CRON[2501]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)
    EOF
    ```

    Work out by hand what the correct answer is for this file (sources, failures, users, flags, malformed count). Then write `tests/test_logtriage.py` with `unittest`: at least six tests, covering the pam line not being counted, the user name containing ` from ` (name it as a regression test for the bug you found in task 1), the IPv6 source, `accepted_after_failure`, the malformed count, and each exit code. If you know `pytest`, you may use it for your own tests and say so in your README. Then add the contract tests this Mission supplies. Save the file below as `tests/test_contract.py`, exactly as printed. It is the interface the team has agreed on, written as eleven tests that run your tool as a separate process: the JSON keys, the counts on the sample, standard error, every exit code and repeatable output. Your own tests check the inside (`parse()` and the cases you found by hand); the contract checks the outside. Build against both.

    ```python
    """test_contract.py: the contract for logtriage.py (Mission 8). Supplied with the Mission.
    Save it as tests/test_contract.py and run, from the repository folder:
        python3 -m unittest -v tests.test_contract      (or: python3 -m unittest discover -s tests)
    Every test fails until logtriage.py exists, and they pass one by one as you build it.
    It runs your tool as a separate process, the way daily-review.sh will, so it tests the
    interface (output, standard error, exit status), not how you wrote the inside."""
    import json, os, subprocess, sys, unittest

    TESTS = os.path.dirname(os.path.abspath(__file__))
    REPO = os.path.dirname(TESTS)
    SAMPLE = os.path.join(TESTS, "sample-auth.log")


    def run(*args):
        if not os.path.exists(os.path.join(REPO, "logtriage.py")):
            raise AssertionError("there is no logtriage.py in the repository folder yet")
        return subprocess.run([sys.executable, os.path.join(REPO, "logtriage.py"), *args],
                              capture_output=True, text=True, timeout=30, cwd=REPO)


    def report(*args):
        r = run(SAMPLE, *args)
        try:
            return r, json.loads(r.stdout)
        except ValueError:
            raise AssertionError("standard output is not one JSON document:\n%s\n%s" % (r.stdout[:300], r.stderr[:300]))


    class Contract(unittest.TestCase):
        def test_01_output_is_one_json_object_with_three_keys(self):
            r, rep = report()
            self.assertEqual(sorted(rep), ["malformed_lines", "sources", "threshold"])
            self.assertEqual(rep["threshold"], 5)

        def test_02_each_source_has_the_seven_fields(self):
            r, rep = report()
            for s in rep["sources"]:
                self.assertEqual(sorted(s), ["accepted_after_failure", "failures", "first_seen", "flagged",
                                             "last_seen", "source", "users"])

        def test_03_sources_and_counts_on_the_sample(self):
            r, rep = report()
            self.assertEqual([(s["source"], s["failures"]) for s in rep["sources"]],
                             [("203.0.113.45", 3), ("10.20.30.70", 1), ("198.51.100.77", 1), ("2001:db8:5::9", 1)])

        def test_04_users_are_sorted_and_timestamps_are_copied(self):
            r, rep = report()
            top = rep["sources"][0]
            self.assertEqual(top["users"], ["admin", "root"])
            self.assertEqual((top["first_seen"], top["last_seen"]), ("Oct 28 02:31:05", "Oct 28 02:31:14"))

        def test_05_one_malformed_line_reported_on_stderr_not_stdout(self):
            r, rep = report()
            self.assertEqual(rep["malformed_lines"], 1)
            self.assertIn("malformed", r.stderr)

        def test_06_accepted_after_failure(self):
            r, rep = report()
            flags = {s["source"]: s["accepted_after_failure"] for s in rep["sources"]}
            self.assertEqual(flags, {"203.0.113.45": False, "10.20.30.70": True, "198.51.100.77": False, "2001:db8:5::9": False})

        def test_07_exit_0_when_nothing_is_flagged(self):
            r, rep = report()
            self.assertEqual(r.returncode, 0)
            self.assertFalse(any(s["flagged"] for s in rep["sources"]))

        def test_08_exit_1_and_a_flag_with_a_lower_threshold(self):
            r, rep = report("--threshold", "3")
            self.assertEqual(r.returncode, 1)
            self.assertEqual([s["source"] for s in rep["sources"] if s["flagged"]], ["203.0.113.45"])
            self.assertEqual(rep["threshold"], 3)

        def test_09_exit_2_for_a_missing_file_and_no_traceback(self):
            r = run(os.path.join(TESTS, "no-such-file.log"))
            self.assertEqual(r.returncode, 2)
            self.assertEqual(r.stdout, "")
            self.assertNotIn("Traceback", r.stderr)

        def test_10_exit_2_for_a_threshold_under_1(self):
            self.assertEqual(run(SAMPLE, "--threshold", "0").returncode, 2)

        def test_11_two_runs_give_the_same_bytes(self):
            self.assertEqual(run(SAMPLE).stdout, run(SAMPLE).stdout)


    if __name__ == "__main__":
        unittest.main()
    ```

    Run `python3 -m unittest discover -s tests` from the repository folder and watch everything fail, because there's no parser yet. In the reference run, all eleven contract tests failed (`F`) with `there is no logtriage.py in the repository folder yet`. Expect your own test file to show as an error (`E`) rather than a failure: it can't even import `logtriage`. A failing suite on an empty repository is the starting line, and each test that turns to `ok` as you work is a requirement met. Nothing in the sample reaches the default threshold of 5, so for the exit-code-1 test run your tool with a lower `--threshold`, and for exit code 2 give it a file name that doesn't exist.
4. **Build `logtriage.py`.** Write a `parse()` function that reads lines and returns per-source statistics plus the malformed count, and a `main()` that uses `argparse` for the log file and `--threshold`, prints JSON to stdout, prints the malformed count to stderr, and returns the exit code. Requirements that tests won't all catch for you:
    - Open the file with `encoding='utf-8', errors='replace'` (or explain your alternative). The generated log has one line that isn't valid UTF-8, and a plain `open()` in a UTF-8 locale like WSL2's crashes on it with a `UnicodeDecodeError`.
    - Your regular expression must take the source address from the **last** ` from ` on the line, followed by `port <number> ssh2`. A `Failed password` line and an `Accepted password` line end right there. An `Accepted publickey` line goes on after `ssh2` with a colon, the key type and its fingerprint (see the sample log in task 3), and it's still a complete line, not a malformed one: if your tool calls it malformed, the checker's `malformed_lines` line will FAIL.
    - Log text is data. Your tool never passes any part of a log line to a shell or to `eval`.

    Run the tests until they pass, the eleven contract tests and your own, then commit the parser and both test files together. If a contract test and your reading of this Mission disagree, the contract wins: read the test, not just its name.
5. **Run it on the real log.** `python3 logtriage.py ../data/auth.log > ../report.json`, then `echo $?`. Expect your malformed-line message on the terminal (stderr isn't redirected) and `1`, because your log has flagged sources; anything else is a bug to fix first. Compare with your hand count from task 1, source by source. Explain each difference, and say which of your two answers you'd put in front of the IT lead and why.
6. **Add a feature on a branch.** Create a branch `csv-output`. Add `--format csv` (columns `source,failures,users,first_seen,last_seen,flagged,accepted_after_failure`, users joined with `;`) using the `csv` module, and a test for it. One warning for your README: an attacker chooses the user names in this log, and a spreadsheet can run a cell that starts with `=`, `+`, `-` or `@` as a formula. Open the CSV as plain text. Commit on the branch. Switch back to `main` and make one commit there too. Task 7's wrapper is a good one: do task 7 now on `main`, commit it, then come back here and merge with `git merge --no-ff csv-output` (`--no-ff` makes a merge commit even when a fast-forward would work, so the branch stays visible in the history). Git opens your editor with a default message, `Merge branch 'csv-output'`; save and close it, or give your own message with `-m`, as the sample graph below did. If Git reports a merge conflict, both branches changed the same lines: resolve it as in [Git fundamentals](08-07_git.md) (Lesson 8.7), rerun the tests, and record it in your notes. At the end of the Mission (after task 9's README commit), `git log --oneline --graph` in the reference run showed this shape (your IDs and messages will differ):

    ```
    * b58450e Document scope, usage, tests and limitations
    *   bf5ff07 Merge branch csv-output
    |\  
    | * 062ee34 Add --format csv
    * | 1f354c8 Add daily-review.sh wrapper
    |/  
    * 266239a Parse failed SSH logins and report per source as JSON, with tests
    * 471269b Start logtriage: README and .gitignore
    ```

7. **Wrap it for the morning run.** Write `daily-review.sh AUTH_LOG [REPORT_DIR]` in Bash. It must:
    - start with `set -euo pipefail`, quote every expansion, and exit 2 with a message on stderr for a wrong number of arguments (a usage message) or an unreadable log (name the file)
    - write the report to `REPORT_DIR/review-<UTC date>.json` (default `reports`) atomically: write to a `mktemp` file in the same folder, then `mv` it into place, with a `trap` that removes the temporary file; create `REPORT_DIR` first if it's missing, because `mktemp` can't make a file in a folder that doesn't exist
    - treat `logtriage` exit code 1 as a result, not a failure (under `set -e`, a bare command that exits 1 stops the script: that's the bug to avoid), save the report, and exit 1 itself; exit 2 if `logtriage` exits 2 or more
    - pass the log path to `logtriage.py` after `--`, so a file name starting with `-` can't be read as an option

    Then prove it's idempotent: run it twice on the same log, show both exit codes, and show with `cmp` that the two reports are identical (copy the first report outside `reports`, for example to `../first-run.json`, before the second run, or `ls -A` will list the copy too) and that only one report file and no temporary files are left (`ls -A reports`). With seed 4127, running the wrapper twice, then on a missing file, then with no arguments, each followed by `echo "\$? = $?"` (the backslash stops the first `$?` from expanding, so it prints as text), printed:

    ```
    logtriage: skipped 5 malformed line(s)
    saved reports/review-2026-10-30.json
    $? = 1
    logtriage: skipped 5 malformed line(s)
    saved reports/review-2026-10-30.json
    $? = 1
    ./daily-review.sh: cannot read ../data/missing.log
    $? = 2
    usage: ./daily-review.sh AUTH_LOG [REPORT_DIR]
    $? = 2
    ```

    and `ls -A reports` showed only `review-2026-10-30.json`. Don't run the pair across midnight UTC, or the second run gets a new date and a second file. Then show exit 0: run the wrapper on `tests/sample-auth.log` with `../sample-reports` as `REPORT_DIR`, since nothing in the sample reaches the default threshold. Finally run `shellcheck daily-review.sh` and fix what it reports until it prints nothing; if ShellCheck isn't installed, say so in your notes.

8. **Check against the answer key.** Run `python3 ../mission8.py check ../data reports/review-<date>.json` from the repository. Fix your tool (with a new test for every bug you fix) until the last line says `ALL CHECKS PASSED`. The end of a passing run with seed 4127:

    ```
    PASS 203.0.113.204 accepted_after_failure is False
    PASS sorted by failures (most first), then by source
    PASS malformed_lines 5 (expected 5)
    ALL CHECKS PASSED
    ```

    Record every FAIL you hit on the way, and the commit that fixed it.
9. **Document it.** Replace the one-line README with one a teammate could use without asking you anything: purpose; scope and authorization (which logs it may be run on, and that logs and reports contain personal data and stay out of Git); requirements with the Python version you tested; usage for both commands; the JSON fields and exit codes; how to run the tests; known limitations (at least three, such as the missing year in syslog timestamps); a license line with an SPDX identifier; and the checksum of the `mission8.py` you used (`sha256sum mission8.py`), so a reviewer can confirm they have the same generator. Real logs give you more limitations to list. Traditional syslog pads a single-digit day with a space (`Oct  8`). Since Ubuntu 23.04, the text logs start each line with an RFC 3339 timestamp instead of `Oct 28 11:51:27`, as [Linux logging and auditing](../03_Linux_fundamentals/03-05_linux-logging.md) (Lesson 3.5) showed. OpenSSH 9.8 and later split the server into `sshd` and `sshd-session`, so newer systems may log these lines under `sshd-session`, which a tool matching only `sshd` would ignore.
10. **Review your own work like a pull request.** Run `git status --short` (it should print nothing), `git ls-files` (only code, tests, the sample log, `.gitignore` and the README), and `git log --stat`. Read every commit's diff with `git log -p` as if a colleague had sent it: no real or test secrets, no generated data, no reports, no debugging leftovers. Then package the repository: `git bundle create ../mission-08.bundle --all` and `git bundle verify ../mission-08.bundle`. With seed 4127 the verify step printed:

    ```
    The bundle contains these 3 refs:
    062ee3449274b6b72b14cdc51b5352a03f860844 refs/heads/csv-output
    b58450e8ce98a637f18ca70359334528d61c289c refs/heads/main
    b58450e8ce98a637f18ca70359334528d61c289c HEAD
    The bundle records a complete history.
    The bundle uses this hash algorithm: sha1
    ../mission-08.bundle is okay
    ```
11. **Ask an API which addresses are known.** Your report says which addresses failed, not whose they are. Northstar keeps that list on a server. Save this stand-in for it as `known_api.py` in `~/mission-08`, next to `mission8.py` and outside your repository:

    ```python
    #!/usr/bin/env python3
    """known_api.py: a small teaching API for Mission 8, task 11. Supplied with the Mission.
    Lab use only: it listens on 127.0.0.1 and nowhere else. It hands out Northstar's known addresses, two per page.

      NS_API_TOKEN=ns-demo-token-not-a-secret python3 known_api.py          normal answers
      NS_API_TOKEN=ns-demo-token-not-a-secret python3 known_api.py --down   every answer is 503
    """
    import json, os, sys
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from urllib.parse import parse_qs, urlsplit

    TOKEN = os.environ.get("NS_API_TOKEN", "")
    KNOWN = [{"address": "10.20.30.70", "owner": "jdoe"}, {"address": "10.20.30.71", "owner": "jlee"},
             {"address": "10.20.30.5", "owner": "IT admin workstation"}]


    class Handler(BaseHTTPRequestHandler):
        def answer(self, status, obj):
            body = (json.dumps(obj) + "\n").encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            url = urlsplit(self.path)
            if "--down" in sys.argv:
                return self.answer(503, {"error": "temporarily unavailable"})
            if not TOKEN or self.headers.get("Authorization") != "Bearer " + TOKEN:
                return self.answer(401, {"error": "missing or wrong token"})
            page = parse_qs(url.query).get("page", ["1"])[0]
            if url.path != "/api/v1/known" or page not in ("1", "2"):
                return self.answer(404, {"error": "not found"})
            start = (int(page) - 1) * 2
            self.answer(200, {"next": "/api/v1/known?page=2" if page == "1" else None, "known": KNOWN[start:start + 2]})


    HTTPServer(("127.0.0.1", 8098), Handler).serve_forever()
    ```

    Write `known.py REPORT.json` in your repository. It must:
    - read the token from the environment variable `NS_API_TOKEN` and send it as a bearer token, never in the URL
    - get `http://127.0.0.1:8098/api/v1/known` with a timeout, and follow `next` until it is `null`
    - print one JSON object: `known`, with each source of your report that is on the list and its owner, and `unknown`, a list of the rest
    - exit 0 when it compared, 2 for a report it can't read or a missing token, and 3 when it can't get the whole list. With 2 and 3 it says why on stderr and prints nothing on stdout: an empty `known` would look like an answer

    Start the server in a second terminal, in `~/mission-08`; Ctrl+C stops it. The token is fake and made for this lab:

    **Linux**

    ```bash
    # Start the list server with the lab token; it runs until you press Ctrl+C
    NS_API_TOKEN=ns-demo-token-not-a-secret python3 known_api.py
    ```

    Then run your tool from the repository:

    **Linux**

    ```bash
    # Compare the report with the list and print the exit status
    NS_API_TOKEN=ns-demo-token-not-a-secret python3 known.py ../report.json; echo "exit $?"
    ```

    With seed 4127 the reference tool printed:

    ```text
    {
      "known": {
        "10.20.30.70": "jdoe"
      },
      "unknown": [
        "203.0.113.129",
        "203.0.113.139",
        "203.0.113.204",
        "2001:db8:e44::12",
        "192.0.2.22",
        "198.51.100.223",
        "203.0.113.102"
      ]
    }
    exit 0
    ```

    Now make it fail three ways, and record the message and the exit status of each: stop the server; start it with `--down` after the file name; and use a wrong token. Write a test for the first case, commit `known.py` and the test, and run the two `git bundle` commands of task 10 again, so your bundle holds them. The reference tool printed:

    ```text
    known: cannot read the list of known addresses: <urlopen error [Errno 111] Connection refused>
    exit 3
    known: cannot read the list of known addresses: HTTP Error 503: Service Unavailable
    exit 3
    known: cannot read the list of known addresses: HTTP Error 401: Unauthorized
    exit 3
    ```

    On Windows the first message ends differently: `[WinError 10061]` and Windows' own words for a refused connection.

    One question for your notes: an address is on the known list and has failed sign-ins. Does that make it harmless?

## What to hand in

Write these in the hand-in boxes that follow this list on the Mission page; the app saves them as you type, and **Save to course folder** writes them into your module folder in `My_Work` as `mission-08-hand-in.md` (the bundle itself, `mission-08.bundle`, stays in your lab folder):

1. **Your seed**, the command that generates your log, your Python version (`python3 --version`) and the line `make` printed.
2. **The repository bundle** from task 10, made again after task 11. A reviewer will clone it with `git clone mission-08.bundle logtriage`.
3. **Hand count versus tool**: your task 1 output, your tool's report summarized as a table (source, failures, flagged, accepted after failure), and every difference explained.
4. **The checker output** from your final passing run, and the list of FAILs you fixed with their commits. Add the last lines of `python3 -m unittest discover -s tests`, showing the count of tests and `OK`, and the output and exit status of `known.py` from task 11: one good run and the three failures.
5. **Your idempotence evidence** from task 7: both runs, both exit codes, the `cmp` result and `ls -A reports`, plus the exit-0 run on the sample log and your ShellCheck result.
6. **Answers**, two or three sentences each:
    1. One source in your log has `accepted_after_failure` true *and* is flagged. What does that combination suggest, what would you check next, and why is it more urgent than the source with the most failures?
    2. A staff address also has `accepted_after_failure` true. Why is that probably harmless, and what evidence would change your mind?
    3. The crafted line has a user name containing ` from 10.20.30.70`. If your team blocked every flagged address automatically, what could an attacker do with a parser that took the first ` from `? Tie it to [Injection: when data becomes code](08-05_injection.md) (Lesson 8.5).
    4. Your tool counts only `Failed password` lines. Name one kind of SSH attack it can't see, and what you'd add to catch it.
    5. Why do the generated log and your reports stay out of the repository, and what would you do if you found a report had been committed and pushed?
7. **One evidence note** in the seven-field format from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6), about the source that guessed a password and logged in.
8. **A three-sentence executive summary** for Northstar's IT lead: what the daily review found, what the tool now does that the hand count didn't, and how you know its numbers are right.

**Portfolio record.** The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish your own tool, tests and report instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-08` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git.** Copy your hand-in files to a folder named `module-08` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Do the same for Missions 1 to 7, in the folders `module-01` to `module-07`. Commit all eight together and push, as [Git fundamentals](08-07_git.md) (Lesson 8.7) taught. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

- [ ] `python3 -m unittest discover -s tests` passes in a fresh clone, with at least six tests including a named regression test.
- [ ] `python3 mission8.py check` prints `ALL CHECKS PASSED` for your seed.
- [ ] Your tool survives the non-UTF-8 line and every truncated line, and the malformed count matches the checker.
- [ ] Running `logtriage.py` twice on the same log gives byte-identical output.
- [ ] `daily-review.sh` exits 0, 1 and 2 in the right cases, leaves no temporary files, replaces the report rather than appending to it, and `shellcheck daily-review.sh` prints nothing (if you could install ShellCheck).
- [ ] `known.py` exits 3 and prints nothing on stdout when the server is down, and your token is in no file of the repository.
- [ ] Your note for task 11 says no: a known address isn't harmless. It can be a staff computer that somebody broke into, so ask its owner before you close it.
- [ ] No log text ever reaches a shell or `eval`: `grep -nE 'shell *= *True|os\.(system|popen)|\b(eval|exec) *\(' logtriage.py` and `grep -nw eval daily-review.sh` print nothing, or only comments and strings that name the rule (read each hit and say in your notes why it's safe). A search like this is a quick screen, not proof: you still read the code.
- [ ] `git ls-files` lists no generated data or reports, and `git log --oneline --graph` shows the merged `csv-output` branch.
- [ ] Someone with only your bundle, your seed and `mission8.py` could regenerate your log, follow your README and get your report.
- [ ] A reviewer has done exactly that: in a fresh folder, with the same Python version as yours, `python3 mission8.py make --seed YOURSEED --out data`, cloned your bundle, run your `logtriage.py` on the new `data/auth.log`, and got `ALL CHECKS PASSED` from `python3 mission8.py check` on that report. This is the check that counts, because the reviewer's run doesn't depend on your copy of `data/.truth.json`.

Limits of this Mission: `check` reads the answer key from your own folder (`data/.truth.json`), so nothing stops you opening it. That is an honor rule, not a control: a pass counts only if you didn't read the key before you finished, and your notes, not the PASS line, are what show the skill.

## If your computer can't run a VM

Task 11's server and tool run on any of these systems too. This Mission needs no root, no virtual networks and no attack tools, so any computer with Python 3.10 or later, Git and Bash can run it. On Windows, install Python from python.org and Git for Windows (both free); Git for Windows includes Git Bash, which runs `daily-review.sh`. Run everything from Git Bash, and use `python` instead of `python3` if that's what your install provides, in `daily-review.sh` too. Save `daily-review.sh` with Unix (LF) line endings: Bash fails on a script with Windows line endings. The python.org installer gives you a newer Python than 3.12, so record its version: a reviewer needs the same one to regenerate your log. One difference to expect: Git may convert line endings on Windows, so set `git config core.autocrlf false` in your repository before your first commit, and say in your notes which system you used.

A GitHub Codespace is another way ([Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7) describes it). It needs a free GitHub account and no payment card, and it stays inside the free monthly hours that page names. Nobody has run this Mission in one: check `python3 --version`, `git --version` and `bash --version` first. Create the bundle (task 10) and download it before you delete the Codespace, and record that the environment was temporary.

If you can't run code anywhere, do tasks 1, 3 and 9 on paper: predict the one-liner's mistakes from the generator script, write out the correct answer for `tests/sample-auth.log` with your reasoning, write the tests and the README in full, and state in your evidence note under "What I don't know" that the tool was never run.

---

[Module 8 overview](00_Module_overview.md)

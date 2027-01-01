# Lesson 15.6: Detection as code

Module 15: Detection engineering · about 110 minutes · status: reviewed · facts checked 2026-12-19

## Why this matters

In [Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4) you tested one Sigma rule by hand: a folder of samples, a script, and your own eyes on the PASS and FAIL lines. That works for one rule on one afternoon. A SOC keeps dozens of rules for years, and several people edit them. Someone tightens a rule to stop a noisy alert, someone else adds a value to a list, a third person "tidies" the samples, and nobody re-runs the tests because the change looked small. [Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4) showed that a one-character change can turn a rule's recall to zero. Without automation, that's found during an incident.

Detection-as-code is the answer [Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4) named: rules kept like software, in version control, with tests that run on every change and a review before anything reaches the SIEM. This lesson builds it for real, with free tools only. You'll turn Northstar's rules into a git repository where every rule has its own samples, write one test runner that checks, converts and grades every rule, make git refuse a commit that breaks a test, and, optionally, run the same tests on GitHub's free servers on every push. Then you'll work a false positive the way a detection engineer does: test first, narrow fix, reviewed change, built output.

## Before you start

This lesson builds on these:

- Commits, branches, `git diff` and code review, from [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7). Set your git name and email once, as that lesson showed, before the first commit here.
- Sigma rules, positive and negative samples, `sigma check`, and sigma-cli's SQLite backend with the `sigmasql.py` loader, from [Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4). This lesson uses the same `~/sigma-venv` with sigma-cli 4.0.1, pySigma 2.1.0 and the `sqlite`, `splunk` and `sysmon` plugins installed there. If `~/sigma-venv/bin/sigma` is missing, run that lesson's install commands first (they need internet).
- Northstar's detection list and the scheduled task technique T1053.005, from [Testing detections with adversary emulation](15-05_adversary-emulation.md) (Lesson 15.5).

Work in WSL2 Ubuntu 24.04 or a Linux VM, as an ordinary user: nothing in the worked examples needs `sudo`. One thing needs internet once: the first time `sigma check` meets a rule with tags, pySigma downloads MITRE's ATT&CK data (the `enterprise-attack.json` file from MITRE's GitHub repository) and MITRE's D3FEND data (from `d3fend.mitre.org`) to check that each tag names something real, and keeps both in `~/.cache/pysigma`. After that, the checks run offline. Without that download, `sigma check` stops with `Failed to load MITRE ATT&CK data`. The optional Try it 3 needs internet and a free GitHub account.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Lay out a detection repository where every rule has positive and negative samples, and explain why a rule without both is incomplete.
- Write and read a test runner that checks, converts and grades every rule, and use its exit status to stop a bad commit with a git hook.
- Explain why a local hook isn't enough, and run the same tests in continuous integration on every push.
- Work a false positive as a reviewed change: reproduce it as a test first, make the narrowest fix, review the diff for deleted tests, merge and build the SIEM's searches from the rules.
- Match Microsoft Sentinel's roles to analyst and engineer jobs, explain what a workbook saves, and run SOC-optimization-style checks for unused data and uncovered techniques.

## A detection repository with tests

### The problem

After [Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4), Northstar's rule lives in `~/m15lab/rules` next to four versions of itself, three sample files and two test scripts. Which file is the rule in production? Which samples belong to which rule? When the SOC adds a second rule, does it get tests too, or does someone forget? A folder of files has no rules of its own. A repository can.

### One rule, one folder of samples

A detection repository works by convention: a few fixed rules about where things live, which a script can then rely on. Northstar's are:

- `rules/` holds one Sigma rule per file, named after what it detects: `rules/office-encoded-powershell.yml`. There's one version of each rule: git keeps the history, so `-v2` and `-v3` files go away.
- `tests/<rule name>/` holds that rule's samples: `match.jsonl`, the events it must match ([Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4)'s positive samples), and `nomatch.jsonl`, the events it must not match (its negative samples). The folder name is the rule's file name without `.yml`, so a script can find a rule's tests from its name alone.
- `tools/` holds the scripts that test and build the rules.
- `README.md` writes the conventions down for the next person.

The repository's central rule is that **a rule without both sample files isn't finished**. Positives alone can't tell you about false positives; negatives alone can't tell you the rule catches anything. The test runner in the next section treats a missing or empty sample file as a failure, so nobody can add a rule and promise to write its tests later.

Samples are also how the repository remembers. Every false positive from production becomes a new line in `nomatch.jsonl`, and every missed attack becomes a new line in `match.jsonl`. A test written for a problem that was fixed, kept so the problem can't quietly come back, is a regression test ([Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6)). Each line in a sample file is one, and the file only grows. Deleting a sample is the one change that should always make a reviewer stop.

### Worked example: building the repository

This block makes the repository, moves in version 4 of the Office rule from [Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4) (the one that passed every test there, with `pwsh.exe` and `windash`), and splits [Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4)'s samples into the two files: the three original positives plus the two from its Try it 4, and the four negatives. The events are made-up Sysmon process-creation events, as in that lesson:

**Linux**

```bash
# Make the repository folder with a folder for rules, one for tests and one for tools
mkdir -p ~/m15lab/detections/rules ~/m15lab/detections/tests/office-encoded-powershell ~/m15lab/detections/tools
# Move into the repository folder
cd ~/m15lab/detections
# Start a git repository whose first branch is main
git init -q -b main
# Write the rule: version 4 from the Sigma lesson, which passed every test there
cat > rules/office-encoded-powershell.yml <<'EOF'
title: Office application starts encoded PowerShell
id: 3f6c2a9e-8b1d-4c57-9e2a-6d4f1b7c8a05
status: experimental
description: Detects Word, Excel or Outlook starting PowerShell with an encoded command, a common first step after a malicious document or email.
author: Northstar SOC
date: 2026-11-05
modified: 2026-11-14
tags:
    - attack.execution
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith:
            - '\WINWORD.EXE'
            - '\EXCEL.EXE'
            - '\OUTLOOK.EXE'
    selection_child:
        Image|endswith:
            - '\powershell.exe'
            - '\pwsh.exe'
        CommandLine|windash|contains:
            - ' -enc '
            - ' -EncodedCommand '
            - ' -e '
            - ' -ec '
            - ' -en '
    condition: all of selection_*
falsepositives:
    - Office add-ins that start PowerShell legitimately
level: high
EOF
# Write match.jsonl: the five events the rule must match (sample data from the Sigma lesson)
cat > tests/office-encoded-powershell/match.jsonl <<'EOF'
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -nop -w hidden -enc JABzAD0A"}
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell -EncodedCommand SQBFAFgA"}
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\POWERSHELL.EXE", "CommandLine": "POWERSHELL -ENC JABjAD0A"}
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "Image": "C:\\Program Files\\PowerShell\\7\\pwsh.exe", "CommandLine": "pwsh -nop -enc JABzAD0A"}
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell -nop /enc JABjAD0A"}
EOF
# Write nomatch.jsonl: the four look-alike events it must not match (sample data from the Sigma lesson)
cat > tests/office-encoded-powershell/nomatch.jsonl <<'EOF'
{"EventID": 1, "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell -enc RwBlAHQALQBEAGEAdABlAA=="}
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "Image": "C:\\Windows\\splwow64.exe", "CommandLine": "splwow64.exe 8192"}
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -NoProfile -Command Get-Content report.csv -Encoding UTF8"}
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -File \"C:\\Program Files\\CRM\\sync.ps1\""}
EOF
# Write README.md: the house rules every change to this repository follows
cat > README.md <<'EOF'
# Northstar detections

- One Sigma rule per file in rules/, named after what it detects.
- Every rule has a folder in tests/ with the same name, holding match.jsonl
  (events it must match) and nomatch.jsonl (events it must not match).
- A false positive from production becomes a new line in nomatch.jsonl;
  a missed attack becomes a new line in match.jsonl. Add the test first.
- Run python3 tools/test_rules.py before every commit. The hook does it for you.
EOF
# List every file in the repository except git's own folder
find . -path ./.git -prune -o -type f -print | sort
```

```text
./README.md
./rules/office-encoded-powershell.yml
./tests/office-encoded-powershell/match.jsonl
./tests/office-encoded-powershell/nomatch.jsonl
```

`git init -b main` names the first branch `main`. The listing is the whole convention in four lines: one rule, its two sample files, and the README. The `id` stays the one [Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4) generated: it identifies the rule across versions, so a converted search in the SIEM can always be traced back to this file.

### Check your understanding

1. Why does the repository keep only one file per rule instead of `-v2`, `-v3` and `-v4` copies?
2. A teammate adds a new rule with a `match.jsonl` file and says the negatives can wait until next week. What's missing, and why does it matter?
3. Production reports a false positive from the Office rule. What should change in the repository before the rule itself changes?

## Running the tests on every change

### The problem

Conventions only help if something checks them. In [Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4) you ran `sigmatest.py` and `sigmasql.py` by hand, one rule at a time, and read the output yourself. With ten rules that's ten commands, and the day someone is in a hurry is the day they're skipped. The tests need to run all at once, give one clear answer, and run without anyone remembering to run them.

### A test runner and its exit status

A **test runner** is a program that finds every test in a project, runs it, reports which passed and which failed, and ends with an exit status that a script, a hook or a pipeline can act on. [Bash scripting](../08_Scripting_automation_and_version_control/08-02_bash-scripting.md) (Lesson 8.2) showed the convention: exit status 0 means success, anything else means failure. Northstar's runner, `tools/test_rules.py`, does three things for every rule in `rules/`:

1. **Check:** it runs `sigma check --fail-on-issues rules/` once for the whole folder. sigma-cli 4.0.1's own help says `check` fails on rule parsing errors by default but passes on validation issues, such as two rules sharing one `id`, unless you add `--fail-on-issues`. In a repository, a shared `id` or an unknown tag is a mistake to stop, so the runner adds it.
2. **Convert:** it converts the rule with the SQLite backend, exactly as [Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4) did by hand.
3. **Grade:** it loads that rule's `match.jsonl` and `nomatch.jsonl` into an SQLite table in memory, runs the converted query, and checks every event: a `match` event the query didn't return, or a `nomatch` event it did, is a failure.

The runner reuses [Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4)'s `sigmasql.py` idea, generalized. [Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4) graded through both a teaching evaluator and the real converter, and found that only the real converter understood `windash`. The runner keeps only the real converter, so what it grades is the same pySigma translation that will produce the SIEM's searches.

### Worked example: the test runner

**Linux**

```bash
# Work in the repository
cd ~/m15lab/detections
# Write tools/test_rules.py: checks every rule, converts each one to SQL and grades it on its own samples
cat > tools/test_rules.py <<'EOF'
#!/usr/bin/env python3
"""Test every Sigma rule in rules/ against its samples in tests/<rule name>/.
1. sigma check must find no errors and no issues in rules/.
2. Every rule needs tests/<name>/match.jsonl and nomatch.jsonl, each with at least one event.
3. Each rule is converted with sigma-cli's SQLite backend and run over its own samples.
Exit status 0 means every test passed; 1 means at least one failed.
Run from the top of the repository. SIGMA names the sigma command (default ~/sigma-venv/bin/sigma)."""
import glob, json, os, sqlite3, subprocess, sys

SIGMA = os.environ.get('SIGMA', os.path.expanduser('~/sigma-venv/bin/sigma'))
failed = 0

def fail(msg):
    global failed
    failed += 1
    print('  FAIL ' + msg)

def load(path):
    """Read a .jsonl file: one event per non-empty line, as (line number, dict)."""
    return [(n, json.loads(line)) for n, line in enumerate(open(path), 1) if line.strip()]

check = subprocess.run([SIGMA, 'check', '--fail-on-issues', 'rules/'], capture_output=True, text=True)
print('sigma check: %s' % ('ok' if check.returncode == 0 else 'FAILED'))
if check.returncode != 0:
    failed += 1
    print(check.stdout + check.stderr)

for rule in sorted(glob.glob('rules/*.yml')):
    name = os.path.basename(rule)[:-4]
    print(name)
    samples = []
    for kind, want in (('match', True), ('nomatch', False)):
        path = 'tests/%s/%s.jsonl' % (name, kind)
        if not os.path.exists(path) or not load(path):
            fail('%s is missing or empty' % path)
            continue
        samples += [(path, n, event, want) for n, event in load(path)]
    out = subprocess.run([SIGMA, 'convert', '-t', 'sqlite', rule], capture_output=True, text=True)
    queries = [line.strip().rstrip(';') for line in out.stdout.splitlines() if line.startswith('SELECT')]
    if out.returncode != 0 or len(queries) != 1:
        fail('could not convert %s: %s' % (rule, out.stderr.strip()[-300:]))
        continue
    fields = sorted({k for _, _, e, _ in samples for k in e})
    db = sqlite3.connect(':memory:')
    db.execute('CREATE TABLE logs (row_id INTEGER, %s)' % ', '.join('"%s"' % f for f in fields))
    for i, (_, _, e, _) in enumerate(samples):
        db.execute('INSERT INTO logs VALUES (?%s)' % (', ?' * len(fields)), [i] + [e.get(f) for f in fields])
    hits = {row[0] for row in db.execute('SELECT row_id FROM (%s)' % queries[0])}
    for i, (path, n, e, want) in enumerate(samples):
        if (i in hits) != want:
            fail('%s line %d %s' % (path, n, 'not matched' if want else 'matched'))
    print('  %d of %d samples graded right' % (sum((i in hits) == s[3] for i, s in enumerate(samples)), len(samples)))

print('%d failed' % failed)
sys.exit(1 if failed else 0)
EOF
# Run every test
python3 tools/test_rules.py
```

```text
sigma check: ok
office-encoded-powershell
  9 of 9 samples graded right
0 failed
```

Every sample graded right, so the summary is `0 failed` and the exit status is 0. Read the script from the top:

- `SIGMA` is the path of the `sigma` command. It defaults to your virtual environment, and the environment variable `SIGMA` can replace it, which Try it 3 uses on GitHub's servers. `os.environ.get(name, default)` returns the variable's value, or the default when it isn't set.
- `fail` counts one failure and prints it. `global failed` lets the function change the counter defined outside it.
- `load` reads a `.jsonl` file into `(line number, event)` pairs. `enumerate(..., 1)` counts from 1, so a FAIL line names the same line number your editor shows, and the `if line.strip()` skips blank lines.
- `subprocess.run([...], capture_output=True, text=True)` runs a command without a shell, as a list of arguments, and keeps what it printed as text in `.stdout` and `.stderr`. Its `returncode` is the command's exit status. [Injection: when data becomes code](../08_Scripting_automation_and_version_control/08-05_injection.md) (Lesson 8.5) explained why a list beats one string passed to a shell: no file name can turn into an extra command.
- For each rule, `os.path.basename(rule)[:-4]` turns `rules/office-encoded-powershell.yml` into `office-encoded-powershell`, which finds its test folder. A missing or empty sample file is a failure, and `continue` moves to the next file.
- The converted query is the one line that starts with `SELECT`. The table gets one column per field that appears in any sample, plus `row_id`, so the script knows which events the query returned. `?` placeholders put each value into the table as data, never as SQL, as [Injection: when data becomes code](../08_Scripting_automation_and_version_control/08-05_injection.md) (Lesson 8.5) taught.
- `(i in hits) != want` is the whole test: an event's result is wrong when "the query returned it" differs from "it's a match sample". The last line exits with 1 if anything failed.

### Worked example: a hook that refuses a bad commit

The runner still has to be remembered. Git can run it for you: a **git hook** is a program Git runs at a fixed point in its work, and Git's documentation says that when the `pre-commit` hook exits with a non-zero status, `git commit` aborts before creating a commit. Hooks normally live in `.git/hooks`, which isn't part of the repository's history. Git's `core.hooksPath` setting points Git at another folder instead, so Northstar keeps its hook in a versioned `.githooks` folder, reviewed like everything else. Git ignores a hook without the executable bit. You'll meet hooks again, used to stop secrets, in [Secrets in code and pipelines](../20_Secure_development_and_supply_chain/20-05_secrets-in-code.md) (Lesson 20.5).

**Linux**

```bash
# Work in the repository
cd ~/m15lab/detections
# Make a folder for hooks that lives inside the repository, so it's versioned with the rules
mkdir -p .githooks
# Write the pre-commit hook: run every detection test, and let the commit happen only if they all pass
cat > .githooks/pre-commit <<'EOF'
#!/bin/sh
# Git runs this before every commit; a non-zero exit status stops the commit
exec python3 tools/test_rules.py
EOF
# Make the hook executable (Git ignores hooks without the executable bit)
chmod +x .githooks/pre-commit
# Tell Git to look for hooks in .githooks instead of .git/hooks
git config core.hooksPath .githooks
# Stage everything for the first commit
git add -A
# Make the first commit; the hook runs the tests first
git commit -q -m "Add Office encoded PowerShell rule, its samples and the test runner"
# Show the history: one commit
git log --oneline
```

```text
sigma check: ok
office-encoded-powershell
  9 of 9 samples graded right
0 failed
3cf697a Add Office encoded PowerShell rule, its samples and the test runner
```

The hook ran the tests before the first commit, and they passed, so the commit happened. `exec` makes the shell become `python3`, so the runner's exit status is the hook's exit status. Your commit hash differs from the one shown: it's calculated from the content, the author and the time.

Now play a teammate who finds `windash` noisy and removes it, a one-word change that looks harmless:

**Linux**

```bash
# Work in the repository
cd ~/m15lab/detections
# Play a teammate who finds windash noisy: drop it from the CommandLine line (a "small tweak")
sed -i 's/CommandLine|windash|contains:/CommandLine|contains:/' rules/office-encoded-powershell.yml
# Try to commit the tweak (-a stages every changed tracked file)
git commit -q -a -m "Simplify CommandLine match"
# Show the commit's exit status: 1 means Git refused it
echo "commit exit status: $?"
# Show what's still changed and uncommitted (M = modified)
git status --short
# Put the rule back the way the last commit had it
git restore rules/office-encoded-powershell.yml
```

```text
sigma check: ok
office-encoded-powershell
  FAIL tests/office-encoded-powershell/match.jsonl line 5 not matched
  8 of 9 samples graded right
1 failed
commit exit status: 1
 M rules/office-encoded-powershell.yml
```

The hook ran the tests, the fifth positive (`powershell -nop /enc ...`, the slash form) was no longer matched, and Git refused the commit with status 1. The change is still in the working tree, uncommitted (`M`), until `git restore` puts back the committed version. Nobody had to remember anything: the repository said no.

![How a rule change travels through a detection repository. 1, edit a rule or add a sample in rules/ or tests/. 2, tools/test_rules.py runs sigma check, converts each rule to SQL and grades it against its match.jsonl and nomatch.jsonl samples. 3, the pre-commit hook runs the same tests and refuses the commit if any fail; it lives on your PC and git commit --no-verify skips it. 4, git push: a GitHub Actions workflow runs the same tests again on a fresh runner, which a skipped hook can&#x27;t avoid. 5, a reviewer reads the diff, including any sample that was deleted, then the branch is merged and sigma convert builds the searches the SIEM gets. Any failure sends the change back to step 1: fix the rule, or add the sample that proves the fix, never delete a sample to make the tests pass.](assets/15-06-rule-change-path.svg)

### Check your understanding

4. Why does the runner use `sigma check --fail-on-issues` instead of plain `sigma check`?
5. In the second hook run, which sample failed, and what did the "small tweak" break?
6. A teammate commits with `git commit --no-verify`. What happens to the hook, and what does that tell you about where a hook's protection ends?

## Reviewing and shipping a rule change

### The problem

On Monday the SOC reports a new false positive from the Office rule. Northstar's CRM add-in runs a sync script from Outlook, and its command line ends `sync.ps1 -e prod`: the script's own option `-e` (for "environment") contains ` -e `, one of the rule's encoded-command forms. The alert fires every time anyone in sales opens Outlook. The pressure is to make the alert stop today. The risk is a fix so broad that it also hides the attack the rule exists for.

### Test first, narrow fix, reviewed change

A detection engineer works a false positive in a fixed order:

1. **Reproduce it as a test.** Copy the event into `nomatch.jsonl` and run the tests. They must fail. A test that already passes doesn't reproduce the report, and so can't prove the fix.
2. **Make the narrowest fix.** In Sigma, a **filter selection** is a selection used with `not` in the condition, to take known harmless events out of a rule's matches; Sigma's own community rules name such selections `filter_...`. Make it match the harmless event and as little else as possible: the exact parent, the exact script path, the exact start of the command line.
3. **Keep every old test.** The positives prove the fix didn't blind the rule. The other negatives prove it didn't break something else.
4. **Change it on a branch and review it.** The reviewer reads the diff, not the description. Two questions matter most: does the filter match only what it should, and did any sample disappear?
5. **Merge, then build.** The SIEM's searches are converted from the rules in `main`, not edited by hand in the SIEM, so what runs in the SIEM is always what was reviewed.

Why is this filter safe to write? Microsoft's documentation for `powershell.exe` says `-File` must be the last parameter, and that all values typed after it are interpreted as the script's path and the parameters passed to that script. So in `powershell.exe -File "C:\Program Files\CRM\sync.ps1" -e prod`, `-e` goes to the CRM script: it can't be PowerShell's encoded-command flag. And the filter requires the command line to start with that exact script path in `C:\Program Files`, where ordinary users can't write.

### Worked example: reproduce, fix, review, merge, build

First the branch and the failing test:

**Linux**

```bash
# Work in the repository
cd ~/m15lab/detections
# Make a branch for the fix and switch to it
git switch -q -c fix-crm-sync
# Add the production false positive as a new negative sample, before touching the rule (>> appends)
cat >> tests/office-encoded-powershell/nomatch.jsonl <<'EOF'
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -File \"C:\\Program Files\\CRM\\sync.ps1\" -e prod"}
EOF
# Run the tests: the new sample should fail, which proves the test reproduces the report
python3 tools/test_rules.py
```

```text
sigma check: ok
office-encoded-powershell
  FAIL tests/office-encoded-powershell/nomatch.jsonl line 5 matched
  9 of 10 samples graded right
1 failed
```

The new sample is line 5 of `nomatch.jsonl`, and the rule matched it: the report is reproduced. The runner's exit status was 1, which matters if you run it from a script. Now the narrow fix: a filter that needs both the Outlook parent and a command line that starts with the exact script path:

**Linux**

```bash
# Work in the repository
cd ~/m15lab/detections
# Rewrite the rule with a narrow filter for the CRM sync script and today's date in modified
cat > rules/office-encoded-powershell.yml <<'EOF'
title: Office application starts encoded PowerShell
id: 3f6c2a9e-8b1d-4c57-9e2a-6d4f1b7c8a05
status: experimental
description: Detects Word, Excel or Outlook starting PowerShell with an encoded command, a common first step after a malicious document or email.
author: Northstar SOC
date: 2026-11-05
modified: 2026-12-18
tags:
    - attack.execution
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith:
            - '\WINWORD.EXE'
            - '\EXCEL.EXE'
            - '\OUTLOOK.EXE'
    selection_child:
        Image|endswith:
            - '\powershell.exe'
            - '\pwsh.exe'
        CommandLine|windash|contains:
            - ' -enc '
            - ' -EncodedCommand '
            - ' -e '
            - ' -ec '
            - ' -en '
    filter_crm_sync:
        ParentImage|endswith: '\OUTLOOK.EXE'
        CommandLine|startswith: 'powershell.exe -File "C:\Program Files\CRM\sync.ps1" '
    condition: all of selection_* and not filter_crm_sync
falsepositives:
    - Office add-ins that start PowerShell legitimately
    - The CRM sync script started from Outlook with its own -e option (filtered)
level: high
EOF
# Run the tests again
python3 tools/test_rules.py
```

```text
sigma check: ok
office-encoded-powershell
  10 of 10 samples graded right
0 failed
```

All ten samples pass: the five positives still match, the four old negatives still don't, and the new one is filtered. `startswith` keeps the filter from matching the same text later in an attacker's command line, and the trailing space after `sync.ps1"` keeps it from matching a longer path that only starts the same way.

Commit the sample and the fix together, so the history shows the test that justifies the change, then look at the branch the way a reviewer would:

**Linux**

```bash
# Work in the repository
cd ~/m15lab/detections
# Commit the sample and the fix together; the hook runs the tests first
git commit -q -a -m "Filter CRM sync script false positive from Outlook rule"
# What a reviewer sees first: which files the branch changes compared with main
git diff --stat main
# The rule part of the change, line by line
git diff main -- rules/
```

```text
sigma check: ok
office-encoded-powershell
  10 of 10 samples graded right
0 failed
 rules/office-encoded-powershell.yml           | 8 ++++++--
 tests/office-encoded-powershell/nomatch.jsonl | 1 +
 2 files changed, 7 insertions(+), 2 deletions(-)
diff --git a/rules/office-encoded-powershell.yml b/rules/office-encoded-powershell.yml
index 6cc8b2a..b1558ef 100644
--- a/rules/office-encoded-powershell.yml
+++ b/rules/office-encoded-powershell.yml
@@ -4,7 +4,7 @@ status: experimental
 description: Detects Word, Excel or Outlook starting PowerShell with an encoded command, a common first step after a malicious document or email.
 author: Northstar SOC
 date: 2026-11-05
-modified: 2026-11-14
+modified: 2026-12-18
 tags:
     - attack.execution
     - attack.t1059.001
@@ -27,7 +27,11 @@ detection:
             - ' -e '
             - ' -ec '
             - ' -en '
-    condition: all of selection_*
+    filter_crm_sync:
+        ParentImage|endswith: '\OUTLOOK.EXE'
+        CommandLine|startswith: 'powershell.exe -File "C:\Program Files\CRM\sync.ps1" '
+    condition: all of selection_* and not filter_crm_sync
 falsepositives:
     - Office add-ins that start PowerShell legitimately
+    - The CRM sync script started from Outlook with its own -e option (filtered)
 level: high
```

`git diff --stat main` lists each changed file with a count of added (`+`) and removed (`-`) lines. A reviewer looks at that list first: here the tests file only gained a line, so no sample was removed. Then the rule's diff shows the whole change in context: a new filter, a new condition, an updated `modified` date and a new `falsepositives` entry. In a team, this is where a pull request page would collect the reviewer's comments ([Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7)).

Once approved, the branch goes into `main` and the SIEM's searches are built from what's there:

**Linux**

```bash
# Work in the repository
cd ~/m15lab/detections
# Go back to main
git switch -q main
# Bring in the reviewed branch (--ff-only: refuse unless main can simply move forward)
git merge -q --ff-only fix-crm-sync
# Keep build output out of the repository: it's made from the rules, never edited
printf 'build/\n' > .gitignore
# Stage the new .gitignore
git add .gitignore
# Commit it (the hook runs the tests again)
git commit -q -m "Ignore build output"
# Make a folder for what the SIEM gets
mkdir -p build
# Convert every rule in rules/ to a Splunk search for Sysmon data, written to one file
~/sigma-venv/bin/sigma convert -t splunk -p sysmon rules/ -o build/splunk-searches.txt
# Show the history
git log --oneline
# Count the lines in the build file: one search per rule
wc -l build/splunk-searches.txt
# Show only the filter part of the search (-o prints just the matching text)
grep -o "NOT (.*" build/splunk-searches.txt
```

```text
sigma check: ok
office-encoded-powershell
  10 of 10 samples graded right
0 failed
Parsing Sigma rules
2d22815 Ignore build output
fb83787 Filter CRM sync script false positive from Outlook rule
3cf697a Add Office encoded PowerShell rule, its samples and the test runner
1 build/splunk-searches.txt
NOT (ParentImage="*\\OUTLOOK.EXE" CommandLine="powershell.exe -File \"C:\\Program Files\\CRM\\sync.ps1\" *")
```

`--ff-only` merges only when `main` can simply move forward to the branch's last commit, so nothing is combined that nobody reviewed. `-o` writes every converted rule to one file, one search per line, and `build/` is in `.gitignore` because it's output: made from the rules on every build, never edited, never committed. The filter became a `NOT (...)` group in the Splunk search, with both conditions inside it. The same `rules/` folder could be converted for any other backend sigma-cli has, which is the point of writing detections in Sigma.

### Check your understanding

7. Why must the new `nomatch.jsonl` line make the tests fail before the rule is changed?
8. A teammate suggests the filter `CommandLine|contains: 'sync.ps1'` instead. What could get past the rule with that filter that can't get past Northstar's?
9. Why is `build/` listed in `.gitignore`, and where do the SIEM's searches come from?

## Running the SIEM workspace: roles, workbooks and optimization

### The problem

A detection repository decides what the rules say. The SIEM workspace they run in has its own upkeep, and it drifts the same way code does: analysts collect permissions they don't need, dashboards are copied and never checked, and data keeps arriving and being paid for after the rules that used it were retired. Microsoft Sentinel names the three jobs: roles, workbooks and SOC optimization. The course has no Sentinel workspace, so this section reviews a model of one with the same rules.

### Roles

Sentinel's built-in Azure roles, from Microsoft's roles page: **Microsoft Sentinel Reader** views data, incidents, workbooks and recommendations; **Responder** adds managing incidents; **Contributor** adds installing solutions and creating and editing analytics rules, workbooks and other resources; **Playbook Operator** lists and runs playbooks; and **Automation Contributor** lets Sentinel itself add playbooks to automation rules, never a person. Playbooks are Azure Logic Apps, a separate resource, so creating or editing one needs **Logic App Contributor**. A Reader or Responder can edit workbooks only with the Workbook Contributor role as well.

Microsoft recommends assigning the roles on the resource group that holds the workspace, so playbooks and other resources are covered too, and gives a starting point by job: analysts get Responder plus Playbook Operator, engineers get Contributor plus Logic App Contributor. For the Sentinel data lake, some jobs, such as writing tables with KQL jobs and managing data lake jobs, take Microsoft Entra roles (Security Operator, Security Administrator) rather than Azure ones.

### Workbooks

A **workbook** in Sentinel is an Azure Monitor workbook: a page of text, queries, parameters, tables and charts over the workspace's logs. Templates come with solutions from the Content hub; saving one creates an Azure resource in the workspace's resource group that holds only the workbook's JSON, never the data. A new one starts from Threat management, Workbooks, Add workbook, then Edit to add text, queries and parameters, with Logs as the data source. Viewing needs at least Workbook Reader, editing Workbook Contributor, on that resource group. Because a workbook is only queries, a workbook is as right as its queries: review them the way you review a rule.

### SOC optimization

**SOC optimization** is Sentinel's list of recommendations, recalculated every 24 hours, in the Defender portal. Microsoft's page names two families. *Data value* recommendations find ingested data that isn't earning its cost and suggest using it or a better data plan. *Coverage* recommendations find gaps: threat-based ones for kinds of attack, AI MITRE ATT&CK tagging ones, and risk-based ones for kinds of business risk. Each starts Active and can be marked In progress, Completed or Dismissed. Both families are questions you can ask of any SIEM without the feature: which data does no rule read, and which techniques of a likely attack does no rule cover?

### Worked example: review the workspace

`workspace.py` runs the three reviews on made-up data: three people's role assignments against what their jobs need, one workbook tile, and the two optimization questions.

**Linux**

```bash
# Make a folder for this section and move into it
mkdir -p ~/m15lab/workspace && cd ~/m15lab/workspace
# Write workspace.py: a teaching model of three SIEM workspace reviews, shaped like Microsoft Sentinel's roles and SOC optimization (made-up data)
cat > workspace.py <<'PY'
#!/usr/bin/env python3
"""Three reviews of one SIEM workspace, on made-up data: role assignments against least privilege, a workbook
definition rendered as text, and SOC-optimization-style checks (data no rule uses, techniques no rule covers).
A teaching model of Microsoft Sentinel's documented roles and recommendation types, not the product."""
import json

CAN = {"Microsoft Sentinel Reader": {"view"},
       "Microsoft Sentinel Responder": {"view", "manage incidents"},
       "Microsoft Sentinel Contributor": {"view", "manage incidents", "edit rules and workbooks", "manage content hub"},
       "Microsoft Sentinel Playbook Operator": {"run playbooks"},
       "Logic App Contributor": {"run playbooks", "edit playbooks"}}
PEOPLE = {"jlee (analyst)": (["Microsoft Sentinel Contributor"], {"view", "manage incidents", "run playbooks"}),
          "dana (analyst)": (["Microsoft Sentinel Responder", "Microsoft Sentinel Playbook Operator"],
                             {"view", "manage incidents", "run playbooks"}),
          "jdoe (engineer)": (["Microsoft Sentinel Contributor"],
                              {"view", "manage incidents", "edit rules and workbooks", "manage content hub", "edit playbooks"})}
print("Roles:")
for who, (roles, needs) in PEOPLE.items():
    has = set().union(*(CAN[r] for r in roles))
    extra, missing = sorted(has - needs), sorted(needs - has)
    print(f"  {who:16s} {', '.join(roles)}" + (f"; more than needed: {', '.join(extra)}" if extra else "")
          + (f"; missing: {', '.join(missing)}" if missing else "") + ("" if extra or missing else "; fits"))

# A workbook is saved as JSON: queries and how to draw them, never the data
workbook = {"items": [{"title": "Alerts per day", "query": "SecurityAlert | summarize count() by bin(TimeGenerated, 1d)",
                       "visualization": "barchart"}]}
json.dump(workbook, open("workbook.json", "w"), indent=1)
result = [("2027-01-04", 3), ("2027-01-05", 11), ("2027-01-06", 4)]      # what the query returned, made up
print("Workbook tile:", workbook["items"][0]["title"])
for day, n in result:
    print(f"  {day} {'#' * n} {n}")

# SOC optimization style: data value (tables billed but unused) and coverage (techniques for one threat)
TABLES = {"SigninLogs": 22, "OfficeActivity": 9, "CommonSecurityLog": 41, "SecurityEvent": 35}   # GB a month
RULES = {"Replayed session": ("SigninLogs", ["T1550.004"]), "Hiding inbox rule": ("OfficeActivity", ["T1564.008"]),
         "Encoded PowerShell from Office": ("SecurityEvent", ["T1059.001"])}
THREAT = ["T1566.002", "T1550.004", "T1564.008", "T1114.003", "T1528"]      # the techniques of a mailbox takeover
used = {t for t, _ in RULES.values()}
print("Data value:")
for t, gb in TABLES.items():
    if t not in used:
        print(f"  {t}: {gb} GB a month, used by no rule: add detections or move it to a cheaper tier")
covered = {x for _, techs in RULES.values() for x in techs}
print(f"Coverage for a mailbox takeover: {len([t for t in THREAT if t in covered])} of {len(THREAT)} techniques;"
      f" missing {', '.join(t for t in THREAT if t not in covered)}")
PY
# Run the three reviews
python3 workspace.py
```

Expected result:

```text
Roles:
  jlee (analyst)   Microsoft Sentinel Contributor; more than needed: edit rules and workbooks, manage content hub; missing: run playbooks
  dana (analyst)   Microsoft Sentinel Responder, Microsoft Sentinel Playbook Operator; fits
  jdoe (engineer)  Microsoft Sentinel Contributor; missing: edit playbooks
Workbook tile: Alerts per day
  2027-01-04 ### 3
  2027-01-05 ########### 11
  2027-01-06 #### 4
Data value:
  CommonSecurityLog: 41 GB a month, used by no rule: add detections or move it to a cheaper tier
Coverage for a mailbox takeover: 2 of 5 techniques; missing T1566.002, T1114.003, T1528
```

**Roles.** Jordan Lee (`jlee`) has Contributor, which can change every rule and workbook, yet still can't run the phishing playbook. Responder plus Playbook Operator, which Dana (`dana`) has, is the analyst's fit. Joe Doe (`jdoe`), the engineer, has the right Sentinel role but can't edit playbooks without Logic App Contributor.

**Workbook.** `workbook.json` holds the query and the chart type and nothing else, which is why a workbook can be reviewed and versioned like a rule. The 11 on January 5 is the day a phishing campaign arrived, which a chart shows at a glance and a list of alerts doesn't.

**Optimization.** `CommonSecurityLog`, the firewall and proxy data, is the biggest table at 41 GB a month and no rule reads it: write the detections it was bought for, or move it somewhere cheaper. The mailbox takeover is two-fifths covered. The three missing techniques are the next three rules for this repository, each with samples and a test as in the first section.

### Check your understanding

10. Jordan asks for Global Administrator "to stop permission errors". What does the review suggest instead, and why is Contributor not the answer either?
11. A manager wants to drop the table no rule uses, to save money. What two questions should be answered before that, and what does the coverage result add?

## Common mistakes

**Fixing the rule before writing the test.** Without a failing test first, you can't tell whether your change fixed the report or something else. Paste the event into the samples, watch it fail, then fix.

**Deleting or weakening a sample to get a green run.** Tests that pass because a sample is gone prove nothing. A deleted line in `match.jsonl` or `nomatch.jsonl` needs a reason in the review, every time.

**Filters as wide as the complaint.** "Ignore anything from Outlook" or "ignore anything mentioning sync.ps1" stops the false positive and hides the attack. Filter on the exact parent, path and command-line start, and keep the positives that prove the rule still fires.

**Trusting the hook as a control.** A hook lives in one clone, a new clone doesn't use it until `core.hooksPath` is set, and `git commit --no-verify` skips it. It catches honest mistakes early; only a check on a shared server, such as Try it 3's workflow, applies to every change.

**Editing searches in the SIEM instead of the rules.** A quick fix typed into the SIEM's console disappears at the next build, or worse, stays and drifts from the reviewed rule. Change the rule, test, review, build.

## Try it

This exercise takes about 45 minutes, plus 20 for the optional Part 3. Work in `~/m15lab/detections` for every part, after running the worked examples in order. If the repository gets into a state you don't recognize, delete it with `rm -rf ~/m15lab/detections` and run the worked examples again from the first block. Your commit hashes will differ from the ones shown.

**Part 1: Add a rule the repository will accept**

Purpose: add a second rule, see the runner refuse it without both sample files, then finish it.

Do: add the "New scheduled task created with schtasks.exe" rule from [Testing detections with adversary emulation](15-05_adversary-emulation.md) (Lesson 15.5)'s coverage list, with one positive sample: the command Atomic Red Team's T1053.005 test 2 runs. Don't write the negatives yet:

**Linux**

```bash
# Work in the repository
cd ~/m15lab/detections
# Make the test folder for the new rule
mkdir -p tests/schtasks-create
# Write the rule: schtasks.exe creating a scheduled task (a Northstar rule from the adversary emulation lesson's coverage list)
cat > rules/schtasks-create.yml <<'EOF'
title: New scheduled task created with schtasks.exe
id: b8a51ddc-c79e-4209-b567-efb79aeeacb6
status: experimental
description: Detects schtasks.exe creating a scheduled task, which attackers use to run code later or at every start.
author: Northstar SOC
date: 2026-12-18
tags:
    - attack.execution
    - attack.persistence
    - attack.privilege-escalation
    - attack.t1053.005
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\schtasks.exe'
        CommandLine|contains: '/create'
    condition: selection
falsepositives:
    - Installers and administrators creating tasks on purpose
level: medium
EOF
# Write match.jsonl: Atomic Red Team's T1053.005 test 2 command from the adversary emulation lesson, started from cmd.exe (sample data)
cat > tests/schtasks-create/match.jsonl <<'EOF'
{"EventID": 1, "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\schtasks.exe", "CommandLine": "SCHTASKS /Create /SC ONCE /TN spawn /TR C:\\windows\\system32\\cmd.exe /ST 20:10"}
EOF
# Run the tests
python3 tools/test_rules.py
```

```text
sigma check: ok
office-encoded-powershell
  10 of 10 samples graded right
schtasks-create
  FAIL tests/schtasks-create/nomatch.jsonl is missing or empty
  1 of 1 samples graded right
1 failed
```

Expected: the new rule converts and its one positive passes, but the runner fails with `nomatch.jsonl is missing or empty` and `1 failed`. Now write the negatives: other `schtasks.exe` command lines that create nothing. Then commit the rule and both files together:

**Linux**

```bash
# Work in the repository
cd ~/m15lab/detections
# Write nomatch.jsonl: listing a task and deleting it use schtasks.exe too, but create nothing (sample data)
cat > tests/schtasks-create/nomatch.jsonl <<'EOF'
{"EventID": 1, "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\schtasks.exe", "CommandLine": "schtasks /query /tn spawn"}
{"EventID": 1, "ParentImage": "C:\\Windows\\System32\\cmd.exe", "Image": "C:\\Windows\\System32\\schtasks.exe", "CommandLine": "SCHTASKS /Delete /TN spawn /F"}
EOF
# Stage the rule and its tests
git add rules/schtasks-create.yml tests/schtasks-create
# Commit them together; the hook runs every test first
git commit -q -m "Add schtasks.exe task creation rule with its samples"
# Show the history
git log --oneline
```

```text
sigma check: ok
office-encoded-powershell
  10 of 10 samples graded right
schtasks-create
  3 of 3 samples graded right
0 failed
8253a5d Add schtasks.exe task creation rule with its samples
2d22815 Ignore build output
fb83787 Filter CRM sync script false positive from Outlook rule
3cf697a Add Office encoded PowerShell rule, its samples and the test runner
```

Expected: the hook passes with `0 failed` and the commit is made. Why is `schtasks /query` a better negative than, say, Notepad starting? Would the rule match `schtasks -create`, written with a dash? Check with the converted query (`~/sigma-venv/bin/sigma convert -t sqlite rules/schtasks-create.yml`) before you answer.

If it differs: `sigma check: FAILED` with `InvalidATTACKTagIssue` means a tag is misspelled; with `Failed to load MITRE ATT&CK data`, connect to the internet once (Before you start). If `git commit` prints nothing and makes no commit, `git status` shows what's staged.

**Part 2: Skip the hook and catch it anyway**

Purpose: see the hook's limits for yourself, and how a broken commit gets undone.

Do: make the same `windash` tweak as the worked example, but commit with `--no-verify`, then run the tests on what's now committed:

**Linux**

```bash
# Work in the repository
cd ~/m15lab/detections
# Make the same "small tweak" as the worked example: drop windash
sed -i 's/CommandLine|windash|contains:/CommandLine|contains:/' rules/office-encoded-powershell.yml
# Commit it with --no-verify, which skips the pre-commit hook
git commit -q -a --no-verify -m "Simplify CommandLine match"
# Show the history: the tweak is in
git log --oneline -1
# Run the tests on what's now committed, and show only the summary line
python3 tools/test_rules.py | tail -1
```

```text
37092a9 Simplify CommandLine match
1 failed
```

Expected: the commit is made, though the tests fail. Undo it with `git revert`, which makes a new commit that reverses the old one, then check whether a fresh clone would even run the hook:

**Linux**

```bash
# Work in the repository
cd ~/m15lab/detections
# Undo the bad commit with a new commit that reverses it (history keeps both)
git revert --no-edit HEAD
# Show the last two commits
git log --oneline -2
# Run the tests again, and show only the summary line
python3 tools/test_rules.py | tail -1
# Remove any clone left from an earlier run
rm -rf ~/m15lab/detections-clone
# Clone the repository, as a new teammate would
git clone -q ~/m15lab/detections ~/m15lab/detections-clone
# Ask the clone where it looks for hooks; nothing printed and status 1 mean "not set"
git -C ~/m15lab/detections-clone config core.hooksPath
# Show git config's exit status: 1 means the setting is not there
echo "core.hooksPath status in the clone: $?"
```

```text
[main 743c84a] Revert "Simplify CommandLine match"
 Date: Fri Dec 18 07:41:53 2026 +0000
 1 file changed, 1 insertion(+), 1 deletion(-)
743c84a Revert "Simplify CommandLine match"
37092a9 Simplify CommandLine match
0 failed
core.hooksPath status in the clone: 1
```

Expected: after the revert the tests pass again, and both commits stay in the history. The clone prints nothing for `core.hooksPath` and status 1: a new teammate's clone runs no hook at all until they run `git config core.hooksPath .githooks` themselves. Did the hook run when `git revert` made its commit? Look at the output. What would have to exist for this mistake to be caught without anyone choosing to run the tests?

If it differs: if `git revert` stops with a conflict, you changed the rule again after the bad commit; run `git revert --abort`, then `git status`, and restore the file with `git restore` before you try again.

**Part 3: Run the same tests on GitHub Actions (optional, online)**

Purpose: run the tests where nobody can skip them: on a server, for every push.

Do: this part needs a free GitHub account and internet. **GitHub Actions** is GitHub's automation service: a **workflow** is a YAML file in a repository's `.github/workflows` folder that runs one or more jobs, each on a fresh virtual machine called a runner, when an event such as a push or a pull request happens. Running the build and tests automatically on a shared server for every push or pull request is **continuous integration (CI)**. GitHub's billing documentation says standard GitHub-hosted runners are free in public repositories, and a private repository on GitHub Free draws on an included monthly amount (about 15 seconds per run here). First write the workflow and commit it:

**Linux**

```bash
# Work in the repository
cd ~/m15lab/detections
# Make the folder GitHub reads workflows from
mkdir -p .github/workflows
# Write the workflow: on every push and pull request, install the pinned tools and run the same tests
cat > .github/workflows/detections.yml <<'EOF'
name: detections

on:
  push:
  pull_request:

permissions:
  contents: read

jobs:
  test:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-python@v7
        with:
          python-version: '3.12'
      - name: Install sigma-cli and the SQLite backend, pinned
        run: pip install sigma-cli==4.0.1 pysigma==2.1.0 pysigma-backend-sqlite==2.2.0
      - name: Test every rule
        env:
          SIGMA: sigma
        run: python tools/test_rules.py
EOF
# Stage the workflow
git add .github/workflows/detections.yml
# Commit it; the hook runs the tests here first
git commit -q -m "Run detection tests on GitHub Actions"
# Show the new commit
git log --oneline -1
```

```text
sigma check: ok
office-encoded-powershell
  10 of 10 samples graded right
schtasks-create
  3 of 3 samples graded right
0 failed
5b6f4bf Run detection tests on GitHub Actions
```

The workflow checks out the repository, installs Python 3.12 with `actions/setup-python`, installs pinned versions, including `pysigma-backend-sqlite==2.2.0`, the SQLite backend version `sigma plugin install sqlite` chose for this lesson (yours may be newer), and runs the same runner, with `SIGMA` set to the `sigma` command that `pip` put on the runner's path. `permissions: contents: read` gives the job only read access to the repository, which is all it needs.

Next, put the repository on GitHub with the GitHub CLI, `gh`, from Ubuntu's archive. The next command changes the system: run it in WSL2 or the lab guest only:

**Linux**

```bash
# Install the GitHub CLI from Ubuntu's archive
sudo apt install gh
```

Then sign in and create a private repository from your local one. `gh auth login` asks a few questions: choose GitHub.com, HTTPS, and to log in with a web browser, then enter the one-time code it prints in your browser. Its help says it stores the token in the system's credential store, or, if it finds none (common in WSL), in a plain text file; `gh auth status` says where. `gh auth setup-git` tells git to use that sign-in when it pushes:

**Linux**

```bash
# Sign in to GitHub in your browser (answer the questions, then enter the code it shows)
gh auth login
# Let git use the GitHub CLI's sign-in when it pushes
gh auth setup-git
# Create a private repository named northstar-detections from this folder, and push main to it
gh repo create northstar-detections --private --source . --remote origin --push
```

Give it a minute, then list the runs:

**Linux**
```
# List the two newest workflow runs
gh run list --limit 2
```

Now push a broken change on a branch, skipping the hook as in Part 2:

**Linux**

```bash
# Make a branch for the experiment
git switch -c try-ci
# Make the windash tweak again
sed -i 's/CommandLine|windash|contains:/CommandLine|contains:/' rules/office-encoded-powershell.yml
# Commit it, skipping the hook
git commit -q -a --no-verify -m "Simplify CommandLine match"
# Push the branch to GitHub, which starts the workflow
git push -u origin try-ci
```

After a minute, look at the failed run:

**Linux**
```
# List the two newest workflow runs
gh run list --limit 2
# Show only the log of the steps that failed; pick the failed run from the menu
gh run view --log-failed
```

Expected: two runs of the `detections` workflow: the push to `main` succeeded and the push to `try-ci` failed. The failed run's log ends with the runner's own lines, the same ones the hook would have printed. This excerpt leaves out the line with the rule's name, `schtasks-create`, before the second count:

```text
  FAIL tests/office-encoded-powershell/match.jsonl line 5 not matched
  9 of 10 samples graded right
  3 of 3 samples graded right
1 failed
##[error]Process completed with exit code 1.
```

How many seconds did each run take? What would a repository setting have to require before a branch with a failed run could be merged into `main`?

If it differs: if `gh repo create` says the name already exists, pick another name. A run stuck at `Install sigma-cli` with a version error means a typo in a pinned version. If the run fails at `sigma check` with `Failed to load MITRE ATT&CK data`, re-run it from the run's page: the runner downloads that data afresh each time. When you're done, switch back with `git switch main` and delete the branch with `git branch -D try-ci`; delete the repository on GitHub if you don't want to keep it.

**Part 4: Review a pull request that passes its tests**

Purpose: catch the change that green tests can't: one that removes a test.

Do: a teammate pushes a branch called `tidy-samples` that "tidies" the Office rule. This block plays the teammate, then shows you the branch the way a reviewer first sees it:

**Linux**

```bash
# Work in the repository
cd ~/m15lab/detections
# Play the teammate: a branch that "tidies" the rule and its samples
git switch -q -c tidy-samples
# Drop windash from the CommandLine line
sed -i 's/CommandLine|windash|contains:/CommandLine|contains:/' rules/office-encoded-powershell.yml
# Delete line 5 of match.jsonl, the /enc sample
sed -i '5d' tests/office-encoded-powershell/match.jsonl
# Commit; the hook runs the tests
git commit -q -a -m "Tidy Outlook rule and samples"
# Back to main, where you review the branch
git switch -q main
# What the branch changes, file by file
git diff --stat main tidy-samples
```

```text
sigma check: ok
office-encoded-powershell
  9 of 9 samples graded right
schtasks-create
  3 of 3 samples graded right
0 failed
 rules/office-encoded-powershell.yml         | 2 +-
 tests/office-encoded-powershell/match.jsonl | 1 -
 2 files changed, 1 insertion(+), 2 deletions(-)
```

Expected: the hook passed and the branch was committed. Now read the full diff with `git diff main tidy-samples`, and write the review comment you'd leave: approve, or request changes, and why, in two or three sentences. Which line of the stat output should have stopped you first?

If it differs: if `git switch -q -c tidy-samples` says the branch already exists, you've run the block before; delete the branch with `git branch -D tidy-samples` and run the block again.

## Summary

- A detection repository keeps one Sigma rule per file and, for each rule, a folder of samples: events it must match and events it must not. A rule without both isn't finished.
- Every false positive becomes a new negative sample and every missed attack a new positive, so the samples are the repository's memory and should only grow.
- One test runner checks every rule with `sigma check --fail-on-issues`, converts it with a real backend and grades it on its samples, ending with an exit status other tools can act on.
- A pre-commit hook runs the tests before each commit, but it lives in one clone and `--no-verify` skips it. Continuous integration runs the same tests on a server for every push.
- Work a false positive in order: reproduce it as a failing test, make the narrowest filter, keep every old test, review the diff for deleted samples, merge, then build the SIEM's searches from `main`.
- A SIEM workspace needs upkeep too: least-privilege roles (in Sentinel, Responder plus Playbook Operator for analysts, Contributor plus Logic App Contributor for engineers), workbooks that are only reviewed queries, and regular checks for data no rule uses and techniques no rule covers.

### Key terms

- **Test runner:** A program that finds every test in a project, runs it, reports which passed and failed, and ends with an exit status other tools can act on.
- **Git hook:** A program Git runs at a fixed point in its work, such as before a commit; a non-zero exit from some hooks stops the operation.
- **Filter selection:** In Sigma, a selection used with `not` in the condition to take known harmless events out of a rule's matches.
- **Workflow:** In GitHub Actions, a YAML file in a repository's `.github/workflows` folder that runs one or more jobs when an event such as a push happens.
- **Continuous integration (CI):** Running a project's build and tests automatically on a shared server for every push or pull request.
- **SOC optimization:** Microsoft Sentinel's recommendations, recalculated every 24 hours, on data value (ingested data not earning its cost) and coverage (threats and techniques the rules don't cover).

## Check your answers

1. **Because git keeps the history.** Copies make it unclear which version is in production and which samples go with which version. With one file, the current rule is the file, and `git log` and `git diff` show every earlier version and who changed it.
2. **The negative samples (`nomatch.jsonl`).** Without them, nothing tests the rule's false positives: it could match every PowerShell start in the company and still pass. The runner fails the rule until both files exist and hold at least one event.
3. **A new line in `nomatch.jsonl` with the event that caused it,** added first and shown to fail. Then change the rule until all tests pass, including the new one.
4. **Plain `sigma check` passes when it finds validation issues and fails only on errors,** as its help says (`--pass-on-issues` is the default). In a repository, issues such as two rules sharing an `id` or an unknown ATT&CK tag are mistakes, so `--fail-on-issues` makes them stop the run.
5. **Line 5 of `match.jsonl`, the `/enc` positive.** Without `windash`, the converted query looked only for the hyphen forms, so the slash form an attacker can use was no longer caught: recall dropped and nothing else showed it.
6. **The hook doesn't run at all.** Git's documentation says `--no-verify` bypasses the pre-commit hook. The hook protects only the clone it's configured in, and only from people who don't skip it: it's a convenience, not an enforcement point. A shared server that runs the tests on every push (Try it 3) is what nobody can skip.
7. **A test that already passes proves nothing about the fix.** If the new sample doesn't fail first, it isn't the event that caused the alert (a typo in the copy, a different field), and a "fix" could change nothing or the wrong thing and still go green.
8. **Anything whose command line contains `sync.ps1` anywhere.** An attacker's encoded command started from Word, Excel or Outlook only has to mention that name, for example in a file path of their own, to be filtered out. Northstar's filter needs the Outlook parent and a command line that starts with the exact script in `C:\Program Files`, where ordinary users can't write.
9. **Because it's output, rebuilt from `rules/` on every build.** Committing it would invite edits that the next build overwrites, or searches that drift from the reviewed rules. The SIEM's searches come from converting the rules in `main` with sigma-cli.

10. **The role that fits the job, not a bigger one.** Jordan needs to view data, manage incidents and run playbooks: Microsoft Sentinel Responder plus Playbook Operator, assigned on the workspace's resource group. Contributor gives rights to change every rule and workbook and still doesn't run playbooks; Global Administrator is for emergencies only.
11. **Is any rule, hunt or investigation going to need it, and is it required to be kept?** Unused today may mean the rules were never written. The coverage result adds the other side: a mailbox takeover is only two-fifths covered, so the decision is about which data the missing rules would read, not only about cost.

**Try it answers.**

1. The real run printed `FAIL tests/schtasks-create/nomatch.jsonl is missing or empty`, `1 of 1 samples graded right` and `1 failed`; after the second block, `3 of 3 samples graded right`, `0 failed` and the new commit on top of the history. **`schtasks /query` is a hard negative:** the same program, run the way administrators run it every day, so it tests that the rule depends on `/create` and not just on `schtasks.exe`. Notepad tests nothing the rule could get wrong. **No, the rule doesn't match `-create`:** the converted query is `Image LIKE '%\\schtasks.exe' ... AND CommandLine LIKE '%/create%'`, which needs the slash. `schtasks.exe` documents its options with `/`; if you find it accepting a dash in your lab, add that as a positive and use `windash`, as [Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4) did for PowerShell.
2. The real run made the commit (`Simplify CommandLine match`) and the tests then printed `1 failed`. After the revert, `git log --oneline -2` showed `Revert "Simplify CommandLine match"` above the bad commit, the tests printed `0 failed`, and the clone printed `core.hooksPath status in the clone: 1`. **The hook didn't run during `git revert`:** no test output appeared. Git's documentation describes the `pre-commit` hook as invoked by `git commit`, and the revert made its commit without it, which is one more reason not to treat the hook as a control. **What's needed is a check on a shared server** that runs on every push and that a branch must pass before it can be merged: continuous integration, Try it 3.
3. Each run takes well under a minute (15 to 17 seconds in testing): `main` succeeds and `try-ci` fails. The failed log ended with the lines shown. **A branch protection rule** (GitHub calls them rulesets or protected branches) that requires the `detections` check to pass before merging would stop the branch; without one, the red X is only a warning.
4. **Request changes.** The stat line `tests/office-encoded-powershell/match.jsonl | 1 -` should stop you first: a positive sample was deleted. The full diff shows it was the `/enc` sample, the one that fails once `windash` is removed, so the tests pass only because the test that would catch the change is gone. A review comment such as: "This removes windash and deletes the /enc positive that proves we need it. Attackers can write the flag with a slash, so please keep windash and the sample. If windash is noisy, show me the false positive as a new nomatch sample and we'll filter it narrowly."

## Sources and further reading

Sources read and every command run on December 18, 2026.

- Git, [githooks documentation](https://git-scm.com/docs/githooks): hooks in `$GIT_DIR/hooks` or the folder `core.hooksPath` names; hooks without the executable bit are ignored; `pre-commit` is invoked by `git commit`, can be bypassed with `--no-verify`, and a non-zero exit aborts the commit.
- Microsoft Learn, [about_PowerShell_exe (Windows PowerShell 5.1)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe?view=powershell-5.1): `-File` must be the last parameter, and all values after it are the script's path and its parameters.
- GitHub Docs, [Understanding GitHub Actions](https://docs.github.com/en/actions/get-started/understand-github-actions): workflows as YAML files in `.github/workflows`, triggered by events, with jobs that run on runners in fresh virtual machines.
- GitHub Docs, [GitHub Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions): standard GitHub-hosted runners are free in public repositories; private repositories draw on the plan's included compute usage ($12 USD a month on GitHub Free, $0.006 USD per minute on a standard Linux runner).
- GitHub, [actions/checkout](https://github.com/actions/checkout) (v7) and [actions/setup-python](https://github.com/actions/setup-python) (v7, `python-version`, recommended `permissions: contents: read`).
- GitHub CLI 2.45.0 from Ubuntu 24.04's archive (`apt-cache policy gh`): `gh auth login --help` (browser sign-in; the token goes to the system credential store or, without one, a plain text file), `gh auth setup-git --help`, `gh repo create --help` (`--private`, `--source`, `--remote`, `--push`). Manual: [cli.github.com/manual](https://cli.github.com/manual).
- sigma-cli 4.0.1 `sigma check --help` (`--fail-on-issues`; parsing errors fail by default, validation issues pass by default) and `sigma convert --help` (`-o`), with pySigma 2.1.0; pySigma's `sigma/data/mitre_attack.py` and `mitre_d3fend.py` (the ATT&CK and D3FEND downloads and the `~/.cache/pysigma` cache), read in the installed package.
- SigmaHQ, [Sigma rule repository](https://github.com/SigmaHQ/sigma): community rules name their exclusions `filter_...`, as in [Suspicious Execution of Powershell with Base64](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_encode.yml), read in [Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4).
- Red Canary, [Atomic Red Team T1053.005](https://github.com/redcanaryco/atomic-red-team/blob/7107ec4e200d5a337487dbaee5a379586206586d/atomics/T1053.005/T1053.005.yaml), test 2, "Scheduled task Local", pinned as in [Testing detections with adversary emulation](15-05_adversary-emulation.md) (Lesson 15.5): the `SCHTASKS /Create` command used as Try it 1's positive sample.
- Microsoft Learn, [Roles and permissions in Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/roles) (updated May 10, 2026; read December 19, 2026): the built-in roles, Logic App Contributor, Workbook Contributor, assigning at the resource group, the recommended assignments by job and the data lake roles.
- Microsoft Learn, [Visualize and monitor your data by using workbooks in Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/monitor-your-data) (updated July 1, 2026; read December 19, 2026): Azure Monitor workbooks, templates from the Content hub, saved JSON with no data, creating and editing, and Workbook Reader and Contributor.
- Microsoft Learn, [Optimize your security operations](https://learn.microsoft.com/en-us/azure/sentinel/soc-optimization/soc-optimization-access) (updated July 1, 2026; read December 19, 2026): data value and coverage recommendations, threat-based, AI MITRE ATT&CK and risk-based, the statuses and the 24-hour recalculation.

---

Previous: [Testing detections with adversary emulation](15-05_adversary-emulation.md) (Lesson 15.5)

[Module 15 overview](00_Module_overview.md)

Next: [Mission 15](99_Mission.md)

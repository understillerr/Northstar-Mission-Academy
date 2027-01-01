# Lesson 28.3: Building a portfolio

Module 28: Professional practice and portfolio · about 105 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

On October 7, 2022, Toyota Motor Corporation published an apology: 296,019 records of email addresses and customer management numbers of users of its T-Connect connected-car service might have leaked. The cause was not a break-in. In December 2017, a contractor that built the T-Connect website broke the handling rules and uploaded part of the site's source code to a GitHub account set to public. That code contained an access key for the data server holding the addresses. It stayed public until Toyota found it on September 15, 2022. Toyota made the code private that day and changed the key on September 17. Its notice says the server's access history did not show third-party access, but could not rule it out either.

Two points carry over to anyone building a portfolio, which is code and notes you publish on purpose. Making the code private did not end the exposure; changing the key did. GitHub's own documentation puts it in that order: revoke or rotate a leaked secret first, because rewriting history cannot reach copies already in other people's clones and forks. And a file deleted in a later commit is still in the history, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) showed.

This lesson builds a portfolio for Sam Example (FAKE), a learner who took this course: one project per type, each checked by the same script, then a FAKE key found in the portfolio's history, the history rebuilt clean, and projects chosen for a target job.

## Before you start

- Job families come from [Security roles and career paths](../01_Security_orientation/01-02_careers.md) (Lesson 1.2), including its section on what employers screen for. This lesson links to it instead of repeating its labor figures.
- A practice lab is from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7). Commits, clones, history and rotating a secret are from [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7); README, software license and the fresh-copy test from [Documentation and reproducibility](../08_Scripting_automation_and_version_control/08-08_documentation.md) (Lesson 8.8).
- Reproducibility is from [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5), reproducible analysis from [Correlating evidence](../17_Digital_forensics/17-07_evidence-correlation.md) (Lesson 17.7), and secret scanning and Gitleaks from [Secrets in code and pipelines](../20_Secure_development_and_supply_chain/20-05_secrets-in-code.md) (Lesson 20.5).
- You need Python 3 and Git only. No account, no network, no installs. Any Ubuntu 24.04 works: WSL2, a VM or a native install. Tested on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2) with Python 3.12.3 and Git 2.43.0; every captured output was confirmed there on November 13, 2026.

Sam Example, every project, log, policy, summary and key here is made up and labeled FAKE. Every commit uses a fixed name and date, so your commit IDs match the ones printed.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Describe what network, automation, cloud, response and risk projects each prove, and the evidence each needs.
- Write a project write-up that a stranger can reproduce, with its limits stated.
- Check a project for labels, a working reproduce command and evidence behind every claim, and say what such a check cannot judge.
- Find a deleted secret in Git history and publish a clean history instead.
- Choose three projects for a target job family and give a reason for each.

## Network and host projects

### The problem

Sam finished the course with dozens of lab folders. Nobody outside the course will open them all, and a folder with no explanation proves little. Was the output real? Did Sam write the script? Does it still run?

### Portfolios, projects and write-ups

A **portfolio** is a small, chosen set of your own work that another person can open, run and check, put together to show what you can do. Each item is a **portfolio project**: one piece of work with its files, its evidence and a write-up. A **project write-up** is the short document that says what the project is, how to reproduce it, what evidence it produced, what skills it shows and what it does not show. Here the write-up is each project's README from [Documentation and reproducibility](../08_Scripting_automation_and_version_control/08-08_documentation.md) (Lesson 8.8), with five fixed sections. Those five are the course's choice, not a standard.

The course's advice: one project someone can rerun is worth more than five screenshots, because only the first can be checked. That is reproducibility from [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5) applied to your own work.

### What network and host projects prove

They show you understand the systems everything else runs on: what is listening, what changed, what a baseline allows. Most come from a **home lab**: a practice lab you keep and extend over time, so its builds and results can feed your portfolio. Two FAKE ideas from course labs:

- A host service check: listening ports on two FAKE hosts compared with an approved baseline, from [Monitoring and service identification](../05_Core_network_services/05-07_service-identification.md) (Lesson 5.7) and [Baselines, updates and server roles](../07_Windows/07-07_windows-baselines.md) (Lesson 7.7).
- A firewall rule review from [Firewalls](../06_Network_defenses/06-01_firewalls.md) (Lesson 6.1): a FAKE ruleset checked for allow-any rules, plus a capture showing a blocked port stays blocked.

The evidence is the input files, the script, its expected output and a note explaining the finding. Every project here says "course lab, FAKE data" in its title and every data file. A list of hostnames and ports that looks real makes a reader ask where it came from and whether you had permission.

### Worked example: the first project card

`portfolio-check.py` reads a project's README and runs six checks: the five sections exist; the title and every data file say FAKE; the first command under Reproduce runs and prints exactly what `expected-output.txt` holds; every evidence item names a file that exists; every skill cites an evidence ID; at least one limit is stated. It exits 1 if anything fails. Each concept runs it on a new project.

Know what the third check does: it runs the README's command as you, with your own rights, no sandbox and a 10-second limit. Only run the checker on projects you wrote or have read line by line. `shlex.split` turns the command into a list of arguments the way the shell would, and every argument after the program name that contains a `/` or ends in a file extension must exist before anything runs. A command that runs past 10 seconds, or names a program that does not exist, stops the script with a Python traceback instead of a FAIL line: a teaching shortcut.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# umask 022 makes new files rw-r--r--, the usual default, so they get the same permissions on any system (Git stores only the executable bit, so no output below depends on it)
umask 022
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m28lab/portfolio if it is not there yet and work in it
mkdir -p ~/m28lab/portfolio && cd ~/m28lab/portfolio
# Write portfolio-check.py: runs six checks on one project's README and files (structure and evidence, not whether claims are true)
cat > portfolio-check.py <<'EOF'
"""portfolio-check.py PROJECT : check one portfolio project card (README.md) and its files.
Course lab, FAKE data. It checks structure and evidence, not whether the claims are true."""
import re, shlex, subprocess, sys
from pathlib import Path

SECTIONS = ['What it is', 'Reproduce', 'Evidence', 'Skills shown', 'What it does not show']


def sections(text):
    out, cur = {}, None
    for line in text.splitlines():
        if line.startswith('## '):
            cur = line[3:].strip()
            out[cur] = []
        elif cur is not None:
            out[cur].append(line)
    return out


def bullets(lines):
    return [l[2:].strip() for l in lines if l.startswith('- ')]


def check(project):
    proj = Path(project)
    readme = proj / 'README.md'
    text = readme.read_text() if readme.exists() else ''
    sec, res = sections(text), []
    missing = [s for s in SECTIONS if s not in sec]
    res.append(('sections', not missing, 'missing: ' + ', '.join(missing) if missing else 'all 5 present'))
    # label: the title says it, and every data file says FAKE in its name or first line
    title = text.splitlines()[0] if text else ''
    unlabeled = []
    for p in sorted(proj.rglob('*')):
        rel = p.relative_to(proj)
        if p.is_file() and (rel.parts[0] == 'data' or p.suffix in ('.csv', '.log', '.json')):
            first = p.read_text(errors='replace').split('\n', 1)[0]
            if 'FAKE' not in p.name and 'FAKE' not in first:
                unlabeled.append(rel.as_posix())
    if 'course lab, FAKE data' not in title:
        res.append(('label', False, 'title lacks "course lab, FAKE data"'))
    elif unlabeled:
        res.append(('label', False, 'no FAKE label: ' + ', '.join(unlabeled)))
    else:
        res.append(('label', True, 'title and every data file say FAKE'))
    # reproduce: the first command in backticks runs and prints expected-output.txt
    cmds = re.findall(r'`([^`]+)`', '\n'.join(sec.get('Reproduce', [])))
    expected = proj / 'expected-output.txt'
    if not cmds:
        res.append(('reproduce', False, 'no command in backticks'))
    else:
        argv = shlex.split(cmds[0])
        looks_like_file = lambda a: '/' in a or re.search(r'\.[A-Za-z]+$', a)
        absent = [a for a in argv[1:] if looks_like_file(a) and not (proj / a).exists()]
        if absent:
            res.append(('reproduce', False, 'missing file(s): ' + ', '.join(absent)))
        elif not expected.exists():
            res.append(('reproduce', False, 'no expected-output.txt to compare with'))
        else:
            r = subprocess.run(argv, cwd=proj, capture_output=True, text=True, timeout=10)
            got, want = r.stdout.splitlines(), expected.read_text().splitlines()
            if r.returncode == 0 and got == want:
                res.append(('reproduce', True, 'ran; output matches expected-output.txt'))
            else:
                n = next((i for i, (a, b) in enumerate(zip(got, want), 1) if a != b), min(len(got), len(want)) + 1)
                res.append(('reproduce', False, 'exit %d; output differs from expected-output.txt at line %d' % (r.returncode, n)))
    # evidence: E-numbered files that exist
    ev = {}
    for b in bullets(sec.get('Evidence', [])):
        m = re.match(r'(E\d+) `([^`]+)`', b)
        if m:
            ev[m.group(1)] = m.group(2)
    gone = sorted(i for i, f in ev.items() if not (proj / f).exists())
    if not ev:
        res.append(('evidence', False, 'no evidence items'))
    elif gone:
        res.append(('evidence', False, 'file missing for: ' + ', '.join(gone)))
    else:
        res.append(('evidence', True, '%d item(s) an employer can open: %s' % (len(ev), ', '.join(sorted(ev)))))
    # skills: at least two, each citing evidence that exists
    skills = bullets(sec.get('Skills shown', []))
    bad = [s for s in skills if not re.findall(r'E\d+', s) or not set(re.findall(r'E\d+', s)) <= set(ev)]
    if len(skills) < 2:
        res.append(('skills', False, 'fewer than 2 skills listed'))
    elif bad:
        res.append(('skills', False, 'no evidence for: "%s"' % bad[0][:48]))
    else:
        res.append(('skills', True, '%d skills, each cites evidence' % len(skills)))
    # limits: say what the project does not show
    lim = bullets(sec.get('What it does not show', []))
    res.append(('limits', bool(lim), '%d limit(s) stated' % len(lim) if lim else 'no limits stated'))
    return res


def main():
    proj = Path(sys.argv[1])
    res = check(proj)
    print('project:', proj.name)
    for name, ok, detail in res:
        print('%s %-9s %s' % ('PASS' if ok else 'FAIL', name, detail))
    print('score: %d/%d' % (sum(ok for _, ok, _ in res), len(res)))
    return 0 if all(ok for _, ok, _ in res) else 1


if __name__ == '__main__':
    sys.exit(main())
EOF
# The project folder this block builds, kept in P
P=projects/host-services
# Make the project folder and its data subfolder if they are not there yet
mkdir -p $P/data
# Write the project card (README.md) with its five sections
cat > $P/README.md <<'EOF'
# Host service baseline check (course lab, FAKE data)

## What it is
Compares the listening TCP ports recorded on two FAKE hosts with an approved baseline and lists every port that is not approved. Built on the service identification and baseline labs (Lessons 5.7 and 7.7).

## Reproduce
`python3 check_ports.py data/ports.csv baseline-FAKE.csv`

## Evidence
- E1 `expected-output.txt`: what the reproduce command prints.
- E2 `notes.md`: how the port lists were recorded and why the extra port is a finding.

## Skills shown
- Comparing a service inventory with an approved baseline (E1)
- Explaining why an unapproved remote-access port on a web server is a finding (E2)

## What it does not show
- Scanning a real network: the port lists are typed FAKE data, not scanner output.
- Fixing the finding: closing the port would need a change ticket and a retest.
EOF
# Write the FAKE port list as data/ports.csv (\n starts a new line)
printf 'host,port,service\nlab-db01.lab.test,22,ssh\nlab-db01.lab.test,5432,postgresql\nlab-web01.lab.test,22,ssh\nlab-web01.lab.test,443,https\nlab-web01.lab.test,3389,rdp\n' > $P/data/ports.csv
# Write the FAKE approved baseline of host and port pairs
printf 'host,port\nlab-db01.lab.test,22\nlab-db01.lab.test,5432\nlab-web01.lab.test,22\nlab-web01.lab.test,443\n' > $P/baseline-FAKE.csv
# Write check_ports.py: prints every port in the list that is not in the baseline, then the counts
cat > $P/check_ports.py <<'EOF'
import csv, sys
seen = {(r['host'], r['port'], r['service']) for r in csv.DictReader(open(sys.argv[1]))}
approved = {(r['host'], r['port']) for r in csv.DictReader(open(sys.argv[2]))}
extra = sorted(x for x in seen if (x[0], x[1]) not in approved)
for host, port, service in extra:
    print('NOT IN BASELINE', host, port, service)
print('ports checked:', len(seen), '| not in baseline:', len(extra))
EOF
# Write the project's notes file
printf '# Notes (course lab, FAKE data)\nThe port lists were typed from the Lesson 5.7 lab, not captured from a real host.\nlab-web01 should serve HTTPS only. Port 3389 (RDP) on it is remote access nobody approved,\nso it is a finding until someone shows a change ticket for it.\n' > $P/notes.md
# In the project folder (in a subshell, so this cd ends with it), save the script's output as expected-output.txt
(cd $P && python3 check_ports.py data/ports.csv baseline-FAKE.csv > expected-output.txt)
# Show the saved output
cat $P/expected-output.txt
# Check the project card; if a check fails, print the exit code instead of stopping the block
python3 portfolio-check.py $P || echo "exit code: $?"
# Print a heading
echo "-- fix: label the data file and update the reproduce command"
# Rename the data file so its name says FAKE
mv $P/data/ports.csv $P/data/ports-FAKE.csv
# Change the file name in the README's reproduce command to match (-i edits in place, # separates the parts)
sed -i 's#data/ports.csv#data/ports-FAKE.csv#' $P/README.md
# Check the project again
python3 portfolio-check.py $P
)
```
```text
NOT IN BASELINE lab-web01.lab.test 3389 rdp
ports checked: 5 | not in baseline: 1
project: host-services
PASS sections  all 5 present
FAIL label     no FAKE label: data/ports.csv
PASS reproduce ran; output matches expected-output.txt
PASS evidence  2 item(s) an employer can open: E1, E2
PASS skills    2 skills, each cites evidence
PASS limits    2 limit(s) stated
score: 5/6
exit code: 1
-- fix: label the data file and update the reproduce command
project: host-services
PASS sections  all 5 present
PASS label     title and every data file say FAKE
PASS reproduce ran; output matches expected-output.txt
PASS evidence  2 item(s) an employer can open: E1, E2
PASS skills    2 skills, each cites evidence
PASS limits    2 limit(s) stated
score: 6/6
```

The project works: it found RDP on port 3389 on lab-web01, the one port not in the baseline. The check still failed on the label: `data/ports.csv` does not say FAKE, and it reads like a real inventory. Renaming it broke nothing because the reproduce command was updated too, and the checker reran it to prove it.

### Check your understanding

1. Sam argues the host service project was fine because its output was correct all along. Explain why a reviewer still rejects a data file nobody can identify.
2. A classmate plans to show a screenshot of the firewall's settings for the rule review. Explain what evidence the review could include that a screenshot can't.

## Automation and detection projects

### The problem

Sam's detection project passed its own tests, but its write-up claimed more than its files could show.

### What they prove

Automation projects show you can make a computer do a security task the same way every time: a parser, a checker, a scheduled report, as in [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6). Detection projects show you can turn an attack idea into something that fires. A **detection rule** is a written condition over events, such as log lines, that raises an alert when events match it; a Sigma rule from [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4) is one format. A rule alone proves little. The evidence is its test: a positive sample it must catch, a negative sample of normal activity it must ignore, and a script that runs both. [Measuring a detection: precision and recall](../15_Detection_engineering/15-03_precision-and-recall.md) (Lesson 15.3) showed why: a rule that fires on everything catches every attack and is useless.

The test script is also the automation half of the project. Because it reruns in a second, every change to the rule can be checked against the same samples, and a reader can see the rule still does what the write-up says. A rule with no test is a claim; a rule with a test is evidence.

Two FAKE ideas: an SSH repeated-failure rule with samples and a test script; a log parser from Module 8 with sample input and its expected output.

The course's advice: every skill line should point at evidence. A claim a lab cannot support, such as production experience, falls apart at the first follow-up question.

### Worked example: a rule with its test

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# umask 022 makes new files rw-r--r--, the usual default, so they get the same permissions on any system (Git stores only the executable bit, so no output below depends on it)
umask 022
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the portfolio lab folder ~/m28lab/portfolio
cd ~/m28lab/portfolio
# The project folder this block builds, kept in P
P=projects/ssh-rule
# Make the project folder and its samples subfolder if they are not there yet
mkdir -p $P/samples
# Write the project card with its five sections
cat > $P/README.md <<'EOF'
# SSH repeated-failure detection rule (course lab, FAKE data)

## What it is
A detection rule that raises an alert when one source fails SSH authentication five or more times in a sample, with positive and negative samples of FAKE logs and a test script. Built on Lessons 15.3 and 15.4.

## Reproduce
`python3 test_rule.py rule-FAKE.json samples/positive-FAKE.log samples/negative-FAKE.log`

## Evidence
- E1 `expected-output.txt`: test results for both samples.
- E2 `samples/positive-FAKE.log`: six failures from one source; the rule must fire.
- E3 `samples/negative-FAKE.log`: two failures and a success; the rule must stay quiet.

## Skills shown
- Writing a detection rule as data that a script tests (E1)
- Choosing samples that prove the rule fires and stays quiet (E2, E3)
- Running this rule in a production SOC for six months

## What it does not show
- Any time window: the rule counts failures over the whole sample.
- Behavior on real traffic: two small FAKE samples cannot measure false alerts.
EOF
# Write the FAKE rule: alert on 5 or more "sshd: Failed" lines from one address
printf '{"name": "ssh-repeated-failures (FAKE)", "match": "sshd: Failed", "threshold": 5}\n' > $P/rule-FAKE.json
# For each of six seconds, write one line; done > saves all six lines as samples/positive-FAKE.log
for s in 01 04 07 10 13 16; do
  # Print one failed login from 203.0.113.50 at that second (%s takes the value of $s)
  printf '2027-03-01T10:00:%sZ lab-web01 sshd: Failed password for admin from 203.0.113.50\n' $s
done > $P/samples/positive-FAKE.log
# Write the negative sample: two failures and a success, which must not alert
printf '%s\n' '2027-03-01T11:00:02Z lab-web01 sshd: Failed password for sam from 198.51.100.7' \
  '2027-03-01T11:00:09Z lab-web01 sshd: Failed password for sam from 198.51.100.7' \
  '2027-03-01T11:00:15Z lab-web01 sshd: Accepted publickey for sam from 198.51.100.7' > $P/samples/negative-FAKE.log
# Write test_rule.py: positive samples must alert, negative ones must not; prints PASS or FAIL per sample
cat > $P/test_rule.py <<'EOF'
import json, re, sys
from collections import Counter
rule = json.load(open(sys.argv[1]))
for path in sys.argv[2:]:
    hits = Counter(re.search(r'from (\S+)', l).group(1) for l in open(path) if rule['match'] in l)
    alerts = sorted(src for src, n in hits.items() if n >= rule['threshold'])
    ok = bool(alerts) == ('positive' in path)   # positive samples must alert, negative must not
    print('%s: %d alert(s) %s -> %s' % (path, len(alerts), ' '.join(alerts) or '-', 'PASS' if ok else 'FAIL'))
EOF
# In the project folder, save the test's output as expected-output.txt
(cd $P && python3 test_rule.py rule-FAKE.json samples/positive-FAKE.log samples/negative-FAKE.log > expected-output.txt)
# Show the saved output
cat $P/expected-output.txt
# Check the project card; print the exit code if a check fails
python3 portfolio-check.py $P || echo "exit code: $?"
# Print a heading
echo "-- fix: replace the claim nothing supports with one the evidence shows"
# In the README, replace the unsupported skill line with one the evidence (E1) shows
sed -i 's/^- Running this rule in a production SOC for six months$/- Automating the test so it reruns after every rule change (E1)/' $P/README.md
# Check again; tail -2 shows only the last two lines
python3 portfolio-check.py $P | tail -2
)
```
```text
samples/positive-FAKE.log: 1 alert(s) 203.0.113.50 -> PASS
samples/negative-FAKE.log: 0 alert(s) - -> PASS
project: ssh-rule
PASS sections  all 5 present
PASS label     title and every data file say FAKE
PASS reproduce ran; output matches expected-output.txt
PASS evidence  3 item(s) an employer can open: E1, E2, E3
FAIL skills    no evidence for: "Running this rule in a production SOC for six mo"
PASS limits    2 limit(s) stated
score: 5/6
exit code: 1
-- fix: replace the claim nothing supports with one the evidence shows
PASS limits    2 limit(s) stated
score: 6/6
```

The test passed both samples: one alert for 203.0.113.50 in the positive sample, none in the negative one. The check failed only on skills: the third line cites no evidence, and no file could support it, because it is not true of a course lab. The fix replaces it with something E1 does show. The limits stay: no time window, and two small samples cannot measure false alerts.

Two shortcuts in `test_rule.py` are worth naming. It decides whether a sample must alert from the word `positive` in its file name, a plain substring test, so name samples with care. And its match string `sshd: Failed` fits these FAKE lines only: real sshd lines in an authentication log usually carry a process ID, such as `sshd[812]: Failed password`, so this rule would miss them. That is one more reason the write-up claims nothing about real traffic.

### Check your understanding

3. Explain to a classmate what the negative sample proves that the positive sample can't.
4. A classmate added "(E1)" to the production claim to get it past the checker. Explain why that wasn't an acceptable fix.

## Cloud and application projects

### The problem

Sam renamed a script and forgot the README. Anyone who follows it fails at step one.

### What they prove

Cloud projects show you can read and reason about configuration you never touch physically: IAM policies, storage settings, logging (Module 23). Application projects show you understand how web applications fail and how to confirm a fix (Module 21). Both are easy to publish carelessly. Real account IDs, bucket names and tokens do not belong in a portfolio, and neither does testing anything you do not own, as [Law, ethics and permission](../01_Security_orientation/01-04_law-and-ethics.md) (Lesson 1.4) explained. FAKE policy files and your own lab application are enough. Two FAKE ideas:

- An IAM policy review from [Cloud IAM policies](../23_Cloud_security/23-03_cloud-iam.md) (Lesson 23.3): flag statements that allow every action or every resource, and show the least-privilege rewrite.
- An access control test from [Broken access control](../21_Web_and_API_security/21-03_broken-access-control.md) (Lesson 21.3): a FAKE list of requests with the expected allow or deny for each role, compared with responses saved from your own lab app.

For an application project, say in the write-up whose system was tested and under what permission: "my own lab app on localhost" is enough. A reader should never have to wonder whether a test touched someone else's site.

[Documentation and reproducibility](../08_Scripting_automation_and_version_control/08-08_documentation.md) (Lesson 8.8)'s fresh-copy test is the standard: a stranger follows only the README and gets your result. The checker runs a small version of it: the files the command names exist, the command runs, and its output matches.

### Worked example: a reproduce command that cannot work

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# umask 022 makes new files rw-r--r--, the usual default, so they get the same permissions on any system (Git stores only the executable bit, so no output below depends on it)
umask 022
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the portfolio lab folder ~/m28lab/portfolio
cd ~/m28lab/portfolio
# The project folder this block builds, kept in P
P=projects/iam-review
# Make the project folder and its policies subfolder if they are not there yet
mkdir -p $P/policies
# Write the project card with its five sections
cat > $P/README.md <<'EOF'
# Cloud IAM policy review (course lab, FAKE data)

## What it is
Flags FAKE cloud IAM policy statements that allow every action or every resource, the over-broad grants from the cloud IAM lab (Lesson 23.3).

## Reproduce
`python3 review_policies.py policies`

## Evidence
- E1 `expected-output.txt`: the review of two FAKE policies.
- E2 `notes.md`: the least-privilege rewrite of the flagged statement.

## Skills shown
- Reading IAM policy JSON and spotting wildcard grants (E1)
- Rewriting an over-broad statement to least privilege (E2)

## What it does not show
- A real cloud account: no API was called; the policies are FAKE files.
- Conditions, deny statements or permission boundaries, which the script ignores.
EOF
# Write a FAKE policy that allows every action on every resource
printf '{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}\n' > $P/policies/admin-FAKE.json
# Write a FAKE policy that only allows reading objects in one bucket
printf '{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::lab-reports-fake/*"}]}\n' > $P/policies/reader-FAKE.json
# Write review.py: flags every Allow statement with a * action or * resource, then counts them
cat > $P/review.py <<'EOF'
import json, sys
from pathlib import Path
flagged = total = 0
for p in sorted(Path(sys.argv[1]).glob('*.json')):
    for i, st in enumerate(json.loads(p.read_text())['Statement'], 1):
        acts = st['Action'] if isinstance(st['Action'], list) else [st['Action']]
        wild = st['Effect'] == 'Allow' and ('*' in acts or st['Resource'] == '*')
        total, flagged = total + 1, flagged + wild
        print('%-16s stmt %d %s action=%s resource=%s %s' % (p.name, i, st['Effect'], ','.join(acts), st['Resource'], 'FLAG' if wild else 'ok'))
print('flagged: %d of %d statements' % (flagged, total))
EOF
# Write the project's notes file
printf '# Notes (course lab, FAKE data)\nadmin-FAKE.json allows every action on every resource. The lab task only needed to read reports,\nso the rewrite is the reader policy: s3:GetObject on arn:aws:s3:::lab-reports-fake/* only.\n' > $P/notes.md
# In the project folder, save the review's output as expected-output.txt
(cd $P && python3 review.py policies > expected-output.txt)
# Show the saved output
cat $P/expected-output.txt
# Check the project card; print the exit code if a check fails
python3 portfolio-check.py $P || echo "exit code: $?"
# Print a heading
echo "-- fix: the script is review.py"
# Fix the script name in the README
sed -i 's/review_policies.py/review.py/' $P/README.md
# Check again; grep -E keeps only the reproduce result and the score
python3 portfolio-check.py $P | grep -E '^(PASS|FAIL) reproduce|^score'
)
```
```text
admin-FAKE.json  stmt 1 Allow action=* resource=* FLAG
reader-FAKE.json stmt 1 Allow action=s3:GetObject resource=arn:aws:s3:::lab-reports-fake/* ok
flagged: 1 of 2 statements
project: iam-review
PASS sections  all 5 present
PASS label     title and every data file say FAKE
FAIL reproduce missing file(s): review_policies.py
PASS evidence  2 item(s) an employer can open: E1, E2
PASS skills    2 skills, each cites evidence
PASS limits    2 limit(s) stated
score: 5/6
exit code: 1
-- fix: the script is review.py
PASS reproduce ran; output matches expected-output.txt
score: 6/6
```

The script works: it flagged admin-FAKE.json, which allows every action on every resource, and passed the reader policy. The checker refused to run the command because `review_policies.py` does not exist; the script is `review.py`. After the fix, the output matches. The limits section matters here: the script ignores conditions, deny statements and permission boundaries. Saying so keeps a reader from assuming it does more. A published version should add two more limits: the script flags a Resource only when it is the single string `"*"`, so a list such as `["*"]` passes as ok, and it flags only the action `*`, not a service-wide wildcard such as `s3:*`. Both are valid IAM policy JSON.

### Check your understanding

5. Explain to a classmate why the checker stopped before running the reproduce command.
6. A classmate wants to publish a project built on their own real cloud account as it is. Explain two changes it needs first.

## Response and analysis projects

### The problem

Sam's timeline was correct when it was saved. Then the data changed and the saved result did not.

### What they prove

They show you can take messy evidence and reach a conclusion someone else can check: a timeline, a scoping note, a correlated finding (Modules 16 and 17). The bar is reproducible analysis from [Correlating evidence](../17_Digital_forensics/17-07_evidence-correlation.md) (Lesson 17.7): stated inputs, steps and environment that give the stated result. Keep observations and inferences apart, as [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5) taught. Sam's write-up says 203.0.113.9 logged in as svc-web, which the logs show, and marks "someone there knew the password" as an inference. State the time zone too: the timeline is in UTC, so a reader can line it up with their own logs.

**Capture the flag (CTF)** is a competition or practice set of security puzzles in which solving a challenge reveals a hidden string, the flag, that proves the solve. Forensics and log challenges are good analysis practice. Two notes, as the course's advice: many events ask you not to publish solutions while a challenge is live, so check the event's rules; and a flag proves you found an answer, not that your method works on an incident with no answer key. The write-up of your method is the evidence.

Two FAKE ideas: a timeline from two logs, after [Scoping and building a timeline](../16_Incident_response/16-02_incident-scoping.md) (Lesson 16.2); a CTF log-puzzle write-up that explains the method, not just the flag.

### Worked example: a stale expected output

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# umask 022 makes new files rw-r--r--, the usual default, so they get the same permissions on any system (Git stores only the executable bit, so no output below depends on it)
umask 022
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the portfolio lab folder ~/m28lab/portfolio
cd ~/m28lab/portfolio
# The project folder this block builds, kept in P
P=projects/timeline
# Make the project folder and its data subfolder if they are not there yet
mkdir -p $P/data
# Write the project card with its five sections
cat > $P/README.md <<'EOF'
# Incident timeline from two log sources (course lab, FAKE data)

## What it is
Merges FAKE authentication and web logs into one timeline in UTC and marks the first event from the address under investigation. Built on the scoping and correlation labs (Lessons 16.2 and 17.7).

## Reproduce
`python3 build_timeline.py data/auth-FAKE.log data/web-FAKE.log 203.0.113.9`

## Evidence
- E1 `expected-output.txt`: the merged timeline.
- E2 `writeup.md`: observations and inferences, kept apart.

## Skills shown
- Building one timeline from two log sources in UTC (E1)
- Separating what the logs show from what they suggest (E2)

## What it does not show
- Who was behind 203.0.113.9: the logs show an address, not a person.
- Disk or memory forensics: only two text logs were used.
EOF
# Write the FAKE authentication log, one quoted line per log line
printf '%s\n' '2027-03-02T09:05:12Z login OK user=sam from 198.51.100.7' \
  '2027-03-02T09:41:03Z login FAIL user=admin from 203.0.113.9' \
  '2027-03-02T09:41:09Z login OK user=svc-web from 203.0.113.9' > $P/data/auth-FAKE.log
# Write the FAKE web log
printf '%s\n' '2027-03-02T09:38:44Z GET /index.html 200 from 203.0.113.9' > $P/data/web-FAKE.log
# Write build_timeline.py: merges the two logs in time order and marks the first event from one address
cat > $P/build_timeline.py <<'EOF'
import sys
events = []
for path in sys.argv[1:3]:
    source = path.split('/')[-1].split('-')[0]
    for line in open(path):
        ts, rest = line.rstrip('\n').split(' ', 1)
        events.append((ts, source, rest))
first = None
for ts, source, rest in sorted(events):
    mark = ''
    if sys.argv[3] in rest and first is None:
        first, mark = ts, '  <- first event from ' + sys.argv[3]
    print(ts, '%-4s' % source, rest + mark)
print('events: %d | first from %s: %s' % (len(events), sys.argv[3], first))
EOF
# Write the project's write-up
printf '# Write-up (course lab, FAKE data)\nObservation: 203.0.113.9 requested /index.html, failed one login as admin, then logged in as svc-web.\nInference (not proven): someone at that address knew or guessed the svc-web password.\n' > $P/writeup.md
# In the project folder, save the timeline as expected-output.txt
(cd $P && python3 build_timeline.py data/auth-FAKE.log data/web-FAKE.log 203.0.113.9 > expected-output.txt)
# Print a heading
echo "-- later, one more web event is added to the data, but expected-output.txt is not updated"
# Append (>>) one more web event to the data
printf '%s\n' '2027-03-02T09:50:30Z POST /upload 201 from 203.0.113.9' >> $P/data/web-FAKE.log
# Check: the reproduce check should now fail; || true keeps that from ending the block
python3 portfolio-check.py $P | grep -E '^(PASS|FAIL) reproduce|^score' || true
# Compare the new output with the saved one (diff - reads the new output); || true because diff exits 1 when they differ
(cd $P && python3 build_timeline.py data/auth-FAKE.log data/web-FAKE.log 203.0.113.9 | diff expected-output.txt -) || true
# Print a heading
echo "-- the new line is expected: save the new output after reading the difference"
# Save the new output as expected-output.txt
(cd $P && python3 build_timeline.py data/auth-FAKE.log data/web-FAKE.log 203.0.113.9 > expected-output.txt)
# Check again; tail -1 shows only the score
python3 portfolio-check.py $P | tail -1
)
```
```text
-- later, one more web event is added to the data, but expected-output.txt is not updated
FAIL reproduce exit 0; output differs from expected-output.txt at line 5
score: 5/6
5c5,6
< events: 4 | first from 203.0.113.9: 2027-03-02T09:38:44Z
---
> 2027-03-02T09:50:30Z web  POST /upload 201 from 203.0.113.9
> events: 5 | first from 203.0.113.9: 2027-03-02T09:38:44Z
-- the new line is expected: save the new output after reading the difference
score: 6/6
```

The checker found the mismatch at line 5. Read `diff` output this way: `5c5,6` means line 5 of the saved file changed into lines 5 and 6 of the new run; `<` marks the old line and `>` the new ones. The diff shows why: a POST to /upload at 09:50:30Z is new, and the count went from 4 to 5. The first event from 203.0.113.9 did not change. The right move is to read the difference, decide whether it is expected, and only then save the new output. Overwriting without reading would hide a script bug just as easily.

One shortcut to name in `build_timeline.py`: it finds the address with `sys.argv[3] in rest`, a substring test, so 203.0.113.9 would also match 203.0.113.90. A version you publish should split out the address after `from` and compare it exactly.

### Check your understanding

7. A classmate regenerated `expected-output.txt` to make the check pass. Explain why that's the right fix only after reading the diff.
8. A classmate wants to add their capture-the-flag write-up, which is just the flag and a single command, to their portfolio. Explain what it would need to count as evidence.

## Risk and AI projects

### The problem

Sam wants projects for governance and for AI, where the result is a decision or a judgment rather than an alert.

### What they prove

Risk projects show you can turn findings into decisions: a risk register entry with an owner and a treatment from [Risk registers and treatment](../27_Governance_risk_and_compliance/27-01_risk-management.md) (Lesson 27.1), or a control test with evidence. In a defensive course, an AI project shows you can check what an AI system produces and record the risk of trusting it. It does not need a model. NIST's AI Risk Management Framework (AI RMF 1.0, January 26, 2023) is the voluntary reference for that kind of risk work, and NIST added a Generative AI Profile (NIST AI 600-1) on July 26, 2024. On December 9, 2026 NIST released a draft of version 2.0 under a new name, the Super Intelligence Risk Management Framework (SI RMF 2.0), with comments open until February 8, 2027. Version 1.0 stays current until the new one is final; check the page.

Two FAKE ideas: hand-written assistant-style summaries of FAKE alerts checked against the logs, plus the risk entry for acting on unchecked summaries; and a risk register scorer from Module 27.

The evidence for risk work is mostly writing, so make it checkable: a named owner, a stated treatment, and a test that shows the treatment works. Sam's risk entry says every summary is checked before use, and the evaluation script is that check.

### Worked example: checking summaries, and the checker's limit

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# umask 022 makes new files rw-r--r--, the usual default, so they get the same permissions on any system (Git stores only the executable bit, so no output below depends on it)
umask 022
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the portfolio lab folder ~/m28lab/portfolio
cd ~/m28lab/portfolio
# The project folder this block builds, kept in P
P=projects/summary-eval
# Make the project folder and its data subfolder if they are not there yet
mkdir -p $P/data
# Write the project card with its five sections
cat > $P/README.md <<'EOF'
# Checking AI-style alert summaries against the logs (course lab, FAKE data)

## What it is
Checks FAKE assistant-style summaries of FAKE alert logs against counts taken from the logs themselves, and lists every unsupported statement. The summaries were written by hand to imitate assistant output; no model is called. Paired with a risk register entry for acting on unchecked summaries (Lesson 27.1).

## Reproduce
`python3 evaluate.py data/alerts-FAKE.log data/summaries-FAKE.json`

## Evidence
- E1 `expected-output.txt`: each claim marked SUPPORTED or UNSUPPORTED.
- E2 `risk-entry.md`: the risk register entry, its owner and its treatment.

## Skills shown
- Turning log facts into test cases for generated text (E1)
- Writing a risk register entry with an owner and a treatment (E2)

## What it does not show
- How any real model behaves: the summaries are hand-written FAKE text.
- Judgment about wording or tone: only counts are checked.
EOF
# Write the FAKE alert log, one quoted line per alert
printf '%s\n' '2027-03-03T08:00:00Z rule=ssh-repeated-failures src=203.0.113.50' \
  '2027-03-03T08:20:00Z rule=ssh-repeated-failures src=203.0.113.50' \
  '2027-03-03T08:40:00Z rule=ssh-repeated-failures src=203.0.113.50' \
  '2027-03-03T09:05:00Z rule=ssh-repeated-failures src=198.51.100.23' \
  '2027-03-03T09:50:30Z rule=web-upload src=203.0.113.9' \
  '2027-03-03T09:52:10Z rule=web-upload src=203.0.113.9' > $P/data/alerts-FAKE.log
# Write the FAKE assistant summaries and the claims each one makes
cat > $P/data/summaries-FAKE.json <<'EOF'
{"note": "FAKE summaries written by hand to imitate assistant output; no model was called",
 "summaries": [
  {"id": "S1", "text": "Three SSH failure alerts came from 203.0.113.50; two upload alerts came from 203.0.113.9.",
   "claims": [["src", "203.0.113.50", 3], ["src", "203.0.113.9", 2]]},
  {"id": "S2", "text": "All five SSH failure alerts came from one address, 203.0.113.50.",
   "claims": [["rule", "ssh-repeated-failures", 5], ["src", "203.0.113.50", 5]]}
 ]}
EOF
# Write evaluate.py: counts the alerts in the log and marks each claimed count SUPPORTED or UNSUPPORTED
cat > $P/evaluate.py <<'EOF'
import json, sys
from collections import Counter
counts = Counter()
for line in open(sys.argv[1]):
    fields = dict(kv.split('=', 1) for kv in line.split()[1:])
    counts[('rule', fields['rule'])] += 1
    counts[('src', fields['src'])] += 1
bad = 0
for s in json.load(open(sys.argv[2]))['summaries']:
    for field, value, n in s['claims']:
        real = counts[(field, value)]
        bad += real != n
        print('%s %s=%s claimed %d, logs show %d: %s' % (s['id'], field, value, n, real, 'SUPPORTED' if real == n else 'UNSUPPORTED'))
print('unsupported claims:', bad)
EOF
# Write the project's risk entry
printf '# Risk entry R-AI-01 (course lab, FAKE data)\nRisk: an analyst acts on an assistant summary without checking it against the logs.\nOwner: SOC lead (FAKE). Treatment: mitigate. Every summary used in a ticket is checked with evaluate.py first.\n' > $P/risk-entry.md
# In the project folder, save the evaluation as expected-output.txt
(cd $P && python3 evaluate.py data/alerts-FAKE.log data/summaries-FAKE.json > expected-output.txt)
# Show the saved output
cat $P/expected-output.txt
# Check the project card
python3 portfolio-check.py $P
# Print a heading
echo "-- add an overclaim that cites real evidence, and check again"
# Add (a = append after) an overclaiming skill line under the Skills shown heading
sed -i '/^## Skills shown$/a - Proving the assistant is safe to use for triage (E1)' $P/README.md
# Check again; grep -E keeps the skills and score lines
python3 portfolio-check.py $P | grep -E 'skills|^score'
# Delete that line again (d = delete matching lines)
sed -i '/^- Proving the assistant is safe/d' $P/README.md
)
```
```text
S1 src=203.0.113.50 claimed 3, logs show 3: SUPPORTED
S1 src=203.0.113.9 claimed 2, logs show 2: SUPPORTED
S2 rule=ssh-repeated-failures claimed 5, logs show 4: UNSUPPORTED
S2 src=203.0.113.50 claimed 5, logs show 3: UNSUPPORTED
unsupported claims: 2
project: summary-eval
PASS sections  all 5 present
PASS label     title and every data file say FAKE
PASS reproduce ran; output matches expected-output.txt
PASS evidence  2 item(s) an employer can open: E1, E2
PASS skills    2 skills, each cites evidence
PASS limits    2 limit(s) stated
score: 6/6
-- add an overclaim that cites real evidence, and check again
PASS skills    3 skills, each cites evidence
score: 6/6
```

S1 holds up. S2 says all five SSH alerts came from 203.0.113.50; the logs show four such alerts, three from that address. It sounds confident and is wrong twice, which is why the risk entry's treatment is to check every summary before it goes into a ticket.

Then the checker's limit: a new skill line, "Proving the assistant is safe to use for triage (E1)", passed with 6/6. (In `sed`, `a` appends a line after each line that matches, here the Skills shown heading; the block's last line deletes it again.) The script checks that a claim cites an existing file, not that the file supports it. E1 shows two unsupported claims out of four, which argues against that line. Only a reader catches it: you, a peer or a mentor, as [Assessing your own competence](28-04_self-assessment.md) (Lesson 28.4) covers.

### Check your understanding

9. A classmate is surprised the "safe to use for triage" line passed all six checks. Explain why it did.
10. Why does the project say its summaries are hand-written FAKE text, and what would it imply without that?

## Portfolio selection

### The problem

All five projects pass. Before showing any of them, Sam has to check what the repository carries besides its current files, then choose what fits the job.

### Commit history and clean history

**Commit history** is the full chain of commits in a Git repository, each with its author, date, message and changes, which anyone with a copy can read. Publishing a repository publishes its history. `scan.py` checks the working tree and every commit on every branch (`git log -p --all`) for three patterns and prints only a redacted match.

Its limits: three patterns, no entropy check, no decoding, and only what is in this one repository. `--all` means every ref under `refs/` plus HEAD: all branches, tags and the newest stash. It does not reach commits that only the reflog still records (the reflog is Git's local record of where HEAD and each branch have pointed), such as an amended commit or one on a deleted branch, and `git log -p` shows no diff for merge commits. A push of a branch does not send commits that branch cannot reach, but a copy of the whole folder with its `.git` does. Gitleaks and GitHub's secret scanning cover far more.

### Worked example: a deleted key, a clean rebuild and a choice

Sam added FAKE cloud notes with a key, then deleted them. If your terminal shows `(HEAD -> main)` after a commit ID in a `git log` line, that is Git's default decoration when output goes to a terminal; the outputs here were not written to a terminal, so they show none.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# umask 022 makes new files rw-r--r--, the usual default, so they get the same permissions on any system (Git stores only the executable bit, so no output below depends on it)
umask 022
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC; ls also lists names in C order (capital letters first)
export LC_ALL=C TZ=UTC
# Work in the portfolio lab folder ~/m28lab/portfolio
cd ~/m28lab/portfolio
# Write scan.py: a teaching secret scan of the working tree and every commit on every branch, with redacted matches
cat > scan.py <<'EOF'
"""scan.py REPO : teaching secret scan of the working tree and every commit on every branch.
Three patterns only; prints commit, path and a redacted match. Real scanners cover far more."""
import re, subprocess, sys
from pathlib import Path
PATTERNS = [
    ('aws-access-key-id', re.compile(r'\b(AKIA[0-9A-Z]{16})\b')),
    ('private-key-header', re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----')),
    ('password-assignment', re.compile(r'(?i)\bpassword\s*[:=]\s*\S{6,}')),
]


def redact(s):
    return s[:4] + '*' * (len(s) - 4)


repo, hits = Path(sys.argv[1]), set()
for p in sorted(repo.rglob('*')):
    if '.git' in p.parts or not p.is_file():
        continue
    for line in p.read_text(errors='replace').splitlines():
        for name, rx in PATTERNS:
            m = rx.search(line)
            if m:
                hits.add(('worktree', p.relative_to(repo).as_posix(), name, redact(m.group(0))))
log = subprocess.run(['git', '-C', str(repo), '-c', 'core.pager=cat', 'log', '-p', '--all',
                      '--format=commit %h', '--no-color'], capture_output=True, text=True, check=True).stdout
commit = path = None
for line in log.splitlines():
    if line.startswith('commit '):
        commit = line.split()[1]
    elif line.startswith('+++ b/'):
        path = line[6:]
    elif line.startswith('+') and not line.startswith('+++'):
        for name, rx in PATTERNS:
            m = rx.search(line)
            if m:
                hits.add(('history ' + commit, path, name, redact(m.group(0))))
for h in sorted(hits):
    print('%-15s %-42s %-19s %s' % h)
print('findings:', len(hits))
sys.exit(1 if hits else 0)
EOF
# Start an empty folder sam-portfolio (removing any earlier one) and work in it
rm -rf sam-portfolio && mkdir sam-portfolio && cd sam-portfolio
# Set the FAKE author name and email Git records in each commit
export GIT_AUTHOR_NAME="Sam Example (FAKE)" GIT_AUTHOR_EMAIL=sam@example.net
# Set the same FAKE name and email as committer
export GIT_COMMITTER_NAME="Sam Example (FAKE)" GIT_COMMITTER_EMAIL=sam@example.net
# Define commit DATE MESSAGE: a quiet commit with a fixed date, so commit IDs are the same every run
commit() { GIT_AUTHOR_DATE=$1 GIT_COMMITTER_DATE=$1 git commit -q -m "$2"; }
# Make this folder a Git repository, quietly, with main as the first branch
git init -q -b main .
# Copy the five projects in
cp -r ../projects .
# Write the portfolio's top-level README
printf '# Sam Example (FAKE): security portfolio (course labs, FAKE data)\n\nFive projects built from course labs. Each project folder has a README with a reproduce\ncommand, evidence, the skills it shows and what it does not show.\n' > README.md
# Stage every file (-A) and commit it
git add -A && commit 2027-03-08T18:00:00Z "Add five course-lab projects (FAKE data)"
# Make a notes folder in the IAM project
mkdir projects/iam-review/notes
# Write a FAKE cloud config file holding a FAKE access key ID
printf '[lab-FAKE]\naws_access_key_id = AKIAFAKE0000PORTFOL1\n' > projects/iam-review/notes/aws-config-FAKE.ini
# Commit it
git add -A && commit 2027-03-09T18:00:00Z "Add cloud lab notes"
# Remove the notes folder from the files and stage the removal
git rm -q -r projects/iam-review/notes
# Commit the removal (the earlier commit still holds the file)
commit 2027-03-10T18:00:00Z "Remove cloud lab notes"
# List the commits, one line each, without a pager or colors
git -c core.pager=cat log --oneline --no-color
# Print a heading, then list the IAM project folder as it is now
echo "-- in the working tree now:"; ls projects/iam-review
# Print the commit that Added the key file (--diff-filter=A): short ID, date and message
echo "-- commit that added the file: $(git log --format='%h %ad %s' --date=short --diff-filter=A -- projects/iam-review/notes/aws-config-FAKE.ini)"
# Scan the working tree and all history; print the exit code if it finds something
python3 ../scan.py . || echo "scan exit code: $?"
)
```
```text
f5d61d0 Remove cloud lab notes
af4787c Add cloud lab notes
3e5bd68 Add five course-lab projects (FAKE data)
-- in the working tree now:
README.md
expected-output.txt
notes.md
policies
review.py
-- commit that added the file: af4787c 2027-03-09 Add cloud lab notes
history af4787c projects/iam-review/notes/aws-config-FAKE.ini aws-access-key-id   AKIA****************
findings: 1
scan exit code: 1
```

The working tree has no notes folder, yet the scanner found the key in commit af4787c, which `--diff-filter=A` also names as the commit that added the file: that option keeps only commits in which the named file was Added (`D` would pick the one that Deleted it), and `%h %ad %s` prints the short ID, date and message. `git rm` made a new commit without the file; it did not change af4787c, and publishing a repository publishes every commit. The scanner prints each match redacted: the first four characters, then one `*` for each hidden character, so you can tell which secret it is without the output leaking it.

Had the key been real, the first step would be to rotate it, as Toyota did. Then publish a history without it.

For your own lab work, the simplest way is a new repository from the current files: `git archive` writes the files of one commit and no history. It also stamps each file with the commit's 2027 date, and `tar` would warn that those times are in the future; `-m` skips restoring them.

In the next block, `tar -xmf - -C sam-portfolio-clean` extracts (`-x`) the archive it reads from the pipe (`-f -`) into the new folder (`-C`); `git init` then starts a new history whose only commit holds those files.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# umask 022 makes new files rw-r--r--, the usual default, so they get the same permissions on any system (Git stores only the executable bit, so no output below depends on it)
umask 022
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC; bash also expands projects/* in C order
export LC_ALL=C TZ=UTC
# Work in the portfolio lab folder ~/m28lab/portfolio
cd ~/m28lab/portfolio
# Start an empty folder sam-portfolio-clean, removing any earlier one
rm -rf sam-portfolio-clean && mkdir sam-portfolio-clean
# Export the files of the last commit only (no history) and unpack them into it (tar -x extract, -m file times set to now, -f - read the archive from the pipe)
git -C sam-portfolio archive HEAD | tar -xmf - -C sam-portfolio-clean
# Work in the new clean copy
cd sam-portfolio-clean
# Set the FAKE author name and email Git records in each commit
export GIT_AUTHOR_NAME="Sam Example (FAKE)" GIT_AUTHOR_EMAIL=sam@example.net
# Set the same FAKE name and email as committer
export GIT_COMMITTER_NAME="Sam Example (FAKE)" GIT_COMMITTER_EMAIL=sam@example.net
# Fix the commit date, so the commit ID is the same every run
export GIT_AUTHOR_DATE=2027-03-12T18:00:00Z GIT_COMMITTER_DATE=2027-03-12T18:00:00Z
# Make the clean copy a new Git repository with main as the first branch
git init -q -b main .
# Stage every file and make the one commit of the new history
git add -A && git commit -q -m "Portfolio: five course-lab projects (history rebuilt clean)"
# List the commits: there should be one
git -c core.pager=cat log --oneline --no-color
# Print how many files Git tracks
echo "files tracked: $(git ls-files | wc -l)"
# Scan the clean repository; print exit code 0 if it finds nothing
python3 ../scan.py . && echo "scan exit code: 0"
# Check every project and print its score line with the project name in front (sed puts it at the start)
for p in projects/*; do python3 ../portfolio-check.py "$p" | tail -1 | sed "s#^#$p #"; done
)
```
```text
50a3dc4 Portfolio: five course-lab projects (history rebuilt clean)
files tracked: 31
findings: 0
scan exit code: 0
projects/host-services score: 6/6
projects/iam-review score: 6/6
projects/ssh-rule score: 6/6
projects/summary-eval score: 6/6
projects/timeline score: 6/6
```

One commit, 31 files, no findings, every project still 6/6. The cost is the working record of when each project was built. Keep the original repository private if you want it. The other route is to rewrite the old history and drop only the file, which is what GitHub's documentation describes with git-filter-repo. It keeps the other commits but changes the ID of every commit from the one that added the file onward, and this lesson does not use it. If you installed it with apt in [Secrets in code and pipelines](../20_Secure_development_and_supply_chain/20-05_secrets-in-code.md) (Lesson 20.5), you have Ubuntu 24.04's git-filter-repo 2.38, which is too old for the `--sensitive-data-removal` option GitHub's documentation uses (it needs 2.47 or later); for that route, take the project's own release instead.

The picture sets the original history beside the clean rebuild from the two worked examples above.

![Sam's FAKE portfolio repository from the worked example, before and after. The original history has three commits: 3e5bd68 adds the five course-lab projects; af4787c adds projects/iam-review/notes/aws-config-FAKE.ini with a FAKE access key; f5d61d0 removes the notes folder. The working tree no longer has the file, but the scan of git log -p --all still finds the key in af4787c, shown redacted as AKIA followed by stars, so publishing this repository publishes the key. A real key is rotated first. The clean rebuild uses git archive HEAD into a new folder and git init: one commit, 50a3dc4, 31 files tracked, scan findings 0, and all five projects, host-services, iam-review, ssh-rule, summary-eval and timeline, still score 6/6. The cost is the record of when each project was built](assets/28-03-history.svg)

Now choose for a target from [Security roles and career paths](../01_Security_orientation/01-02_careers.md) (Lesson 1.2)'s job families. The course's advice: three to five projects that match the target's daily work beat everything you have done. `select.py` skips any project that fails the check, scores the rest with FAKE keyword weights for the family (teaching values, not a hiring rule), and prints a reason for every pick and skip. It loads `portfolio-check.py` as a module (the hyphen in its name rules out a plain `import`), reuses its `check` and `sections` functions, and counts a keyword only in What it is and Skills shown, as a whole word with or without a plural s or es.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the portfolio lab folder ~/m28lab/portfolio
cd ~/m28lab/portfolio
# Write the FAKE keyword weights for each job family (teaching values, not a hiring rule)
cat > targets-FAKE.json <<'EOF'
{"note": "FAKE teaching weights (the course's advice), not a hiring rule",
 "SOC analyst": {"alert": 3, "detection": 3, "log": 3, "timeline": 2, "triage": 2},
 "GRC analyst": {"baseline": 2, "control": 2, "policy": 2, "register": 3, "risk": 3}}
EOF
# Write select.py: skips projects that fail the check, scores the rest for one job family and picks the best
cat > select.py <<'EOF'
"""select.py PORTFOLIO FAMILY : rank checked projects for one job family from Lesson 1.2.
Weights come from targets-FAKE.json: FAKE teaching values, not a hiring rule."""
import importlib.util, json, re, sys
from pathlib import Path
here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('pc', here / 'portfolio-check.py')
pc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pc)
root, family = Path(sys.argv[1]), sys.argv[2]
weights = json.loads((here / 'targets-FAKE.json').read_text())[family]
print('target:', family, '| weights:', ', '.join('%s %d' % (k, weights[k]) for k in sorted(weights)))
rows = []
for proj in sorted(p for p in (root / 'projects').iterdir() if p.is_dir()):
    res = pc.check(proj)
    failed = [n for n, ok, _ in res if not ok]
    sec = pc.sections((proj / 'README.md').read_text())
    text = ' '.join(sec.get('What it is', []) + sec.get('Skills shown', [])).lower()
    hits = sorted(k for k in weights if re.search(r'\b%s(s|es)?\b' % re.escape(k), text))
    rows.append((proj.name, len(res) - len(failed), len(res), failed, sum(weights[k] for k in hits), hits))
print('%-14s %-5s %-5s %s' % ('project', 'check', 'score', 'matched'))
for name, passed, total, failed, score, hits in rows:
    print('%-14s %d/%d   %-5d %s' % (name, passed, total, score, ', '.join(hits) or '-'))
picks = sorted((r for r in rows if not r[3] and r[4] > 0), key=lambda r: (-r[4], r[0]))[:3]
print('picked (check 6/6 and score > 0, best 3):')
for i, r in enumerate(picks, 1):
    print('  %d. %s: shows %s' % (i, r[0], ', '.join(r[5])))
print('not picked:')
for r in rows:
    if r in picks:
        continue
    if r[3]:
        why = 'check failed (%s); fix it before anyone sees it' % ', '.join(r[3])
    elif r[4] == 0:
        why = 'nothing that matches %s; keep it for another target' % family
    else:
        why = 'lower score than the three picked'
    print('  %s: %s' % (r[0], why))
EOF
# Pick projects from the clean portfolio for the SOC analyst family
python3 select.py sam-portfolio-clean "SOC analyst"
)
```
```text
target: SOC analyst | weights: alert 3, detection 3, log 3, timeline 2, triage 2
project        check score matched
host-services  6/6   0     -
iam-review     6/6   0     -
ssh-rule       6/6   9     alert, detection, log
summary-eval   6/6   6     alert, log
timeline       6/6   5     log, timeline
picked (check 6/6 and score > 0, best 3):
  1. ssh-rule: shows alert, detection, log
  2. summary-eval: shows alert, log
  3. timeline: shows log, timeline
not picked:
  host-services: nothing that matches SOC analyst; keep it for another target
  iam-review: nothing that matches SOC analyst; keep it for another target
```

For SOC analyst it picked the detection rule, the summary check and the timeline. The host and cloud projects are kept for other targets, not deleted. Keyword matching is crude, so read the reasons and decide yourself.

> Box: publishing to GitHub (optional; needs a free account). Nothing in this lesson needs an account. GitHub Free includes unlimited public and private repositories. If you publish, push to a private repository first, then go through this checklist: scan every branch and the whole history; every title and data file labeled FAKE where it is made up; a README per project; a software license if you want others to reuse the code ([Documentation and reproducibility](../08_Scripting_automation_and_version_control/08-08_documentation.md) (Lesson 8.8)); no employer, customer or school data, real hostnames, account IDs, or screenshots with names. GitHub's push protection for users is on by default and blocks pushes of secrets it recognizes to public repositories: a backstop, not a substitute. If a real secret ever goes out, revoke or rotate it first. GitHub's documentation is explicit that rewriting history does not remove copies in clones, forks or cached views; it recommends git-filter-repo 2.47 or later with `--sensitive-data-removal` for the rewrite.

### Check your understanding

11. Sam's working tree had no notes folder, yet the scan found a key. Where was it, and what would publishing the original repository have exposed?
12. A classmate wants to clean the leaked key out of the repository's history first. Using the Toyota timeline, explain why rotating the key comes first.
13. `select.py` skipped host-services for the SOC analyst route, and Sam wants to delete the project. Explain what you'd advise.

## Common mistakes

**Showing everything.** Forty folders hide the three that matter. Choose for the target job and lead with the strongest.

**Deleting a secret and calling it gone.** A later commit removes it from the files, not from the history, the clones or the forks. Rotate it, then publish a clean history.

**Claiming what the evidence cannot show.** Every skill line should point at a file that supports it. "Production experience" from a course lab will not survive a follow-up question.

**Publishing data that looks real.** Unlabeled hostnames, accounts and logs make a reader wonder where they came from. Label made-up data FAKE in the title and in every file.

**Trusting a 6/6.** A checker tests structure and that commands run. It cannot tell whether a claim is true; a reader has to.

## Try it

This exercise takes about 20 minutes. Every part runs in `~/m28lab/portfolio`, the folder the worked examples built, and uses `select.py`, `scan.py` and `sam-portfolio-clean` from them. If any of those is missing, rerun the worked examples' blocks in order; each block starts its own files over, so running it again is safe.

**Part 1: Select for a GRC analyst target**

Purpose: see how the same checked projects rank for a different job family, and what that says about the next project to build.

Do: run the selection for the GRC analyst family. What is picked, and what should Sam build next?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the portfolio lab folder ~/m28lab/portfolio
cd ~/m28lab/portfolio
# Pick projects for the GRC analyst family
python3 select.py sam-portfolio-clean "GRC analyst"
)
```
```text
target: GRC analyst | weights: baseline 2, control 2, policy 2, register 3, risk 3
project        check score matched
host-services  6/6   2     baseline
iam-review     6/6   2     policy
ssh-rule       6/6   0     -
summary-eval   6/6   6     register, risk
timeline       6/6   0     -
picked (check 6/6 and score > 0, best 3):
  1. summary-eval: shows register, risk
  2. host-services: shows baseline
  3. iam-review: shows policy
not picked:
  ssh-rule: nothing that matches GRC analyst; keep it for another target
  timeline: nothing that matches GRC analyst; keep it for another target
```

Expected: every project shows `6/6`; summary-eval scores 6 and is picked first, host-services and iam-review follow with 2 each, and ssh-rule and timeline are not picked.

If it differs: a `KeyError` traceback means the family name did not match a key in `targets-FAKE.json` exactly; type `"GRC analyst"` with the capitals and the quotes. Different scores mean a README changed since the worked examples; rerun them in order.

**Part 2: Watch a failing project drop out**

Purpose: confirm that a project that fails the check is never picked, however well its keywords score.

Do: move the detection project's expected output aside, rerun the SOC analyst selection, then put the file back. What changed, and why?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the portfolio lab folder ~/m28lab/portfolio
cd ~/m28lab/portfolio
# Move the detection project's expected output aside
mv sam-portfolio-clean/projects/ssh-rule/expected-output.txt saved-output.txt
# Rerun the SOC analyst selection without it
python3 select.py sam-portfolio-clean "SOC analyst"
# Put the file back
mv saved-output.txt sam-portfolio-clean/projects/ssh-rule/expected-output.txt
# Count the files Git sees as changed (should be 0)
echo "files changed after the restore: $(git -C sam-portfolio-clean status --short | wc -l)"
)
```
```text
target: SOC analyst | weights: alert 3, detection 3, log 3, timeline 2, triage 2
project        check score matched
host-services  6/6   0     -
iam-review     6/6   0     -
ssh-rule       4/6   9     alert, detection, log
summary-eval   6/6   6     alert, log
timeline       6/6   5     log, timeline
picked (check 6/6 and score > 0, best 3):
  1. summary-eval: shows alert, log
  2. timeline: shows log, timeline
not picked:
  host-services: nothing that matches SOC analyst; keep it for another target
  iam-review: nothing that matches SOC analyst; keep it for another target
  ssh-rule: check failed (reproduce, evidence); fix it before anyone sees it
files changed after the restore: 0
```

Expected: ssh-rule shows `4/6` and moves to the not-picked list with `check failed (reproduce, evidence)`; only two projects are picked; the last line reads `files changed after the restore: 0`.

If it differs: if the block stopped between the two `mv` commands, the file is still in `saved-output.txt`; put it back with `mv saved-output.txt sam-portfolio-clean/projects/ssh-rule/expected-output.txt` before anything else. If the last line shows a number above 0, run `git -C sam-portfolio-clean status --short` to see which file changed, then rerun the clean rebuild block.

**Part 3: Scan a repository with an unmerged branch**

Purpose: read history that `git log` on one branch does not show, using a new input: Sam's CTF notes repository, with a draft branch that was never merged.

Do: build the repository and scan it. Why does `git log` on main show one commit while the scanner finds a key?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# umask 022 makes new files rw-r--r--, the usual default, so they get the same permissions on any system (Git stores only the executable bit, so no output below depends on it)
umask 022
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC; ls also lists names in C order (capital letters first)
export LC_ALL=C TZ=UTC
# Work in the portfolio lab folder ~/m28lab/portfolio
cd ~/m28lab/portfolio
# Start an empty folder ctf-notes (removing any earlier one) and work in it
rm -rf ctf-notes && mkdir ctf-notes && cd ctf-notes
# Set the FAKE author name and email Git records in each commit
export GIT_AUTHOR_NAME="Sam Example (FAKE)" GIT_AUTHOR_EMAIL=sam@example.net
# Set the same FAKE name and email as committer
export GIT_COMMITTER_NAME="Sam Example (FAKE)" GIT_COMMITTER_EMAIL=sam@example.net
# Define commit DATE MESSAGE: a quiet commit with a fixed date, so commit IDs are the same every run
commit() { GIT_AUTHOR_DATE=$1 GIT_COMMITTER_DATE=$1 git commit -q -m "$2"; }
# Make this folder a Git repository with main as the first branch
git init -q -b main .
# Write the CTF write-up
printf '# CTF write-up: the log puzzle (course practice, FAKE data)\n\nThe flag was in the third failed login. Method: count failures per source, then read the outlier.\n' > writeup.md
# Stage and commit it on main
git add -A && commit 2027-03-05T20:00:00Z "Add log puzzle write-up"
# Create a branch named draft and switch to it (-c creates)
git switch -q -c draft
# Write a FAKE key file (three lines, not a real key)
printf '%s\n' '-----BEGIN OPENSSH PRIVATE KEY-----' 'FAKE KEY MATERIAL FOR A COURSE LAB, NOT A KEY' '-----END OPENSSH PRIVATE KEY-----' > challenge-FAKE.key
# Commit it on the draft branch only
git add -A && commit 2027-03-06T20:00:00Z "Draft: keep the challenge key"
# Switch back to main, which never got the key
git switch -q main
# List main's commits
git -c core.pager=cat log --oneline --no-color
# Print a heading, then list the files on main
echo "-- in the working tree on main:"; ls
# Scan every branch and all history; print the exit code if it finds something
python3 ../scan.py . || echo "scan exit code: $?"
)
```
```text
090bc70 Add log puzzle write-up
-- in the working tree on main:
writeup.md
history f4093cc challenge-FAKE.key                         private-key-header  ----*******************************
findings: 1
scan exit code: 1
```

Expected: one commit, `090bc70`, on main; only `writeup.md` in the working tree; one finding in `history f4093cc` for `challenge-FAKE.key`, and scan exit code 1.

If it differs: `(HEAD -> main)` after the ID is Git's decoration when output goes to a terminal, not an error. Other commit IDs usually mean your global Git settings sign commits or run hooks; type `export GIT_CONFIG_GLOBAL=/dev/null` in that terminal so Git ignores them, and rerun the block. `git switch` needs Git 2.23 or later.

**Part 4: Delete the branch and scan again**

Purpose: test the scanner's `--all` limit before you rely on deleting a branch.

Do: on a copy, so `ctf-notes` stays as Part 3 left it, delete the draft branch, scan again, then list the commits Git's reflog still reaches. This needs `ctf-notes` from Part 3.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the portfolio lab folder ~/m28lab/portfolio
cd ~/m28lab/portfolio
# Make a fresh copy of ctf-notes, so the original stays as Part 3 left it
rm -rf ctf-copy && cp -r ctf-notes ctf-copy
# In the copy, delete the draft branch (-D even though it was never merged)
git -C ctf-copy branch -q -D draft
# Scan the copy again; print the exit code if it finds something
python3 scan.py ctf-copy || echo "scan exit code: $?"
# Print a heading
echo "-- commits the reflog still reaches:"
# List every commit the reflog (Git's record of where HEAD has been) still reaches
git -C ctf-copy -c core.pager=cat log --reflog --oneline --no-color
)
```
```text
findings: 0
-- commits the reflog still reaches:
f4093cc Draft: keep the challenge key
090bc70 Add log puzzle write-up
```

Expected: read two things in the output: the `findings:` count after the branch is gone, and whether f4093cc, the draft commit from Part 3, is still listed after the reflog line.

If it differs: `No such file or directory` for `ctf-notes` means Part 3 has not run in this folder; run it first. Running this part twice is safe: it starts from a fresh copy each time.

**Part 5: Write the publish decision**

Purpose: practice the reviewer's decision and writing, not just the tool.

Do: no command. Using Parts 3 and 4, write three lines for Sam's CTF notes repository: Decision (publish everything, publish main only, or not yet), What must happen first, and one line for its write-up's What it does not show section.

Expected: three short lines a reviewer could check against the outputs above, with no claim the outputs do not support.

If it differs: compare your lines with the answer under Check your answers. If your decision is publish everything, reread Part 3's finding.

## Summary

- A portfolio is a small, chosen set of work another person can open, rerun and check; each project has a write-up with a reproduce command, evidence, skills and limits.
- Network and host, automation and detection, cloud and application, response and analysis, and risk and AI projects each prove different things and need different evidence.
- Every skill claim should cite a file that supports it, and every write-up should say what the project does not show.
- Label made-up data FAKE in titles and files, and keep real employer, customer and account data out.
- A checker confirms structure, labels and that commands still reproduce; it cannot judge whether claims are true.
- Deleted files stay in the commit history: scan every branch, rotate any real secret first, then publish a clean history.
- Choose three to five projects for one target job family, with a reason for each.

### Key terms

- **Portfolio:** a small, chosen set of your own work that another person can open, run and check, put together to show what you can do.
- **Portfolio project:** one piece of work in a portfolio, with its files, its evidence and a write-up.
- **Project write-up:** the short document that says what a project is, how to reproduce it, what evidence it produced, what skills it shows and what it does not show.
- **Home lab:** a practice lab you keep and extend over time, so its builds and results can feed your portfolio.
- **Detection rule:** a written condition over events, such as log lines, that raises an alert when events match it.
- **Capture the flag (CTF):** a competition or practice set of security puzzles in which solving a challenge reveals a hidden string, the flag, that proves the solve.
- **Commit history:** the full chain of commits in a Git repository, each with its author, date, message and changes, which anyone with a copy can read.

## Check your answers

1. **Data that looks real raises questions you cannot answer in the file.** A reader cannot tell a typed lab list from a copied inventory, so they wonder where it came from and whether you had permission. The label answers that before anyone asks.
2. **Something a reader can rerun or inspect.** Examples are the FAKE ruleset file, the script that flags allow-any rules with its expected output, and the saved packet capture showing the blocked port's traffic dropped. A screenshot shows one moment and cannot be checked.
3. **That the rule stays quiet on normal activity.** The positive sample shows it fires. Only the negative sample shows it does not fire on two ordinary failures and a success; without it, a rule that alerts on every line would pass.
4. **The ID would cite evidence that does not support the claim.** No file in a course lab can show six months in production, because it did not happen. The honest fix is to remove the claim and state something the evidence does show.
5. **A file the command names does not exist.** The checker looks for every path-like argument first; `review_policies.py` was missing, so running it could only fail.
6. **Remove real identifiers and secrets.** Replace account IDs, bucket names and other resource names with FAKE ones, and remove keys and tokens from the files and the history, after rotating any that were committed. Leave out anything you do not own.
7. **The difference might be a bug, not new data.** Here the diff showed one new web event and a count of 5, which matches the added log line. If it had shown changed times or a different first event, the script would need fixing, and saving its output would have hidden that.
8. **The method, in a form someone can follow.** The steps and reasoning, the commands with their output, what did not work, and the limits, published only if the event's rules allow it.
9. **The checker only tests that E1 exists.** It does not read E1 to see whether it supports the claim. E1 shows two of four claims unsupported, which contradicts "safe to use"; only a human reader catches that.
10. **No model was called.** Without the label, the project would imply it measured how a real AI system behaves, a claim its evidence cannot support.
11. **In commit af4787c of the history.** The scanner found it in `git log -p --all`, in the file that commit added. Publishing that repository would publish every commit, so anyone could read the key.
12. **The key is the exposure, not the file.** Toyota made the code private on September 15 but changed the key on September 17; until then anyone who had copied it could still use the key. Rebuilding history cannot reach clones and forks, and rotating makes those copies useless.
13. **Keep it.** It failed nothing; it just matches no SOC analyst keyword. It may lead a portfolio for another target, and it showed a GRC keyword in Try it 1.

**Try it answers.**

1. The run printed `1. summary-eval: shows register, risk`, `2. host-services: shows baseline` and `3. iam-review: shows policy`. **Only one project is a strong GRC match.** The other two scored 2 each on a single keyword. Sam's next project should be a real GRC piece, such as a risk register scorer or a control test with an evidence record from Module 27.
2. The run printed `ssh-rule       4/6   9     alert, detection, log` and `ssh-rule: check failed (reproduce, evidence); fix it before anyone sees it`, and only two projects were picked. **A failing project is never picked, however well it scores.** Without `expected-output.txt` there is nothing to compare the run with, and evidence E1 is gone. After the restore, `files changed after the restore: 0`.
3. The run printed one commit, `090bc70 Add log puzzle write-up`, then a finding in `history f4093cc` for `challenge-FAKE.key`, rule `private-key-header`, and `findings: 1`. **The key is on the draft branch, which `git log` on main does not show.** `git log -p --all` reads every branch. Pushing all branches would publish it; push only main, or delete the branch (Part 4 shows what that does and does not remove), and rotate any real key first.
4. The run printed `findings: 0` once the draft branch was gone, and `f4093cc Draft: keep the challenge key` under the reflog line. **Deleting a branch hides its commits from `--all`, not from your disk.** `scan.py` reads only what refs point at, so once no branch points at f4093cc it stops looking there, while the HEAD reflog still reaches the commit until Git's cleanup removes old reflog entries. A push of main does not send it, but a copy of the whole folder with its `.git` does.
5. **One good answer.** Decision: publish main only. First: rotate the key if it were real, keep the draft branch out of every push, and rescan what you will push. Limits: the flag proves the puzzle was solved, not that the method works on an incident with no answer key, and the logs are FAKE course data.

## Sources and further reading

Sources checked as of November 20, 2026 (Module 28 review; first checked November 7, 2026). Sam Example, the projects, logs, policies, summaries and keys are made-up teaching data.

- Toyota Motor Corporation, [Notice of apology regarding the possible leak of customer email addresses (Japanese)](https://global.toyota/jp/newsroom/corporate/38095972.html) (October 7, 2022): 296,019 records, the contractor's December 2017 upload to a public GitHub account, the access key in the code, discovery on September 15, 2022, the key changed on September 17, and the access-history finding.
- GitHub Docs, [Removing sensitive data from a repository](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository): revoke or rotate first; clones, forks, cached views and pull requests; git-filter-repo 2.47 or later with `--sensitive-data-removal`.
- GitHub Docs, [About push protection](https://docs.github.com/en/code-security/secret-scanning/introduction/about-push-protection): push protection for users is enabled by default and blocks secrets pushed to public repositories.
- GitHub, [Pricing](https://github.com/pricing): the Free plan includes unlimited public and private repositories.
- Git, [git-archive documentation](https://git-scm.com/docs/git-archive): an archive holds the named tree only, with the commit time used as file modification times.
- Git, [git-log documentation](https://git-scm.com/docs/git-log) (`--all`) and [git-diff documentation](https://git-scm.com/docs/git-diff) (`--diff-filter=A` selects added files); [Git 2.23 release notes](https://github.com/git/git/blob/master/Documentation/RelNotes/2.23.0.adoc): `git switch` and `git restore` were introduced in 2.23.
- git-filter-repo: Ubuntu 24.04 packages 2.38.0-2 (`apt-cache policy git-filter-repo`), whose `git filter-repo --help` has no `--sensitive-data-removal`, run in WSL2 on November 20, 2026; the project's [repository](https://github.com/newren/git-filter-repo) has release tags up to v2.47.0 (`git ls-remote --tags`, November 20, 2026).
- NIST, [AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework): AI RMF 1.0 released January 26, 2023 for voluntary use; Generative AI Profile (NIST AI 600-1) released July 26, 2024; the draft SI RMF 2.0 was released December 9, 2026, with comments until February 8, 2027 (read December 21, 2026).

---

Previous: [Staying current and knowing your limits](28-02_continuous-learning.md) (Lesson 28.2)

[Module 28 overview](00_Module_overview.md)

Next: [Assessing your own competence](28-04_self-assessment.md) (Lesson 28.4)

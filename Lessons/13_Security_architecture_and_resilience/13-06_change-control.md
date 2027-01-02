# Lesson 13.6: Change control and control validation

Module 13: Security architecture and resilience · about 110 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

On August 1, 2012, Knight Capital, a U.S. stock-trading firm, sent a flood of unintended orders for about 45 minutes and eventually lost more than $460 million. The U.S. Securities and Exchange Commission's findings, announced on October 16, 2013, describe a change gone wrong. Preparing for a new New York Stock Exchange (NYSE) program in late July 2012, Knight "incorrectly deployed new code" to an order router that still contained an old, unused function. When the market opened, the router sent more than 4 million orders while trying to fill 212 customer orders, and Knight traded more than 397 million shares. The SEC's order explains how. The new code reused a flag that once switched on Power Peg, an old function Knight had stopped using in 2003 but never removed. A technician copied the new code to seven of the eight router servers, no second technician reviewed the deployment, and Knight had no written procedure that required one. On the eighth server, the reused flag set off Power Peg.

Two details matter for this lesson. Before the market opened, an internal system had sent 97 automated emails that referenced the router and identified an error, and nobody acted on them. And the SEC found that Knight "failed to conduct adequate reviews of the effectiveness of its controls." The signals existed; nobody was watching them as signals. The controls existed; nobody checked that they still worked.

This is the last lesson of the module, and it closes a loop. The lessons from [Architecture from requirements](13-01_security-architecture.md) (Lesson 13.1) to [Backups, RTO and RPO](13-05_backups.md) (Lesson 13.5) designed controls: zones, integrations, availability, backups. Every one of them can be undone by a single careless change, and every one decays quietly unless someone keeps checking. This lesson is about seeing what your systems are doing, changing them deliberately, and proving, again and again, that the controls still hold.

## Before you start

This lesson builds on these:

- Version control, branches, pull requests and code review, from [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7).
- Regression tests and log levels, from [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6).
- Configuration drift and security baselines, from [Baselines, updates and server roles](../07_Windows/07-07_windows-baselines.md) (Lesson 7.7).
- Systemd timers for scheduled jobs, from [Processes and services](../03_Linux_fundamentals/03-04_linux-services.md) (Lesson 3.4).
- Control testing and control effectiveness, from [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9), and alert fatigue, from [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6).
- The zone policy, from [Trust zones and management paths](13-02_trust-zones.md) (Lesson 13.2), and RPO and backup monitoring, from [Backups, RTO and RPO](13-05_backups.md) (Lesson 13.5).

You'll also need:

- A terminal: your WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7). Run the blocks in order in one terminal, as your ordinary user; every block that needs a folder starts with `cd ~/m13lab/change-control`. The outputs shown here were captured in WSL2 Ubuntu 24.04 (jq 1.7.1, Python 3.12.3) in November 2026.
- `jq`, from [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3). A fresh WSL2 Ubuntu may not have it; check with `jq --version` (Ubuntu's package prints `jq-1.7`). If it's missing, install it; it's the only command in this lesson that needs `sudo`. If you can't install software, read along with the captured outputs: `validate.sh` stops with a FAIL line when `jq` is missing.

The next command changes the system: run it only in WSL2 or the lab guest.

**Linux**
```
# Install jq
sudo apt install jq
```

**If you have not read one of these, this is enough to start:**

- [Trust zones and management paths](13-02_trust-zones.md) (Lesson 13.2): A trust zone is a part of a system where everything is trusted to the same level. The zone policy is the firewall rules saying which connections may cross between zones. Administrators reach servers only through the jump host.

## What you'll be able to do

- Explain observability and turn structured logs into a metric with an alert threshold.
- Describe a change control process, including emergency changes, and connect a production problem to the change that caused it.
- Write an automated pre-merge check that blocks a risky change to a security configuration.
- Build a scheduled control-validation job that checks several controls and writes dated evidence.
- Explain why controls must be revalidated over time, and read a change in the evidence between two runs.

## Observability and change control

### The problem

Most outages and many security incidents start with a change: new code, a firewall rule, a configuration tweak, a "quick fix." The change itself is rarely the whole problem. The problem is that nobody could see its effect quickly, or tell which change caused it, or reverse it cleanly. Knight Capital's router misbehaved for 45 minutes in plain sight.

### Seeing what systems do

**Observability** is how well you can understand what a system is doing, and why, from the data it produces about itself. That data usually comes in three forms:

- **Logs:** records of individual events. Structured logs, one JSON object per event, are far easier to count and filter than free text, as you saw with `jq` throughout Module 12.
- **Metrics:** numbers measured over time.
- **Traces:** the path of a single request through several services, with timing for each step.

A **metric** is a numeric measurement of a system recorded at regular intervals, such as requests per minute, the percentage that failed, or how many seconds a backup job took. Metrics are what alerts are built on: "page someone if more than 5 percent of portal requests fail for two minutes." Google's Site Reliability Engineering (SRE) book calls four of them the golden signals for a user-facing system: latency (how long requests take), traffic (how many arrive), errors (how many fail) and saturation (how full the most limited resource is). An SLO like [Availability and graceful degradation](13-04_availability.md) (Lesson 13.4)'s is usually set on errors and latency; traffic and saturation help explain why those moved.

Two design rules make observability useful for security as well as reliability. Measure what matters to users and to the requirements (B4's recovery targets, B5's export logging), not only what's easy. And make alerts rare and meaningful, because, as you saw with alert fatigue in [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6), an alert that fires constantly is the same as no alert. Knight's 97 emails weren't designed as alerts, so nobody treated them as one.

### Changing systems deliberately

**Change control** is the process that makes every change to a production system planned, reviewed, approved, recorded and reversible. A typical change has:

1. A request that says what will change, why, the risk, and how to undo it, with an ID (Northstar uses `CHG-` numbers).
2. Review by someone other than the author, which for configuration in git is a pull request with code review from [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7), plus automated checks.
3. Approval in proportion to risk: a routine, pre-approved change needs less than a change to the management zone.
4. Implementation at a planned time, often staged (a few systems first, watched closely, then the rest).
5. Verification afterward against the metrics, and a recorded outcome.

The picture shows the whole path a change takes, and where the daily validation job from later in this lesson fits.

![The change path in the lesson. A change starts on a branch with a CHG ticket, passes the pre-merge check, review.sh plus a reviewer, which blocks a failing merge, then merges to main, the approved baseline, is deployed in stages and watched with the error-rate metric. A daily validation job compares the live system with main, checks the backup age and standing access, and writes dated evidence. A direct edit outside git is drift, and the daily job catches it.](assets/13-06-change-flow.svg)

Each step has a name you'll hear at work. The undo plan in step 1 is the rollback plan. Review by someone other than the author is separation of duties, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3). The planned time in step 4 is often a maintenance window, a slot agreed in advance when users expect disruption.

IT service management frameworks such as ITIL describe three types of change; ServiceNow's change management documentation, which follows ITIL, defines them this way. A standard change is a low-risk, relatively common, pre-authorized change that follows a written procedure, so it needs no fresh approval. An emergency change (more on it below) is made immediately to resolve a serious incident or apply a security patch. A normal change is any change that is neither, and it goes through the full assessment and approval process.

Risky normal changes usually go to a change advisory board (CAB), a group that reviews and approves proposed changes. NIST SP 800-53 Rev. 5 names such boards in control CM-3 (Configuration Change Control), and CM-4 (Impact Analyses) asks for the security impact of a change to be analyzed before it's made.

An **emergency change** is a change made urgently, with shortened approval, to fix or prevent serious harm, such as blocking an actively exploited service. It still gets recorded, and it's reviewed after the fact. Emergency changes are where shortcuts hide: "temporary" rules that become permanent, unrecorded fixes that break the next deployment. A good process makes the emergency path fast but never invisible.

Change control is also a security control. A change record turns "the firewall now allows SSH from the staff zone" from a mystery into a question with an owner. [Releasing safely](../20_Secure_development_and_supply_chain/20-07_safe-releases.md) (Lesson 20.7) covers release practice in depth: environments, release notes and rollback.

### Worked example: a risky firewall change in review

Northstar keeps the zone policy from [Trust zones and management paths](13-02_trust-zones.md) (Lesson 13.2) in git. Joe Doe (`jdoe`) makes a "quick fix" on a branch so he can SSH from his desk:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m13lab/change-control && cd ~/m13lab/change-control
# Remove the repository from any earlier run so the lab starts clean
rm -rf portal-config
# Make a new repository quietly (-q) with a first branch called main (-b), and move into it
git init -q -b main portal-config && cd portal-config
# Set the name and email Git records on these commits (this repository only)
git config user.name jdoe && git config user.email jdoe@lab.test
# Write zones.nft: the approved zone policy from Lesson 13.2
cat > zones.nft <<'EOF'
table inet zones {
    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state established,related accept
        ip daddr 10.20.40.10 tcp dport 443 counter accept comment "portal web for staff and outside"
        ip saddr 10.20.80.0/24 ip daddr 10.20.90.10 tcp dport 22 counter accept comment "admin PAWs to the jump host"
        ip saddr 10.20.90.10 ip daddr 10.20.40.0/24 tcp dport 22 counter accept comment "jump host to servers"
        counter comment "everything else between zones"
    }
}
EOF
# Commit it as the baseline, with the change ticket in the message
git add zones.nft && git commit -q -m "CHG-1001: baseline zone policy (ADR 0001)"
# Create a branch for the change and move onto it (-c = create)
git switch -q -c chg-1042
# Add one rule in place after the "admin PAWs" line (a\ = append a line): SSH from the whole staff network
sed -i '/admin PAWs to the jump host/a\        ip saddr 10.20.30.0/24 tcp dport 22 counter accept comment "let jdoe work from his desk"' zones.nft
# Commit every changed tracked file (-a) with a message that names no ticket (-m)
git commit -q -am "quick fix for jdoe"
# Show only the lines the branch added or removed compared with main (--unified=0 = no context lines)
git diff main..chg-1042 --unified=0 | grep '^[-+][^-+]'
```

```text
+        ip saddr 10.20.30.0/24 tcp dport 22 counter accept comment "let jdoe work from his desk"
```

A few commands here are new. `git init -q -b main` makes a repository quietly (`-q`) with a first branch called `main`. `git switch -c chg-1042` creates a branch and moves onto it, and `git commit -am` stages every changed tracked file and commits it in one step. The `sed -i '/admin PAWs to the jump host/a\ ...'` line edits the file in place: it finds the line containing that text and appends (`a`) a new line after it. `git diff main..chg-1042` shows what the branch changes compared with `main`. In a diff, a line starting with `+` was added and a line starting with `-` was removed. Lines starting with `@@` are hunk headers, which say where in the file a block of changes (a hunk) sits, and the `---` and `+++` lines name the old and new file. `--unified=0` drops the unchanged context lines normally shown around each change, and the `grep` keeps only real added or removed lines.

The diff is one added line: SSH from the entire staff zone, to anywhere. A human reviewer might catch it. An automated check catches it every time. This pre-merge check enforces two of Northstar's rules: the newest commit on the branch names a change ticket, and any new SSH rule must start at the jump host ([Trust zones and management paths](13-02_trust-zones.md) (Lesson 13.2)'s management path).

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/change-control
# Write review.sh: the pre-merge check, which fails a branch whose commit has no CHG ticket or that adds SSH not starting at the jump host
cat > review.sh <<'EOF'
#!/bin/bash
# Pre-merge checks for a firewall change branch. Usage: ./review.sh REPO BRANCH
cd "$1" || exit 2
problems=0
msg=$(git log -1 --format=%s "$2")
if ! [[ $msg =~ ^CHG-[0-9]+: ]]; then
  echo "FAIL commit message has no change ticket: $msg"; problems=$((problems+1))
fi
while read -r line; do
  if [[ $line =~ "tcp dport 22" && ! $line =~ "ip saddr 10.20.90.10" ]]; then
    echo "FAIL new SSH rule does not start at the jump host: $(sed 's/^+ *//' <<< "$line")"; problems=$((problems+1))
  fi
done < <(git diff "main..$2" --unified=0 | grep '^+[^+]')
echo "author: $(git log -1 --format=%an "$2"), problems: $problems"
[ $problems -eq 0 ]
EOF
# Make it executable
chmod +x review.sh
# Review the change branch and print the exit status
./review.sh portal-config chg-1042; echo "exit $?"
```

```text
FAIL commit message has no change ticket: quick fix for jdoe
FAIL new SSH rule does not start at the jump host: ip saddr 10.20.30.0/24 tcp dport 22 counter accept comment "let jdoe work from his desk"
author: jdoe, problems: 2
exit 1
```

Reading `review.sh`: `git log -1 --format=%s BRANCH` prints the subject line of the newest commit on the branch, and `%an` prints its author's name. `[[ $msg =~ ^CHG-[0-9]+: ]]` tests the message against a regular expression; with a quoted right side, as in `=~ "tcp dport 22"`, Bash looks for that exact text anywhere in the line. `done < <(git diff ...)` feeds the loop the diff's added lines one at a time. It's used instead of a pipe because a loop at the end of a pipe runs in a subshell, and the `problems` count would be lost when the loop ends. The last line, `[ $problems -eq 0 ]`, sets the script's exit status: 0 with no problems, 1 otherwise.

Two failures and a non-zero exit, which is what a hosting service's pull-request checks use to block a merge. The check doesn't replace the reviewer; it makes sure the reviewer never has to notice this on a tired Friday. Notice it's a regression test for a security decision: the rule it encodes came from a design (ADR 0003 and [Trust zones and management paths](13-02_trust-zones.md) (Lesson 13.2)), and it keeps that design from being undone.

This check is a teaching model, and it matches text, not meaning. It misses the same hole written as `tcp dport ssh` (nftables accepts service names) or with the port inside a set. It waves through a source of `10.20.90.100`, because that text contains `10.20.90.10`. It ignores what a change removes or alters, so changing `policy drop` to `policy accept` passes, and it reads only the newest commit's message. And `main..chg-1042` compares the two branch tips; a pull request page compares the branch with the commit where it split from `main`, which `git diff main...chg-1042` (three dots) shows. A real pre-merge check reads the rules as data (`nft -j` prints a ruleset as JSON) or, better, loads the proposed ruleset into a test namespace and runs the 13.2 test matrix against it. Part 2 of Try it tests this.

### Worked example: connecting a metric to a change

Northstar's portal writes one JSON line per request. This generator writes ten minutes of made-up request logs with a bad release in the middle, and `changes.log` is the change record for that morning.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/change-control
# Write gen-requests.py: writes made-up request logs for 10:00 to 10:09, with a bad release at 10:03 and a rollback at 10:07
cat > gen-requests.py <<'EOF'
#!/usr/bin/env python3
"""Write made-up structured request logs for the portal, 10:00 to 10:09 UTC,
with a bad release at 10:03 and a rollback at 10:07 (teaching data)."""
import json
errors = {3: 9, 4: 31, 5: 38, 6: 35, 7: 4}          # minute -> failed requests
with open('requests.jsonl', 'w') as f:
    for minute in range(10):
        for i in range(120):
            status = 500 if i < errors.get(minute, 1 if minute in (1, 8) else 0) else 200
            f.write(json.dumps({'ts': '2026-11-05T10:%02d:%02dZ' % (minute, i // 2),
                                'path': '/export' if i % 3 == 0 else '/browse',
                                'status': status, 'ms': 900 if status == 500 else 80}) + '\n')
EOF
# Write requests.jsonl, one JSON request record per line
python3 gen-requests.py
# Show the first two records
head -2 requests.jsonl
# Write changes.log: the release and the rollback with their times and ticket
cat > changes.log <<'EOF'
2026-11-05T10:03Z deploy portal 4.2.0 (CHG-1040)
2026-11-05T10:07Z rollback portal to 4.1.3 (CHG-1040)
EOF
# Read every record (-s), group by minute, and print requests, errors and error rate per minute, marking ALERT above 5%
jq -rs 'group_by(.ts[11:16])[] | {m: .[0].ts[11:16], n: length, e: (map(select(.status >= 500)) | length)}
  | "\(.m)  requests \(.n)  errors \(.e)  rate \(.e * 1000 / .n | floor / 10)%\(if .e / .n > 0.05 then "  ALERT" else "" end)"' requests.jsonl
# Show the change log, to line the errors up with the release
cat changes.log
```

```text
{"ts": "2026-11-05T10:00:00Z", "path": "/export", "status": 200, "ms": 80}
{"ts": "2026-11-05T10:00:00Z", "path": "/browse", "status": 200, "ms": 80}
10:00  requests 120  errors 0  rate 0%
10:01  requests 120  errors 1  rate 0.8%
10:02  requests 120  errors 0  rate 0%
10:03  requests 120  errors 9  rate 7.5%  ALERT
10:04  requests 120  errors 31  rate 25.8%  ALERT
10:05  requests 120  errors 38  rate 31.6%  ALERT
10:06  requests 120  errors 35  rate 29.1%  ALERT
10:07  requests 120  errors 4  rate 3.3%
10:08  requests 120  errors 1  rate 0.8%
10:09  requests 120  errors 0  rate 0%
2026-11-05T10:03Z deploy portal 4.2.0 (CHG-1040)
2026-11-05T10:07Z rollback portal to 4.1.3 (CHG-1040)
```

The `jq` filter reads every line into one array (`-s`), groups requests by minute, counts requests and errors, and computes the error rate: the metric. Piece by piece: `.ts[11:16]` cuts characters 11 to 15 out of the timestamp, counting from 0, which is the `HH:MM` part, and `group_by` makes one array per minute. For each minute, `length` counts the requests, and `map(select(.status >= 500)) | length` keeps only the server errors (status 500 and above) and counts those. Inside the output string, `\(...)` inserts a value, and `if .e / .n > 0.05 then "  ALERT" else "" end` adds the flag when more than 5 percent failed. `.e * 1000 / .n | floor / 10` turns 9 errors in 120 into 75, rounds down with `floor` and divides by 10, so the rate is rounded down to one decimal place: 7.5. `-r` prints the strings without JSON quotes.

Read the two outputs together. Errors are near zero until 10:03, the minute of the CHG-1040 deployment, then jump to a quarter or a third of all requests, and fall back after the 10:07 rollback. The single errors at 10:01 and 10:08 stay below the threshold, so they don't alert: that's the threshold doing its job. With a metric, an alert and a change log, the question "what broke the portal?" takes seconds to answer. Without the change log, you'd be guessing; without the metric, you'd be waiting for users to complain.

### Check your understanding

1. What's the difference between a log and a metric? Give one example of each for the portal's export feature.
2. Joe argues that `review.sh` is pointless because "a reviewer reads every pull request anyway." Give two reasons to keep it.
3. During an active attack, the team blocks a port with an emergency change at 2 a.m. What must still happen to that change, and why?

## Control validation over time

### The problem

A control that passed its test in March may not work in November. A firewall rule is added "temporarily." A backup job starts failing after a storage upgrade. A vendor account is re-enabled for "one ticket." Each change was small and made by someone with a reason. Knight Capital's own review of its controls, the SEC said, largely focused on compiling an inventory of existing controls rather than on risks such as its router malfunctioning. Controls decay, and the only defense is to keep checking.

### Validating controls continuously

**Control validation** is checking, with evidence, that a control is still in place and still working as designed, repeated on a schedule rather than done once. It's the control testing from [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9), turned into a routine. **Continuous monitoring** is the ongoing, largely automated collection and review of security information to confirm that controls remain effective and to catch changes that weaken them. NIST SP 800-137 (September 2011) is the U.S. government's guide to building such a program, giving organizations ongoing visibility into their assets and the state of their controls. NIST SP 800-53 Rev. 5 turns both ideas into controls: CA-7 (Continuous Monitoring), and CM-4(2) (Verification of Controls), which asks that after a change you verify the affected controls are implemented correctly, operating as intended and producing the desired outcome.

A good validation job has four properties:

- **It tests the control itself, not the paperwork.** "The firewall file matches the approved version" is better than "the change ticket was closed." Running the 13.2 test matrix is better still.
- **It runs on a schedule, without anyone remembering to.** A systemd timer from [Processes and services](../03_Linux_fundamentals/03-04_linux-services.md) (Lesson 3.4), or a cron entry, runs it daily.
- **It fails loudly.** A non-zero exit and an alert, not a line in a file nobody opens.
- **It writes evidence.** A dated, unchangeable record of what was checked and what was found, which is what an auditor asks for, and what tells you *when* a control broke.

Comparing against an approved baseline is the simplest strong check. [Baselines, updates and server roles](../07_Windows/07-07_windows-baselines.md) (Lesson 7.7) found configuration drift by comparing settings with a baseline; here the baseline is the approved commit in git, and the job reads that commit again at every run. A copy or hash saved once would go stale with the first approved change. NIST SP 800-128 calls this discipline security-focused configuration management: an approved baseline, controlled changes to it, and monitoring for drift.

### Worked example: a daily control validation

This script checks three controls from this module, writes the result to a dated evidence file, adds the date, the file name and a short hash of each evidence file to an index, and exits with status 1 if anything failed. It takes the date as an argument so you can simulate several days. The state files stand in for what a real job would read from the firewall, the backup system and the identity provider; the backup status and access list are made up. The day is an ordinary November 5 on which the backups work, not the ransomware example of [Backups, RTO and RPO](13-05_backups.md) (Lesson 13.5).

The backup check is a small script of its own, so that it can also run more often than the rest. It holds a list of the copies that must exist, each with its own limit, because one number can't fit both: the nightly offline copy may be 26 hours old, but an hourly copy that old would mean a day of failed jobs. For the hourly copy the limit is 90 minutes, one hour between copies plus 30 minutes for the job to finish. What counts is the age of the *data*, which is the moment the copy was started, not the moment the job ended.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/change-control
# Make a folder for the live state and copy the approved zones.nft from main into it (-C = run git in that folder)
mkdir -p state && git -C portal-config show main:zones.nft > state/zones.nft
# Write a stand-in backup status: for each copy, the job and the time its newest good data is from (sample data)
cat > state/backup-status.json <<'EOF'
[{"copy": "offline",     "job": "portal-db nightly", "data_time": "2026-11-05T02:00:00Z"},
 {"copy": "second-site", "job": "portal-db hourly",  "data_time": "2026-11-05T05:00:00Z"}]
EOF
# Write a stand-in list of privileged access paths (sample data)
cat > state/paths.json <<'EOF'
[{"id": "P4", "who": "jdoe", "role": "admin", "access": "jit"},
 {"id": "P5", "who": "kestrel engineers", "role": "vendor", "access": "jit"}]
EOF
# Write check-backups.sh: compares the age of each required copy with its own limit, exits 1 on any FAIL
cat > check-backups.sh <<'EOF'
#!/bin/bash
# Check every required backup copy against its own age limit in minutes. A missing copy fails.
# Usage: ./check-backups.sh STATE_DIR [NOW as YYYY-MM-DDTHH:MM:SSZ]
state=$1; now=${2:-$(date -u +%FT%TZ)}; fails=0
check() { printf '%-5s %s\n' "$1" "$2"; [ "$1" = PASS ] || fails=$((fails+1)); }
for want in offline:1560 second-site:90; do
  copy=${want%:*}; limit=${want#*:}
  made=$(jq -er --arg c "$copy" '.[] | select(.copy == $c) | .data_time' "$state/backup-status.json" 2>/dev/null)
  if [ -z "$made" ] || ! t=$(date -d "$made" +%s 2>/dev/null); then
    check FAIL "$copy backup: cannot read the time of its newest good data"; continue
  fi
  age=$(( ($(date -d "$now" +%s) - t) / 60 ))
  if [ $age -ge 0 ] && [ $age -le $limit ]; then check PASS "$copy backup: data is $age min old (limit $limit)"
  else check FAIL "$copy backup: data is $age min old (limit $limit)"; fi
done
[ $fails -eq 0 ]
EOF
# Write validate.sh: checks firewall drift, backup age and standing privileged access, writes a dated evidence file, exits 1 on any FAIL
cat > validate.sh <<'EOF'
#!/bin/bash
# Scheduled control validation: run each check, write dated evidence, exit 1 on any FAIL.
# Usage: [REPO=FOLDER] ./validate.sh STATE_DIR EVIDENCE_DIR [NOW as YYYY-MM-DDTHH:MM:SSZ]
state=$1; out=$2; now=${3:-$(date -u +%FT%TZ)}; repo=${REPO:-portal-config}
command -v jq > /dev/null || { echo "FAIL  jq not installed: controls not checked"; exit 2; }
mkdir -p "$out"; file="$out/${now%%T*}.txt"; fails=0
check() { printf '%-5s %s\n' "$1" "$2" | tee -a "$file"; [ "$1" = PASS ] || fails=$((fails+1)); }
: > "$file"; echo "control validation at $now" >> "$file"
main=$(mktemp); trap 'rm -f "$main"' EXIT
if ! git -C "$repo" show main:zones.nft > "$main" 2>/dev/null || [ ! -s "$main" ]; then check FAIL "cannot read the approved firewall policy from main"
elif [ ! -s "$state/zones.nft" ]; then check FAIL "the live firewall policy is missing or empty"
elif cmp -s "$main" "$state/zones.nft"; then check PASS "firewall policy matches main"
else check FAIL "firewall policy differs from main: drift, or an approved change not yet deployed"; fi
backups=$(./check-backups.sh "$state" "$now"); status=$?
[ -z "$backups" ] || while read -r result text; do check "$result" "$text"; done <<< "$backups"
if [ -z "$backups" ] || { [ $status -ne 0 ] && { [ $status -gt 1 ] || ! grep -q "^FAIL" <<< "$backups"; }; }; then check FAIL "the backup check did not finish"; fi
access=$(jq -er 'if type != "array" or length == 0 then "FAIL the access list is empty" else
  [.[] | select((.role | IN("user", "admin", "vendor") | not) or (.access | IN("jit", "standing") | not)) | .id] as $unknown
  | [.[] | select(.role != "user" and .access == "standing") | .id] as $standing
  | if $unknown != [] then "FAIL unknown role or access value: \($unknown | join(","))" else empty end,
    if $standing != [] then "FAIL standing privileged access: \($standing | join(","))" else empty end,
    if $unknown + $standing == [] then "PASS no standing privileged access" else empty end
  end' "$state/paths.json" 2>/dev/null) || access="FAIL cannot read the access paths"
while read -r result text; do check "$result" "$text"; done <<< "$access"
echo "${now%%T*} $file $(sha256sum < "$file" | cut -c1-16)" >> "$out/index.txt"
echo "evidence: $file ($fails failed)"
[ $fails -eq 0 ]
EOF
# Make both scripts executable
chmod +x check-backups.sh validate.sh
# Run the validation as of 2026-11-05 06:00 UTC and print the exit status
./validate.sh state evidence 2026-11-05T06:00:00Z; echo "exit $?"
```

```text
PASS  firewall policy matches main
PASS  offline backup: data is 240 min old (limit 1560)
PASS  second-site backup: data is 60 min old (limit 90)
PASS  no standing privileged access
evidence: evidence/2026-11-05.txt (0 failed)
exit 0
```

New pieces in `validate.sh`: `git -C portal-config show main:zones.nft` prints the file as it is in the newest commit on `main` without switching branches. `mktemp` makes an empty temporary file for it, the `trap` line deletes that file when the script ends, `[ -s FILE ]` is true only for a file that exists and isn't empty, and `cmp -s` compares two files without printing anything. `${REPO:-portal-config}` uses another repository folder if you name one. The `jq` filter accepts only the known roles and the exact words `jit` and `standing`. `${3:-...}` uses the third argument if you gave one and the current UTC time if you didn't. `${now%%T*}` cuts everything from the first `T`, leaving just the date for the file name. `printf '%-5s %s\n'` pads the first word to five characters so the columns line up, and `tee -a` prints the line and also appends it to the evidence file. In `check-backups.sh`, `${want%:*}` keeps the part before the colon and `${want#*:}` the part after it, `--arg c "$copy"` hands the copy's name to `jq` as `$c`, and `jq -e` exits with an error when the value is missing or `null`. `date -d "$made" +%s` turns a timestamp into seconds since January 1, 1970, so two times can be subtracted, and Bash arithmetic, `$(( ... ))`, divides whole numbers and drops the remainder. In `validate.sh`, `<<< "$backups"` feeds the saved output to the loop, which reads each line's first word into `result` and the rest into `text`. `status=$?` keeps the small script's exit status: 0 means every copy passed, and 1 belongs with at least one FAIL line. Anything else, or no output at all, means the check didn't finish, and that counts as a failure.

On November 5 every control holds: the live policy is the same as the approved commit on `main` (not Joe's branch), the offline copy holds data from 02:00 and the second-site copy from 05:00, both within their limits, and no privileged path has standing access. The limit of 1,560 minutes is 26 hours, which gives the nightly job two hours of slack before it counts as missed.

The 90 minutes deserve a second look. Just before the next hourly copy arrives, the newest data at the second site can be almost 90 minutes old, and B4 from [Architecture from requirements](13-01_security-architecture.md) (Lesson 13.1) allows a loss of 60. So this design meets B4 most of the time, not always. Either the copies run more often, or the portal's data owner accepts the difference in writing. A check that prints the age next to the limit is what brings such a gap to light.

In production the job would run every morning from a scheduler. As a cron entry it would look like `0 6 * * * cd /opt/validate && ./validate.sh /var/lib/validate/state /var/lib/validate/evidence || ./alert.sh` (shown, not run here; a systemd timer works the same way). Once a day is too slow for the hourly copy, though: jobs could fail all day before anyone knew. So the small script also runs on its own every hour, five minutes past: `5 * * * * cd /opt/validate && ./check-backups.sh /var/lib/validate/state || ./alert.sh`. Try it on the failure from [Backups, RTO and RPO](13-05_backups.md) (Lesson 13.5)'s catalog, where the second site's last good copy was the 01:00 one:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/change-control
# Make a state folder with the backup status as it stood in the catalog example
mkdir -p catalog-state && cat > catalog-state/backup-status.json <<'EOF'
[{"copy": "offline",     "job": "portal-db nightly", "data_time": "2026-11-05T02:00:00Z"},
 {"copy": "second-site", "job": "portal-db hourly",  "data_time": "2026-11-05T01:00:00Z"}]
EOF
# Run the hourly check as of 03:05 and print the exit status
./check-backups.sh catalog-state 2026-11-05T03:05:00Z; echo "exit $?"
```

```text
PASS  offline backup: data is 65 min old (limit 1560)
FAIL  second-site backup: data is 125 min old (limit 90)
exit 1
```

The 02:00 job had failed, and the run at 03:05 says so, more than 11 hours before the ransomware of that example. The nightly copy alone would have looked fine.

Now back to the ordinary week, and two days pass. Someone adds a "temporary" rule directly on the firewall, outside git, and both backup jobs silently stop. Simulate it and run the check for November 7:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/change-control
# Make the live firewall drift: add a "temporary" SSH rule to the state copy in place
sed -i '/admin PAWs to the jump host/a\        ip saddr 10.20.30.0/24 tcp dport 22 counter accept comment "temporary"' state/zones.nft
# Run the validation two days later and print the exit status
./validate.sh state evidence 2026-11-07T06:00:00Z; echo "exit $?"
# Compare the two days' evidence files
diff evidence/2026-11-05.txt evidence/2026-11-07.txt
```

```text
FAIL  firewall policy differs from main: drift, or an approved change not yet deployed
FAIL  offline backup: data is 3120 min old (limit 1560)
FAIL  second-site backup: data is 2940 min old (limit 90)
PASS  no standing privileged access
evidence: evidence/2026-11-07.txt (3 failed)
exit 1
1,4c1,4
< control validation at 2026-11-05T06:00:00Z
< PASS  firewall policy matches main
< PASS  offline backup: data is 240 min old (limit 1560)
< PASS  second-site backup: data is 60 min old (limit 90)
---
> control validation at 2026-11-07T06:00:00Z
> FAIL  firewall policy differs from main: drift, or an approved change not yet deployed
> FAIL  offline backup: data is 3120 min old (limit 1560)
> FAIL  second-site backup: data is 2940 min old (limit 90)
```

The run on November 7 catches both problems, and in a real setup the hourly backup check would have raised its alert within two hours of the first failed job. All failures are printed, and the job exits with status 1 so the scheduler can raise an alert. The `diff` of the two evidence files is the audit trail. `1,4c1,4` means lines 1 to 4 of the first file were changed (`c`) into lines 1 to 4 of the second. Lines starting with `<` come from the first file and lines starting with `>` from the second; the line both files share, the access check, isn't shown. So on November 5 both controls held, and by November 7 both had failed.

What about November 6? There is no file for it: the job didn't run that day, and a job that doesn't run can't raise an alert. At 06:00 on November 6 the offline copy's data would already have been 28 hours old, so that run would have failed a day earlier. A missing day is a finding of its own. The index now makes it easy to see, and a second small script, run from another machine if you can, looks for it:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/change-control
# Write check-days.sh: every day from FIRST to LAST needs a line in the index and its evidence file; exits 1 on a gap
cat > check-days.sh <<'EOF'
#!/bin/bash
# Usage: ./check-days.sh EVIDENCE_DIR FIRST_DAY LAST_DAY (days as YYYY-MM-DD)
[ $# -eq 3 ] && day=$(date -u -d "$2" +%F) && last=$(date -u -d "$3" +%F) && [[ ! $day > $last ]] \
  || { echo "FAIL  need a folder, a first day and a last day"; exit 2; }
days=0; gaps=0
while [[ ! $day > $last ]]; do
  days=$((days+1))
  if ! grep -q "^$day " "$1/index.txt" 2>/dev/null || [ ! -s "$1/$day.txt" ]; then echo "FAIL  $day: no evidence"; gaps=$((gaps+1)); fi
  day=$(date -u -d "$day + 1 day" +%F)
done
echo "$((days-gaps)) of $days days have evidence"
[ $gaps -eq 0 ]
EOF
# Make it executable
chmod +x check-days.sh
# Show the index: date, file and short hash of each run
cat evidence/index.txt
# Look for missing days from November 5 to 7 and print the exit status
./check-days.sh evidence 2026-11-05 2026-11-07; echo "exit $?"
```

```text
2026-11-05 evidence/2026-11-05.txt e159e895c9db19fb
2026-11-07 evidence/2026-11-07.txt ab705ecb794f5037
FAIL  2026-11-06: no evidence
2 of 3 days have evidence
exit 1
```

Two of three days have a record. In your report, write "no evidence for November 6", not "no problem on November 6", and find out why the job didn't run.

The drift check says only that the two files differ. `diff` between the approved file and the live one tells you what changed, and the change log tells you why: either somebody edited the firewall directly, or an approved change was merged and never deployed. See the second case on a copy of the repository:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/change-control
# Copy the repository, so the lesson's own main stays as it is
rm -rf merged && git clone -q -b main portal-config merged
# Approve a change on the copy's main: the portal rule gets a clearer comment
sed -i 's/portal web for staff and outside/portal web, HTTPS only/' merged/zones.nft
# Commit it with its ticket (the -c options set a name and an email for this one commit)
git -C merged -c user.name=jdoe -c user.email=jdoe@lab.test commit -q -am "CHG-1044: clearer comment on the portal rule"
# Make a live state that still has the old policy
mkdir -p merged-state && git -C portal-config show main:zones.nft > merged-state/zones.nft && cp state/backup-status.json state/paths.json merged-state/
# Merged but not deployed: show only the firewall line
REPO=merged ./validate.sh merged-state evidence-test 2026-11-07T06:00:00Z | grep firewall
# Deploy the approved policy, then check again
git -C merged show main:zones.nft > merged-state/zones.nft
# Merged and deployed: show only the firewall line
REPO=merged ./validate.sh merged-state evidence-test 2026-11-07T06:00:00Z | grep firewall
```

```text
FAIL  firewall policy differs from main: drift, or an approved change not yet deployed
PASS  firewall policy matches main
```

After the deployment the check passes without any other step, because it reads `main` at every run. A real job must first fetch the central repository and read the `main` it just fetched, and it must fail if the fetch fails. An old local copy of `main` would give the wrong answer with the same confidence.

The backup check, run every hour with a line for each required copy, is the detective control that the catalog example in *Backups, RTO and RPO* was missing: a job that stopped working is now an alert the same morning, not a surprise during a ransomware recovery.

This job has three limits:

- **Stale state.** The checks are only as good as the state they read: a real job must collect the live firewall ruleset itself, not trust a copy. It can't simply hash `nft list ruleset` against the approved file, though. The listing includes counter values that change with every packet, and nft prints rules in its own layout rather than your file's. A real job lists with `nft -s list ruleset` (`-s` leaves out stateful information such as counters) and compares that with the approved policy loaded and listed the same way, for example in a test namespace.
- **Evidence on the same host.** The evidence files sit on the same machine as the script; for real assurance they'd go to the separate, hash-chained log store from [Third-party integrations](13-03_third-party-integrations.md) (Lesson 13.3), so nobody can rewrite history after a failed check.
- **Rewritable evidence.** The script can rewrite its own evidence: run it twice with the same date and `: > "$file"` empties that day's file before writing it again, while `index.txt` gains a second line for that date. A real job writes a new file for every run and never rewrites an old one.

A check that can't run must report FAIL, never PASS. The script refuses to start without `jq`, and treats a policy, a backup time or an access list it can't read as a failure. Test that by feeding it state it can't read:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/change-control
# Make a broken state folder: the firewall copy, a backup status with no entries, and an access file that isn't JSON
mkdir -p broken && cp state/zones.nft broken/ && echo '[]' > broken/backup-status.json && echo 'not json' > broken/paths.json
# Run the validation on it and print the exit status
./validate.sh broken evidence-test 2026-11-07T06:00:00Z; echo "exit $?"
```

```text
FAIL  firewall policy differs from main: drift, or an approved change not yet deployed
FAIL  offline backup: cannot read the time of its newest good data
FAIL  second-site backup: cannot read the time of its newest good data
FAIL  cannot read the access paths
evidence: evidence-test/2026-11-07.txt (4 failed)
exit 1
```

Every check fails and the job exits with status 1. Without those tests, the script would print `PASS  no standing privileged access` for the same files, because a failed `jq` leaves an empty list that looks like a good one. The backup check has its own version of this trap: `date -d ""` doesn't fail, it returns midnight today, so without the test for an empty `made` a copy with no recorded time could pass as fresh.

Files that are missing are easy to think of. Values that are almost right are harder. Here are eight inputs, each with one thing wrong in an otherwise good state. Before you run the block, write down for each one: PASS or FAIL?

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/change-control
# Write try-bad.sh: make a good state, spoil one thing, run the job and show only the firewall and access lines
cat > try-bad.sh <<'EOF'
#!/bin/bash
# Usage: ./try-bad.sh "name of the case" 'command that spoils the folder bad'
rm -rf bad && mkdir bad && cp state/backup-status.json state/paths.json bad/
git -C portal-config show main:zones.nft > bad/zones.nft
eval "$2"; echo "== $1"
./validate.sh bad evidence-test 2026-11-07T06:00:00Z | grep -E 'firewall|access'
EOF
# Make it executable
chmod +x try-bad.sh
# Nothing spoiled: the good state must still pass
./try-bad.sh "good state" 'true'
# The repository with the approved policy is missing
REPO=gone ./try-bad.sh "no repository" 'true'
# The copy of the live policy is missing
./try-bad.sh "no live policy" 'rm bad/zones.nft'
# The export of the live policy is empty
./try-bad.sh "empty live policy" ': > bad/zones.nft'
# The access list has no entries
./try-bad.sh "empty access list" 'echo "[]" > bad/paths.json'
# The file with the access list is empty
./try-bad.sh "empty access file" ': > bad/paths.json'
# An administrator has no access field
./try-bad.sh "no access field" 'jq "del(.[0].access)" state/paths.json > bad/paths.json'
# The word is written with a capital letter
./try-bad.sh "Standing" 'sed "s/jit/Standing/" state/paths.json > bad/paths.json'
# Another system's word for the same thing
./try-bad.sh "permanent" 'sed "s/jit/permanent/" state/paths.json > bad/paths.json'
```

```text
== good state
PASS  firewall policy matches main
PASS  no standing privileged access
== no repository
FAIL  cannot read the approved firewall policy from main
PASS  no standing privileged access
== no live policy
FAIL  the live firewall policy is missing or empty
PASS  no standing privileged access
== empty live policy
FAIL  the live firewall policy is missing or empty
PASS  no standing privileged access
== empty access list
PASS  firewall policy matches main
FAIL  the access list is empty
== empty access file
PASS  firewall policy matches main
FAIL  cannot read the access paths
== no access field
PASS  firewall policy matches main
FAIL  unknown role or access value: P4
== Standing
PASS  firewall policy matches main
FAIL  unknown role or access value: P4,P5
== permanent
PASS  firewall policy matches main
FAIL  unknown role or access value: P4,P5
```

Only the good state passes. A script that searches only for the one bad word it knows, `standing`, says PASS to all five spoiled access lists. A check should confirm that the input is what it expects, and only then judge it.

### Check your understanding

4. The validation job passes every day for a year. Name one way it could be giving false comfort, and how to test the job itself.
5. Why does `validate.sh` compare the live policy with the version on `main` rather than with whatever is in Joe's working copy?
6. Pat Walsh (`pwalsh`), the security lead, asks you to prove the backup control was working on November 5 but not on November 7. What do you show her, and what would make that evidence stronger?

## Common mistakes

**Logging everything and measuring nothing.** Logs alone don't tell you the portal is failing. Turn the important events into metrics, set thresholds from your SLOs, and alert only when a human needs to act.

**Letting "quick fixes" skip review.** The urgent, small change is exactly the one that undoes a design. Give emergencies a fast path, but record every change and review it afterward.

**Reviewing changes by eye alone.** People miss things in diffs, especially late and in a hurry. Encode your design rules as automated checks that block a merge.

**Testing a control once.** A control that passed in March can be broken by November. Validate controls on a schedule, fail loudly and keep dated evidence.

**Trusting the evidence's own host.** Evidence on the machine it describes can be edited by whoever broke the machine. Send results and their hashes to a separate, protected store.

## Try it

This exercise takes about 40 minutes. Work in `~/m13lab/change-control` for every part. You need the files from all four worked examples: `portal-config`, `review.sh`, `requests.jsonl`, `validate.sh`, `check-backups.sh`, and the `state` and `evidence` folders as the November 7 run left them. If any are missing, run the worked-example blocks again in order; the first one rebuilds `portal-config` from scratch. Do the parts in order: Part 4 needs the drift that Part 5 removes.

**Part 1: Fix only the paperwork**

Purpose: See the difference between a process check and a design check.

Do: Give Joe's commit a ticket number, then run the review again.

**Linux**

```bash
# Work inside the repository (still on branch chg-1042)
cd ~/m13lab/change-control/portal-config
# Rewrite the newest commit with a message that names the ticket
git commit -q --amend -m "CHG-1042: SSH from staff zone for jdoe"
# Go back to the lab folder, review the branch again and print the exit status
cd .. && ./review.sh portal-config chg-1042; echo "exit $?"
```

Expected: The ticket check now passes. One FAIL line remains, for the SSH rule, and the exit status is 1. How many problems remain, and what does that tell you?

If it differs: `--amend` rewrites the newest commit on the branch you're on. Check with `git -C portal-config branch --show-current`: it must print `chg-1042`. If it prints `main`, you've changed the approved baseline; rebuild `portal-config` by running the first worked-example block again, then repeat this part.

**Part 2: Test the checker with a rule it should catch**

Purpose: Check the check itself, the way question 4 asks, before trusting it to guard a merge.

Do: Make a new branch from `main` that adds the same staff-zone SSH rule, written with the service name `ssh` instead of `22` and with a proper ticket, then review it.

**Linux**

```bash
# Work inside the repository
cd ~/m13lab/change-control/portal-config
# Create branch chg-1043 from main, or reset it to main if it exists (-C), and move onto it
git switch -q -C chg-1043 main
# Add the same hole, written with the service name ssh instead of port 22
sed -i '/admin PAWs to the jump host/a\        ip saddr 10.20.30.0/24 tcp dport ssh counter accept comment "staff SSH by service name"' zones.nft
# Commit it with a ticket in the message
git commit -q -am "CHG-1043: staff SSH by service name"
# Move back to main
git switch -q main
# Go back to the lab folder, review chg-1043 and print the exit status
cd .. && ./review.sh portal-config chg-1043; echo "exit $?"
```

```text
author: jdoe, problems: 0
exit 0
```

Expected: No FAIL line and exit status 0, even though the rule opens SSH from the whole staff zone, the same hole as `chg-1042`. `git switch -C` creates the branch, or resets it to `main` if it already exists, so you can run this part again.

If it differs: A FAIL line for the commit message means the `-m` text doesn't start with `CHG-1043:`. If `git switch` refuses because of uncommitted changes, run `git -C portal-config status`, then `git -C portal-config restore zones.nft` and repeat.

**Part 3: Which pages failed?**

Purpose: Turn the same structured logs into a different metric: failures per page.

Do: Count every failed request, grouped by path.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/change-control
# Count the failed requests (status 500 and up) per page
jq -rs '[.[] | select(.status >= 500)] | group_by(.path)[] | "\(.[0].path) \(length)"' requests.jsonl
```

Expected: Two lines, one per page, each with a count. The count covers all ten minutes, including the single errors at 10:01 and 10:08, not only the release. Was the problem limited to exports?

If it differs: If `jq` says it can't open `requests.jsonl`, run the metric worked example again; `gen-requests.py` always writes the same data.

**Part 4: See what drifted**

Purpose: The drift check only says that the policy changed. Find what changed.

Do: Compare the approved policy on `main` with the copy that stands in for the live firewall. `diff -` reads the first file from the pipe.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/change-control
# Compare the approved policy with the live copy (diff - = read the approved one from the pipe) and print the exit status
git -C portal-config show main:zones.nft | diff - state/zones.nft; echo "exit $?"
```

```text
6a7
>         ip saddr 10.20.30.0/24 tcp dport 22 counter accept comment "temporary"
exit 1
```

Expected: One line marked `>`, the "temporary" SSH rule from the staff zone, which exists only in the live copy. `diff` exits with 1 when the files differ.

If it differs: No output and `exit 0` means the drift is gone, usually because you ran Part 5 already; run the `sed -i` line from the November 7 block again to recreate it. Two or more `>` lines mean you ran the November 7 block more than once; each run adds another copy.

**Part 5: Fix both problems and run the check for November 8**

Purpose: Show in the evidence when the controls broke and when they were fixed.

Do: Restore the approved policy, record new backup times, run the check for November 8 and count the evidence records.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/change-control
# Put the approved policy back over the drifted copy
git -C portal-config show main:zones.nft > state/zones.nft
# Record fresh data times for both copies in a temporary file, then move it over the status file
jq '(.[] | select(.copy == "offline") | .data_time) = "2026-11-08T02:00:00Z" | (.[] | select(.copy == "second-site") | .data_time) = "2026-11-08T05:00:00Z"' state/backup-status.json > state/b.json && mv state/b.json state/backup-status.json
# Run the validation as of 2026-11-08 and print the exit status
./validate.sh state evidence 2026-11-08T06:00:00Z; echo "exit $?"
# Count the records in the evidence index (one line per run)
cat evidence/index.txt | wc -l
```

Expected: Four `PASS` lines and `exit 0`, then the number of records in the index. What's the result, and how many evidence records does the index hold?

If it differs: The index gets one line for every run, so a higher count means you ran a worked-example block more than once. If the backup check fails, run `cat state/backup-status.json`: it should show the two November 8 times. If the firewall check fails, run Part 4 again to see what still differs.

**Part 6: Make the architect's decision**

Purpose: Practice choosing a control and naming what risk is left, not only running scripts.

Do: Write two or three sentences for each question.

1. Part 2 showed that `review.sh` can be fooled. Pick one fix and say why: add `ssh` to the text it looks for; read the rules as data with `nft -j` and allow only rules on an approved list; or load the proposed ruleset into a test namespace and run the 13.2 test matrix before merge. A test matrix is a list of connections between zones, each with the result the design expects: allow or deny. A script tries every connection and fails each one whose result doesn't match.
2. At 06:00 on November 7 the firewall check and the backup checks fail at once. Which do you fix first, why, and how is the fix itself recorded?
3. After Part 5 every check passes. Name one risk that's still there and the control you'd add for it.

Expected: Each answer names a specific control and a reason; there's more than one defensible answer.

If it differs: Compare your reasoning, not your wording, with the answers below.

**Part 7: Extend the job on paper**

Purpose: Connect the validation job to controls from earlier in the module.

Do: Pick two controls from two different lessons of this module that you have read. The question box names [Trust zones and management paths](13-02_trust-zones.md) (Lesson 13.2) (13.2) and [Third-party integrations](13-03_third-party-integrations.md) (Lesson 13.3) (13.3). If your track skips them, use [Availability and graceful degradation](13-04_availability.md) (Lesson 13.4) (13.4) and [Backups, RTO and RPO](13-05_backups.md) (Lesson 13.5) (13.5) instead; they count the same. Write down, in one sentence each, how you'd extend `validate.sh` to check each control. (No code needed; there's no single right answer.)

Expected: Each sentence names the control, what the job reads, and what makes it FAIL.

If it differs: If you can't name what makes it FAIL, the check can't fail loudly; rewrite it until it can.

## Summary

- Observability is understanding a system from the logs, metrics and traces it produces; structured logs make metrics easy to compute.
- A metric is a number over time; alerts built on metrics, with thresholds from SLOs, catch problems in minutes and avoid alert fatigue.
- Change control makes every production change planned, reviewed, approved, recorded and reversible; emergency changes take a fast path but are still recorded and reviewed.
- Automated pre-merge checks turn design decisions into regression tests that block risky changes.
- A metric plus a change log connects a failure to its cause: the portal's errors started at the 10:03 deployment and ended at the 10:07 rollback.
- Control validation checks, on a schedule and with evidence, that controls still work; continuous monitoring keeps that awareness ongoing.
- Validation jobs should test the control itself, fail loudly and write dated evidence to a store the checked systems can't change.

### Key terms

- **Observability:** How well you can understand what a system is doing, and why, from the data it produces about itself.
- **Metric:** A numeric measurement of a system recorded at regular intervals.
- **Change control:** The process that makes every change to a production system planned, reviewed, approved, recorded and reversible.
- **Emergency change:** A change made urgently with shortened approval to fix or prevent serious harm, recorded and reviewed afterward.
- **Control validation:** Checking with evidence, on a schedule, that a control is still in place and working as designed.
- **Continuous monitoring:** The ongoing, largely automated collection and review of security information to confirm controls remain effective.

## Check your answers

1. **A log records individual events; a metric is a number over time.** Log: `{"ts": "...", "path": "/export", "status": 500}` for one failed export. Metric: exports per minute, or the percentage of exports that failed each minute.
2. Any two of: **it never gets tired or rushed; it checks every change, including emergency ones; it encodes the design rule so new reviewers don't need to know it; it blocks the merge automatically instead of relying on someone to object; and it documents the rule as code.**
3. **It must be recorded (with a change ID, what was done and why) and reviewed afterward**, then either made permanent through the normal process or removed. Otherwise it becomes an unexplained rule that nobody owns, the "temporary" exception that undoes the design.
4. **It could be checking the wrong thing**, such as a stale copy of the firewall file instead of the live ruleset, or a backup status file that stopped updating. Test the job itself by deliberately breaking each control in a test environment and confirming the job fails, the same way the November 7 run did, and feed it unreadable state or remove `jq` to confirm that a check that can't run reports FAIL. And make sure something notices a day on which the job didn't run at all.
5. **Because `main` holds the approved, reviewed version.** Joe's branch contains an unreviewed change that failed review. Comparing against it would approve exactly the drift the check exists to catch.
6. **The two dated evidence files and the index of their hashes**: November 5 shows `PASS` for both copies, with data 240 and 60 minutes old; November 7 shows `FAIL` for both, with data 3,120 and 2,940 minutes old. Say also that there is no record for November 6, so you can't show what held that day. It would be stronger if the evidence and hashes were sent to a separate, hash-chained log store at the time of each run, so nobody could have edited them later.

**Try it answers.**

1. The real run printed one problem, the SSH rule, and `exit 1`: the ticket check now passes, but the design check still fails. A process check (is there a ticket?) is easy to satisfy; a design check (does this follow the management path?) is what actually protects the zones.
2. `review.sh` looks for the exact text `tcp dport 22`. The new rule says `tcp dport ssh`, which nftables reads as port 22, so no added line matches and the check reports no problems and exits 0. The ticket check passes too. A check that passes a known-bad change gives false comfort, which is why you test the checker with changes it should catch.
3. The real run printed `/browse 76` and `/export 43`. These counts cover all ten minutes, so they include the single errors at 10:01 and 10:08; nearly all the rest came during the release. Both pages failed, so the problem was the release as a whole, not one feature; rolling back the release, not disabling exports, was the right response.
4. The only difference is the line marked `>`, the rule with the comment "temporary" that allows SSH from the staff zone. It's in the live copy and not in the approved commit, so it was added outside git and never reviewed. The exit status 1 is `diff` saying the files differ.
5. The real run printed four `PASS` lines, `evidence: evidence/2026-11-08.txt (0 failed)` and `exit 0`, and the index held `3` records, one for each run (November 5, 7 and 8). The controls are working again. The evidence shows that they held on November 5, had broken by November 7 and were fixed by November 8. It shows nothing about November 6, because no run exists for that day.
6. Example answers.

    - **Fix:** the namespace test is strongest, because it tests behavior whatever the spelling, the same way the 13.2 matrix proves the zones. An approved list read with `nft -j` is a good second. Adding `ssh` to the text fixes only this spelling; a set of ports or a source like `10.20.90.100` still slips through. A fast text check can stay as a first filter.
    - **First fix:** most teams close the unreviewed SSH path first, because it's an open exposure right now; a missed backup hurts only if you need to restore before the next good one, so restart the backup jobs straight after. Either order is defensible if you argue it. Putting back the approved policy is itself a change: record it as an emergency change with a `CHG-` number and review it afterward.
    - **Remaining risk:** whoever added the rule outside git can still do it; limit who can change the firewall directly ([Privileged and conditional access](../10_Identity_and_access/10-07_privileged-access.md) (Lesson 10.7)'s just-in-time access) and alert on any direct change. Others: the full job runs once a day, so drift can live for up to 24 hours, and the backup check proves the jobs reported success, not that the backup restores ([Backups, RTO and RPO](13-05_backups.md) (Lesson 13.5)'s restore test).
7. Example answers; any two are enough. **13.2:** run the zone test matrix with `matrix.sh` and fail if any line fails. **13.3:** check that no integration in `integrations.json` has extra scopes or a credential older than a year, using the `jq` review from that lesson. **13.4:** read the health check result of each portal proxy and fail if fewer than two are healthy. **13.5:** read the last restore test in `catalog.json` and fail if it's older than 90 days or took longer than the 4-hour RTO.

## Sources and further reading

Sources and facts checked as of November 5, 2026.

- U.S. Securities and Exchange Commission, [SEC Charges Knight Capital With Violations of Market Access Rule](https://www.sec.gov/news/press-release/2013-222) (press release 2013-222, October 16, 2013): the August 1, 2012 incident, the incorrectly deployed code, 97 automated emails before the market opened, more than 4 million orders for 212 customer orders, more than 397 million shares, a loss of more than $460 million, inadequate controls for code deployment and testing, and failure "to conduct adequate reviews of the effectiveness of its controls."
- U.S. Securities and Exchange Commission, [In the Matter of Knight Capital Americas LLC, order instituting proceedings](https://www.sec.gov/files/litigation/admin/2013/34-70694.pdf) (Release No. 34-70694, October 16, 2013): the repurposed Power Peg flag, the code not copied to one of the eight servers, no second-technician review and no written procedure requiring one, and a controls assessment that "largely focused on compiling an inventory of Knight's existing controls."
- Google, [Site Reliability Engineering, Chapter 6: Monitoring Distributed Systems](https://sre.google/sre-book/monitoring-distributed-systems/): the four golden signals (latency, traffic, errors, saturation).
- Google, [Site Reliability Engineering, Chapter 4: Service Level Objectives](https://sre.google/sre-book/service-level-objectives/): request latency and error rate as common service level indicators.
- ServiceNow product documentation, [Change types](https://www.servicenow.com/docs/r/UMl~97STJe3fa_KTmzD1Gg/ApjqOqiT82lpwxUMIAzZHQ) (Australia release, checked November 19, 2026): the three types of service change ITIL describes, standard (low risk, pre-authorized, following a set procedure), emergency (implemented immediately for a serious incident or a security patch) and normal (any other change).
- Ubuntu Manpage, [nft - Administration tool of the nftables framework for packet filtering and classification](https://manpages.ubuntu.com/manpages/noble/man8/nft.8.html) (nftables 1.0.9, Ubuntu 24.04): `-s, --stateless` "Omit stateful information of rules and stateful objects" and `-j, --json` output.
- NIST, [SP 800-137, Information Security Continuous Monitoring (ISCM) for Federal Information Systems and Organizations](https://csrc.nist.gov/pubs/sp/800/137/final) (September 30, 2011): a continuous monitoring program "providing visibility into organizational assets."
- NIST, [SP 800-128, Guide for Security-Focused Configuration Management of Information Systems](https://csrc.nist.gov/pubs/sp/800/128/upd1/final) (August 2011, updated October 10, 2019): security-focused configuration management.
- NIST, [SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) (September 2020; current catalog release 5.2.0, August 27, 2025), controls CM-3 (Configuration Change Control), CM-4 (Impact Analyses), CM-4(2) (Verification of Controls) and CA-7 (Continuous Monitoring). CM-3's discussion names Configuration Control Boards or Change Advisory Boards. The publication page and the control names were checked on November 8, 2026, the names in NIST's own [release 5.2.0 catalog in OSCAL JSON](https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json).

---

Previous: [Backups, RTO and RPO](13-05_backups.md) (Lesson 13.5)

[Module 13 overview](00_Module_overview.md)

Next: [Mission 13](99_Mission.md)

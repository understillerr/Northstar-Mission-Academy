# Lesson 19.4: From hunt to detection

Module 19: Threat intelligence and hunting · about 85 minutes · status: reviewed · facts checked 2026-11-06

## Why this matters

On December 8, 2020, FireEye announced that a state-sponsored attacker had stolen its red team tools, the software its own testers used against clients. FireEye didn't know whether the thief would use them or publish them. The same day, it released hundreds of countermeasures in OpenIOC, YARA, Snort and ClamAV formats, along with a list of CVEs to patch to blunt the tools.

The repository it published sorted those rules into two groups. Production rules were expected to work with minimal tuning. Supplemental rules needed tuning for each environment and were often used for hunting. That split is this lesson. A hunt asks a question once and a person reads every answer. A detection asks the same question all day, every day, and each answer costs an analyst's time. Turning one into the other means proving the rule catches what it should, measuring what else it catches, and recording what the rule still can't see.

## Before you start

- You'll reuse `sigmatest.py`, the teaching Sigma evaluator from [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4), and that lesson's ideas of detection-as-code and positive and negative samples. The first block copies the tool from `~/m15lab/rules` and prints its SHA-256, so you can check that your copy is the one used here. If the file is missing, the block says so: run the worked example "Running the tests" in that lesson first, which writes `sigmatest.py` there.
- Work through [Hypothesis-driven hunting](19-03_threat-hunting.md) (Lesson 19.3) first. This lesson uses its hunt record and the week of telemetry in `~/m19lab/hunt/proc.csv`. If that file is missing, rerun that lesson's worked-example blocks in order: they write it, and the backtest below needs it.
- Recall detection coverage from [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5), and ATT&CK v20.0 (the course's pinned version; v20.1 followed on November 5 and v20.2 on December 23, 2026) in `~/m19lab/data` from [Indicators and OSINT](19-02_iocs-and-osint.md) (Lesson 19.2). If `~/m19lab/data/enterprise-attack.json` is missing, rerun the block in that lesson that downloads the pinned bundle. It needs internet, and a newer download prints a different hash prefix and may print different IDs.
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3. The Sigma tests need PyYAML, which Ubuntu 24.04 installs by default. The YARA example needs the YARA binding, `python3-yara`. The sigma-cli blocks need `~/sigma-venv` from [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4), and the real-backend backtest also needs its SQLite plugin and `sigmasql.py` from that lesson. Apart from the installs below, nothing needs root, and the lesson's own blocks don't use the network. Tested on Ubuntu 24.04 under WSL2 with Python 3.12.3, python3-yara 4.5.0 and sigma-cli 4.0.0.

The next command changes the system: run it only in WSL2 or the lab guest. It needs internet and asks for your sudo password.

**Linux**
```
# Install PyYAML and YARA's Python module
sudo apt install python3-yaml python3-yara
```

If `~/sigma-venv` is missing, recreate it with the pinned versions below. The first command changes the system (WSL2 or the lab guest only). The other two change only your home folder, but they need internet.

**Linux**
```
# Install the Python venv module
sudo apt install python3-venv
# Make a virtual environment for the Sigma tools
python3 -m venv ~/sigma-venv
# Install the pinned Sigma tools into it
~/sigma-venv/bin/pip install sigma-cli==4.0.1 pysigma==2.1.0 pysigma-backend-splunk==3.3.0 pysigma-pipeline-sysmon==3.1.0 pysigma-backend-sqlite==2.1.1
```

The Splunk searches below were captured with sigma-cli 4.0.0 and pySigma 2.0.2, and the SQLite results with the versions pinned above. The pinned versions print the same searches and results (rechecked December 21, 2026).

If you can't install anything, you can still do most of the lesson. The rule tests and the backtest need only PyYAML. Without `python3-yara`, the YARA worked example and Try it Part 2 stop with a `ModuleNotFoundError` for `yara`: read their captured outputs instead. Without `~/sigma-venv`, read the captured output of the sigma-cli block: the block sends sigma-cli's errors to `/dev/null`, so it prints no searches at all, only the `CommandLine:` line and `1 failed`; the real-backend backtest then stops with a missing-file error, so read its captured output. Without the ATT&CK file, read the mapper's captured outputs.

The samples, task files, rules' owners and Northstar's control status are made up. ATT&CK v20.0 is real public data, the copy pinned in [Indicators and OSINT](19-02_iocs-and-osint.md) (Lesson 19.2). The YARA matching is real: it uses `python3-yara`, the Python binding for libyara, the library behind the `yara` command from [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4), so a short script can scan each file and print one line per file.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Turn a hunt's evidence into a Sigma rule, with positive and negative samples taken from the hunt and an exact, documented exception for approved activity.
- Backtest a rule on historical data and explain the alert volume it would produce.
- Write a YARA rule for the same behavior at a different layer, and say where each layer is blind.
- Map a technique to ATT&CK's detection strategy and mitigations, and record what's covered and what isn't.

## From hunt to detection

### The problem

[Hypothesis-driven hunting](19-03_threat-hunting.md) (Lesson 19.3)'s hunt left a lead on ws09 and a behavior worth watching for: PowerShell started by Task Scheduler. Jordan Lee (`jlee`) could save the hunt query and schedule it. Over the hunt week, that query matched 744 process events (it grouped them into five rows), almost all of them runs of Joe Doe's (`jdoe`) approved inventory task. An alert that fires 692 times a week on something approved won't be read for long.

### What changes

A hunt query is read once, by the person who wrote it, who knows its limits. A detection runs unattended and lands in a queue, where an analyst who has never seen the hunt must decide what each alert means. So the hunt's knowledge has to move into the rule and its tests:

- The positives and negatives come straight from the hunt: the known incident, the lead, and the legitimate look-alikes the hunt had to explain away.
- Approved activity is excluded by a **Detection exception**: a narrowly written exclusion in a detection rule for a specific, documented legitimate activity, with an owner, the change record that approved it, and a date to review it. Narrow means exact. An exception for "any task named InvSync" is an invitation to name a task InvSync.
- **Backtesting** is running a new or changed detection over historical data to see what it would have alerted on, before it's deployed. It's how you learn the alert volume while it's still cheap to fix.
- The rule carries its history: where it came from, its ATT&CK tags, its status. Sigma's `status` field runs from `experimental` (could lead to false positives or be noisy) through `test` (mostly stable, may need slight adjustments for the environment) to `stable` (may be used in production systems or dashboards). Two more values retire a rule: `deprecated` (replaced or covered by another rule, linked in its `related` field) and `unsupported` (can't be used in its current state, for example because it uses custom fields).

### Worked example: write and test the rule

The first block writes the samples. Positives: portal01's PortalSync run, ws09's command as it would appear once Sysmon is restored, and the approved InvSync command line on ws14, a host the change doesn't cover. Negatives: InvSync on lab-02, Joe's interactive PowerShell, and two other programs that Task Scheduler starts. Then it writes the first version of the rule, the hunt's process query in Sigma form, and tests it. Task Scheduler runs as a service inside `svchost.exe`, and that process's command line ends with `-s Schedule`, the service's name. That's why the rule matches the parent's command line rather than its image: many other services also run in `svchost.exe`.

**Linux**

```bash
# Make the detection folder and move into it (-p: no error if it already exists)
mkdir -p ~/m19lab/detect && cd ~/m19lab/detect
# Check that Lesson 15.4's rule tester exists (test -f), and say what to run if it doesn't
test -f ~/m15lab/rules/sigmatest.py || echo "Missing ~/m15lab/rules/sigmatest.py: run the worked example 'Running the tests' in Lesson 15.4 first."
# Copy the rule tester here
cp ~/m15lab/rules/sigmatest.py .
# Hash it, to compare with the hash shown below
sha256sum sigmatest.py
# Run the Python below: write the samples, positives.jsonl (must alert) and negatives.jsonl (must not)
python3 - <<'PY'
import json
SCHED = r'C:\Windows\System32\svchost.exe -k netsvcs -p -s Schedule'
PS = r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
def ev(host, image, cmd, parent_cmd=SCHED, parent=r'C:\Windows\System32\svchost.exe'):
    return {'EventID': 1, 'Computer': host, 'ParentImage': parent, 'ParentCommandLine': parent_cmd,
            'Image': image, 'CommandLine': cmd}
INV = r'powershell.exe -NoProfile -File \\files02\it$\inventory\collect.ps1'
pos = [ev('portal01', PS, r'powershell.exe -NoProfile -WindowStyle Hidden -File C:\ProgramData\PortalSync\sync.ps1'),
       ev('ws09', PS, 'powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand JABwAD0A'),
       ev('ws14', PS, INV)]
neg = [ev('lab-02', PS, INV),
       ev('lab-03', PS, r'powershell.exe -File .\collect.ps1 -Test', r'C:\Windows\explorer.exe', r'C:\Windows\explorer.exe'),
       ev('ws14', r'C:\Program Files\Browser\update.exe', 'update.exe /check'),
       ev('portal01', r'C:\Program Files\BackupAgent\agent.exe', 'agent.exe --daily')]
for name, rows in (('positives.jsonl', pos), ('negatives.jsonl', neg)):
    with open(name, 'w') as f:
        f.writelines(json.dumps(r) + '\n' for r in rows)
PY
# Write rule-v1.yml: the hunt's process query as a Sigma rule (PowerShell whose parent is Task Scheduler)
cat > rule-v1.yml <<'EOF'
title: PowerShell started by Task Scheduler
id: 6f1d2c3e-19a4-4b8e-9d55-2a7c0e1b4f19
status: experimental
description: Hunt H-2026-019 (Lesson 19.3). PowerShell launched by the Task Scheduler service, the behavior in RSX-2026-114 item R3.
author: jlee
date: 2026-11-10
tags:
  - attack.execution
  - attack.persistence
  - attack.t1053.005
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\powershell.exe'
    ParentCommandLine|endswith: '-s Schedule'
  condition: selection
falsepositives:
  - IT automation that runs PowerShell from scheduled tasks
level: medium
EOF
# Test version 1 against both sample sets
python3 sigmatest.py rule-v1.yml positives.jsonl negatives.jsonl
```
```text
a24ff27d193a28f8b5a2480d4fde559d0ffa05d3331f9f2dd4c73ac58a39de40  sigmatest.py
rule: PowerShell started by Task Scheduler
  PASS  positive svchost.exe  -> powershell.exe  powershell.exe -NoProfile -WindowStyle Hidden -F
  PASS  positive svchost.exe  -> powershell.exe  powershell.exe -NoProfile -WindowStyle Hidden -E
  PASS  positive svchost.exe  -> powershell.exe  powershell.exe -NoProfile -File \\files02\it$\in
  FAIL  negative svchost.exe  -> powershell.exe  powershell.exe -NoProfile -File \\files02\it$\in
  PASS  negative explorer.exe -> powershell.exe  powershell.exe -File .\collect.ps1 -Test
  PASS  negative svchost.exe  -> update.exe      update.exe /check
  PASS  negative svchost.exe  -> agent.exe       agent.exe --daily
1 failed
```

Version 1 catches all three positives, and it fires on the approved InvSync run. The next version adds an exception scoped to the change: the four lab laptops and the exact command line, both required. It also moves the status to `test` and puts the exception's owner and review date in the rule itself.

**Linux**

```bash
# Work in the detection folder
cd ~/m19lab/detect
# Write rule-v2.yml: version 2, with the exception for the approved InvSync change on its hosts only
cat > rule-v2.yml <<'EOF'
title: PowerShell started by Task Scheduler
id: 6f1d2c3e-19a4-4b8e-9d55-2a7c0e1b4f19
status: test
description: Hunt H-2026-019 (Lesson 19.3). PowerShell launched by the Task Scheduler service, the behavior in RSX-2026-114 item R3.
author: jlee
date: 2026-11-10
tags:
  - attack.execution
  - attack.persistence
  - attack.t1053.005
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\powershell.exe'
    ParentCommandLine|endswith: '-s Schedule'
  filter_chg_2026_311:
    Computer:
      - lab-01
      - lab-02
      - lab-03
      - lab-04
    CommandLine: 'powershell.exe -NoProfile -File \\files02\it$\inventory\collect.ps1'
  condition: selection and not filter_chg_2026_311
falsepositives:
  - Approved IT automation. Add each one as an exact filter naming its change record, owner and review date (CHG-2026-311, jdoe, review 2027-02-10).
level: medium
EOF
# Show what changed between the two versions
diff rule-v1.yml rule-v2.yml
# Test version 2 against both sample sets
python3 sigmatest.py rule-v2.yml positives.jsonl negatives.jsonl
```
```text
3c3
< status: experimental
---
> status: test
18c18,25
<   condition: selection
---
>   filter_chg_2026_311:
>     Computer:
>       - lab-01
>       - lab-02
>       - lab-03
>       - lab-04
>     CommandLine: 'powershell.exe -NoProfile -File \\files02\it$\inventory\collect.ps1'
>   condition: selection and not filter_chg_2026_311
20c27
<   - IT automation that runs PowerShell from scheduled tasks
---
>   - Approved IT automation. Add each one as an exact filter naming its change record, owner and review date (CHG-2026-311, jdoe, review 2027-02-10).
rule: PowerShell started by Task Scheduler
  PASS  positive svchost.exe  -> powershell.exe  powershell.exe -NoProfile -WindowStyle Hidden -F
  PASS  positive svchost.exe  -> powershell.exe  powershell.exe -NoProfile -WindowStyle Hidden -E
  PASS  positive svchost.exe  -> powershell.exe  powershell.exe -NoProfile -File \\files02\it$\in
  PASS  negative svchost.exe  -> powershell.exe  powershell.exe -NoProfile -File \\files02\it$\in
  PASS  negative explorer.exe -> powershell.exe  powershell.exe -File .\collect.ps1 -Test
  PASS  negative svchost.exe  -> update.exe      update.exe /check
  PASS  negative svchost.exe  -> agent.exe       agent.exe --daily
0 failed
```

All seven samples pass. The third positive is the important one: the same InvSync command line on ws14 still alerts, because the exception covers only the hosts the change approved. If the exception had matched on the command line alone, anyone who copied Joe's task to another host would be invisible.

One caution before this rule leaves the lab. `sigmatest.py` compares values as plain text, but the Sigma specification treats the backslash as an escape character: a backslash not followed by a wildcard can be written as `\` or `\\`, so a double backslash means one. The next block converts version 2 with the real sigma-cli from [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4), then makes a copy with every backslash on the `CommandLine` line doubled (the `sed` command), converts the copy, and tests it with the teaching evaluator. `2>/dev/null` hides sigma-cli's progress message, `Parsing Sigma rules`. These outputs came from sigma-cli 4.0.0 with pySigma 2.0.2 and the Splunk backend and Sysmon pipeline 3.0.0. On November 13, 2026, sigma-cli 4.0.1 with pySigma 2.1.0, the newest on PyPI, printed the same searches; a later release may word its messages differently.

**Linux**

```bash
# Work in the detection folder
cd ~/m19lab/detect
# Convert version 2 to a Splunk search with the real sigma-cli (-t backend, -p Sysmon pipeline, 2>/dev/null hides its progress message)
~/sigma-venv/bin/sigma convert -t splunk -p sysmon rule-v2.yml 2>/dev/null
# Copy the rule with every backslash on the CommandLine line doubled, the way the Sigma specification escapes it
sed '/CommandLine:/s/\\/\\\\/g' rule-v2.yml > rule-v2-backend.yml
# Show the changed CommandLine line
grep -h 'CommandLine:' rule-v2-backend.yml
# Convert the copy the same way
~/sigma-venv/bin/sigma convert -t splunk -p sysmon rule-v2-backend.yml 2>/dev/null
# Test the copy with the teaching evaluator and keep only its last line (the summary)
python3 sigmatest.py rule-v2-backend.yml positives.jsonl negatives.jsonl | tail -1
```
```text
EventID=1 Image="*\\powershell.exe" ParentCommandLine="*-s Schedule" NOT ((Computer IN ("lab-01", "lab-02", "lab-03", "lab-04")) CommandLine="powershell.exe -NoProfile -File \\files02\\it$\\inventory\\collect.ps1")
    CommandLine: 'powershell.exe -NoProfile -File \\\\files02\\it$\\inventory\\collect.ps1'
EventID=1 Image="*\\powershell.exe" ParentCommandLine="*-s Schedule" NOT ((Computer IN ("lab-01", "lab-02", "lab-03", "lab-04")) CommandLine="powershell.exe -NoProfile -File \\\\files02\\it$\\inventory\\collect.ps1")
1 failed
```

sigma-cli writes each single backslash as `\\` in Splunk's syntax, as `*\\powershell.exe` shows for the one backslash in `Image`. So the first search's exception means `\files02\it$\...` with one leading backslash. That never equals the logged `\\files02\...`, and the 692 approved runs would alert again. The doubled copy converts to `\\\\files02`, two backslashes, which matches. The teaching evaluator, `sigmatest.py`, compares text literally, which real Sigma backends don't, so it fails the doubled copy (`1 failed`). That's why this lesson keeps the teaching form, `rule-v2.yml`, for its tests. The file you'd deploy is `rule-v2-backend.yml`, the doubled form. Never deploy the teaching form of a rule whose values contain a backslash; the backtest below proves the difference in a real backend. Whenever an exception contains a backslash, especially a UNC path like this one, read the converted query before you deploy it.

### Worked example: backtest on the hunt week

The next block converts the hunt week's 2,309 process events into the evaluator's format, feeds them all in as "negatives", and counts the events each rule version would have alerted on. Every event is treated as one the rule should ignore, so each `FAIL` line is an event the rule would have alerted on. `/dev/null` is an empty file, standing in for "no positives". After the evaluator, `grep` keeps only the `FAIL` lines, and `awk` splits each line at `-> ` and keeps its second part from character 17 on (`substr`), which drops `powershell.exe` and its two spaces of padding and leaves the start of the command line. `sort | uniq -c` then counts identical lines. `wc -l < week.jsonl` counts lines, one per event.

**Linux**

```bash
# Work in the detection folder
cd ~/m19lab/detect
# Run the Python below: turn the hunt week's process events (../hunt/proc.csv) into week.jsonl, one event per line
python3 - <<'PY'
import csv, json
with open('week.jsonl', 'w') as f:
    for r in csv.DictReader(open('../hunt/proc.csv')):
        f.write(json.dumps({'EventID': 1, 'Computer': r['host'], 'ParentImage': r['parent'].split(' -k')[0],
                            'ParentCommandLine': r['parent'], 'Image': r['image'], 'CommandLine': r['command_line']}) + '\n')
PY
# Count the events (one per line)
wc -l < week.jsonl
# For each rule version:
for r in rule-v1.yml rule-v2.yml; do
  # Print a heading
  echo "$r would have alerted on:"
  # Feed the whole week in as negatives (/dev/null: no positives), keep the FAIL lines (alerts), cut each to the start of its command line, and count identical lines (sort, uniq -c)
  python3 sigmatest.py $r /dev/null week.jsonl | grep FAIL | awk -F'-> ' '{print substr($2, 17)}' | sort | uniq -c
done
```
```text
2309
rule-v1.yml would have alerted on:
    692 powershell.exe -NoProfile -File \\files02\it$\in
     52 powershell.exe -NoProfile -WindowStyle Hidden -F
rule-v2.yml would have alerted on:
     52 powershell.exe -NoProfile -WindowStyle Hidden -F
```

Version 1 would have raised 744 alerts in eight days: 692 for the approved task and 52 for PortalSync. Version 2 raises 52, and every one of them is the real incident on November 3 and 4. That's a precise rule, but it isn't a usable alert stream yet. It fires once per run, so a task that runs every 30 minutes produces 48 alerts a day. In the SIEM, the alert should be grouped by host and command line within a time window, which you built in [Searching and correlating events](../15_Detection_engineering/15-01_event-search.md) (Lesson 15.1), so an analyst sees one case per task.

The backtest has a blind spot you already know about: ws09 has no process events after November 5, so the rule couldn't have fired there. A backtest measures the rule against the data you have, and it inherits every visibility gap in that data.

### Worked example: the same backtest in a real backend

The teaching evaluator can't show what the backslash caution costs, because it reads both forms literally. A real backend can. The next block copies `sigmasql.py` from [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4), converts both forms of version 2 with sigma-cli's SQLite backend, and runs each against the samples and then the hunt week, counting alerts as before:

**Linux**

```bash
# Work in the detection folder
cd ~/m19lab/detect
# Check that Lesson 15.4's SQL tester exists, and say what to run if it doesn't
test -f ~/m15lab/rules/sigmasql.py || echo "Missing ~/m15lab/rules/sigmasql.py: run the worked example 'The same tests through the real converter' in Lesson 15.4 first."
# Copy the SQL tester here
cp ~/m15lab/rules/sigmasql.py .
# For both forms of version 2:
for r in rule-v2 rule-v2-backend; do
  # Convert the rule to an SQL query with sigma-cli's SQLite backend
  ~/sigma-venv/bin/sigma convert -t sqlite $r.yml > $r.sql 2>/dev/null
  # Run the query on the samples and print the summary line
  echo "$r.yml, samples: $(python3 sigmasql.py $r.sql positives.jsonl negatives.jsonl | tail -1)"
  # Print a heading
  echo "$r.yml, hunt week would have alerted on:"
  # Run the query on the whole week as negatives, keep the FAIL lines and count identical ones, as before
  python3 sigmasql.py $r.sql /dev/null week.jsonl | grep FAIL | awk -F'-> ' '{print substr($2, 17)}' | sort | uniq -c
done
```
```text
rule-v2.yml, samples: 1 failed
rule-v2.yml, hunt week would have alerted on:
    692 powershell.exe -NoProfile -File \\files02\it$\in
     52 powershell.exe -NoProfile -WindowStyle Hidden -F
rule-v2-backend.yml, samples: 0 failed
rule-v2-backend.yml, hunt week would have alerted on:
     52 powershell.exe -NoProfile -WindowStyle Hidden -F
```

**In a real backend the teaching form is the broken one.** `rule-v2.yml` fails a sample, the approved InvSync run on lab-02, and the backtest shows all 692 approved runs coming back. `rule-v2-backend.yml` passes every sample and alerts only on PortalSync's 52 runs, the same count the teaching evaluator gave for the teaching form. In the converted SQL (`cat rule-v2-backend.sql` shows it), the exception became `NOT COALESCE(..., 0)`: in SQL a comparison on a missing value gives NULL, which is neither true nor false, and `COALESCE` turns that NULL into false so `NOT` still works on events that lack a field. Run your rules through the backend you deploy to, or one built on the same library, before they ship.

The picture lines up this lesson's four test runs so far, each with the count it printed.

![Four test runs from this lesson, each with the count it printed. rule-v1, the hunt query as Sigma: one sample failed, the approved InvSync run on lab-02, and the backtest would have alerted 744 times, 692 for the approved task and 52 for PortalSync. rule-v2, with the exception scoped to lab-01 to lab-04 and the exact command line: no sample failed and 52 alerts, all PortalSync, in the teaching evaluator. In the real SQLite backend the teaching form fails a sample and lets all 692 approved runs alert again, while rule-v2-backend.yml, with the command's backslashes doubled, passes every sample and alerts 52 times. That doubled form is the one to deploy, and it still cannot see ws09 after November 5](assets/19-04-tests.svg)

### Worked example: the same behavior at another layer

Every scheduled task is defined by an XML file on the host, under `C:\Windows\System32\Tasks`. An endpoint collection tool such as Velociraptor can gather those files from every host. A YARA rule over the collected files sees a task whether or not Sysmon was running, which is exactly the gap on ws09. The block writes four lab task files in UTF-16, as Windows stores them, and scans them with a real YARA rule.

**Linux**

```bash
# Make the task folder and move into it
mkdir -p ~/m19lab/detect/tasks && cd ~/m19lab/detect/tasks
# Run the Python below: write four lab scheduled task XML files in UTF-16, as Windows stores them
python3 - <<'PY'
TEMPLATE = '''<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><TimeTrigger><Repetition><Interval>{interval}</Interval></Repetition><StartBoundary>2026-11-01T00:00:00</StartBoundary></TimeTrigger></Triggers>
  <Actions Context="Author"><Exec><Command>{command}</Command><Arguments>{args}</Arguments></Exec></Actions>
</Task>
'''
PS = 'powershell.exe'
tasks = {'PortalSync.xml': ('PT30M', PS, r'-NoProfile -WindowStyle Hidden -File C:\ProgramData\PortalSync\sync.ps1'),
         'VendorUpdaterSvc.xml': ('PT30M', PS, '-NoProfile -WindowStyle Hidden -EncodedCommand JABwAD0A'),
         'InvSync.xml': ('PT30M', PS, r'-NoProfile -File \\files02\it$\inventory\collect.ps1'),
         'BrowserUpdateCheck.xml': ('PT1H', r'C:\Program Files\Browser\update.exe', '/check')}
for name, (interval, command, args) in tasks.items():
    open(name, 'w', encoding='utf-16').write(TEMPLATE.format(interval=interval, command=command, args=args))
PY
# Work in the detection folder
cd ~/m19lab/detect
# Write r3_task.yar: a YARA rule for task XML that runs PowerShell every 30 minutes, hidden or encoded
cat > r3_task.yar <<'EOF'
rule northstar_r3_task_powershell_30min
{
    meta:
        description = "Task XML that runs PowerShell every 30 minutes, hidden or encoded (RSX-2026-114 R3)"
        source = "Northstar hunt H-2026-019"
    strings:
        $interval = "<Interval>PT30M</Interval>" wide ascii
        $ps = "powershell" nocase wide ascii
        $hidden = "-WindowStyle Hidden" nocase wide ascii
        $enc = "-EncodedCommand" nocase wide ascii
    condition:
        $interval and $ps and ($hidden or $enc)
}
EOF
# Write yarascan.py: scans every task file in a folder with the YARA rule through yara-python
cat > yarascan.py <<'PY'
"""Scan task XML files with a YARA rule through yara-python (real libyara)."""
import glob, sys
import yara
print('yara-python %s, libyara %s' % (yara.__version__, yara.YARA_VERSION))
rules = yara.compile(filepath='r3_task.yar')
for path in sorted(glob.glob(sys.argv[1] + '/*.xml')):
    hits = rules.match(path)
    strings = sorted({s.identifier for m in hits for s in m.strings})
    print('%-24s %s %s' % (path.split('/')[-1], 'MATCH' if hits else 'no match', ' '.join(strings)))
PY
# Scan the four task files
python3 yarascan.py tasks
# Show InvSync.xml's first 8 bytes in hex (-An no offsets, -tx1 one byte at a time, -N8 eight bytes)
od -An -tx1 -N8 tasks/InvSync.xml
```
```text
yara-python 4.5.0, libyara 4.5.0
BrowserUpdateCheck.xml   no match 
InvSync.xml              no match 
PortalSync.xml           MATCH $hidden $interval $ps
VendorUpdaterSvc.xml     MATCH $enc $hidden $interval $ps
 ff fe 3c 00 3f 00 78 00
```

The rule matched PortalSync and VendorUpdaterSvc, It didn't match the browser updater, or InvSync, which runs every 30 minutes but neither hides its window nor encodes its command. The last line shows why the strings carry `wide`: the file starts with the bytes `ff fe`, the UTF-16 little-endian byte order mark, and every character after it takes two bytes. Python's `encoding='utf-16'` writes that mark first, then each character as two bytes, low byte first. `od -An -tx1 -N8` prints the file's first 8 bytes as hex, without offsets, like the hex dumps in [How computers represent data](../02_How_computers_work/02-01_data-representation.md) (Lesson 2.1). In `yarascan.py`, `yara.compile` turns the rule file into a rule set, `rules.match(path)` scans one file and returns the list of rules that matched (empty if none), and the script prints the names of the strings each match found.

This rule is narrower than the Sigma rule, on purpose. It needs a hidden window or an encoded command as well as the 30-minute interval, because it's meant to pick suspicious task definitions out of hundreds of legitimate ones on a collected host. That makes it easier to evade, as the Try it shows. The two rules cover different layers and fail in different ways, which is the reason to have both. One pointer for later: VirusTotal, which maintains YARA, now also develops YARA-X, which it describes as a re-incarnation of YARA; [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4) explains what that means for the original.

### Check your understanding

1. A colleague wants the exception to match the host list alone. Explain why it needs both the host list and the exact command line.
2. Version 2 had zero failed samples and 52 alerts in the backtest, and a colleague wants it paging people. Explain whether it's ready and what's missing.
3. A colleague asks why the hunt produced a YARA rule as well as a Sigma rule. Explain the [Hypothesis-driven hunting](19-03_threat-hunting.md) (Lesson 19.3) coverage gap that only the YARA rule can reach.

## Detection and mitigation mapping

### The problem

Pat Walsh (`pwalsh`) doesn't read Sigma. She wants to know two things: if this happens again, will someone notice, and what stops it from happening in the first place?

### ATT&CK's defensive side

ATT&CK records defensive knowledge for each technique as well as attacker behavior. An **ATT&CK mitigation** is a security concept or class of technology that ATT&CK records as able to prevent a technique from being successfully executed, linked to the technique with a description of how it applies. A **Detection strategy** is ATT&CK's description of how to detect a technique, made up of platform-specific analytics that each name the log sources and events they need. Detection strategies and analytics arrived in ATT&CK v18 in October 2025, replacing the older free-text detections and the data sources list.

MITRE also maintains D3FEND, a knowledge graph of defensive countermeasures funded by the NSA's Cybersecurity Directorate, which can map countermeasures to attacker techniques. It's described here, not used.

### Worked example: map T1053.005 and record the gaps

The block reads T1053.005's detection strategy, its analytic's log sources and its mitigations from the pinned ATT&CK v20.0 file, then prints Northstar's own record for the technique. `attackmap.py` finds the live `attack-pattern` object whose ATT&CK ID matches (skipping revoked and deprecated ones), then follows the STIX relationship objects that point at it: `detects` relationships come from detection strategies, and `mitigates` relationships come from mitigations. A `lambda` is a one-line function without a name, used here for the two small helpers `ext` and `live`. Each mitigation line shows only the first sentence of ATT&CK's text, cut to 100 characters, so read the full text on the technique's page before you act on it.

**Linux**

```bash
# Work in the detection folder
cd ~/m19lab/detect
# Write attackmap.py: looks up a technique's detection strategy and mitigations in the pinned ATT&CK v20.0 file
cat > attackmap.py <<'PY'
"""Look up a technique's mitigations and detection strategy in ATT&CK v20.0 (pinned copy)."""
import json, sys
tid = sys.argv[1] if len(sys.argv) > 1 else 'T1053.005'
objs = json.load(open('../data/enterprise-attack.json'))['objects']
by = {o['id']: o for o in objs}
ext = lambda o: o['external_references'][0]['external_id']
live = lambda o: not o.get('revoked') and not o.get('x_mitre_deprecated')
t = [o for o in objs if o['type'] == 'attack-pattern' and live(o) and ext(o) == tid][0]
print('%s %s | tactics: %s' % (tid, t['name'], ', '.join(p['phase_name'] for p in t['kill_chain_phases'])))
rels = [r for r in objs if r['type'] == 'relationship' and r['target_ref'] == t['id'] and live(r)]
for r in rels:
    if r['relationship_type'] == 'detects':
        ds = by[r['source_ref']]
        print('Detection strategy %s: %s' % (ext(ds), ds['name']))
        for a in ds.get('x_mitre_analytic_refs', []):
            an = by[a]
            print('  analytic %s (%s) log sources:' % (ext(an), ', '.join(an['x_mitre_platforms'])))
            for ls in an['x_mitre_log_source_references']:
                print('    %s %s' % (ls['name'], ls['channel']))
print('Mitigations:')
for r in sorted((r for r in rels if r['relationship_type'] == 'mitigates'), key=lambda r: ext(by[r['source_ref']])):
    m = by[r['source_ref']]
    print('  %s %s: %s' % (ext(m), m['name'], r['description'].split('. ')[0][:100]))
PY
# Print the first 16 characters of the pinned ATT&CK file's hash
sha256sum ../data/enterprise-attack.json | cut -c1-16
# Look up T1053.005, the default technique
python3 attackmap.py
# Write northstar-t1053.json: Northstar's own record for the technique (detections, mitigations, data gaps)
cat > northstar-t1053.json <<'EOF'
{"technique": "T1053.005",
 "detections": [
  {"id": "NS-DET-019a", "what": "Sigma rule-v2, PowerShell started by Task Scheduler", "data": "Sysmon EventCode=1", "tested": "3 positive and 4 negative samples, backtest of November 2-9"},
  {"id": "NS-YARA-019", "what": "YARA r3_task.yar on collected task XML", "data": "task files collected from hosts", "tested": "4 lab task files"}],
 "mitigations": {
  "M1018": {"status": "partial", "owner": "jdoe", "note": "the intruder's account could create tasks; limit task creation to the admin tier"},
  "M1026": {"status": "in place", "owner": "jdoe", "note": "scheduling priority right limited to Administrators by GPO, checked 2026-11-09"},
  "M1028": {"status": "not started", "owner": "jdoe", "note": "SubmitControl change needs a test ring first"},
  "M1047": {"status": "not started", "owner": "jlee", "note": "review task permissions for weaknesses; not the same as event auditing"}},
 "data_gaps": ["db01: EventCode=4698 not audited", "ws09: no Sysmon since 2026-11-05"]}
EOF
# Print Northstar's record one line per detection, mitigation and data gap
python3 -c "
import json; c = json.load(open('northstar-t1053.json'))
for d in c['detections']: print('detection', d['id'], '|', d['data'], '|', d['tested'])
for k, v in sorted(c['mitigations'].items()): print('mitigation', k, v['status'].upper(), '|', v['owner'], '|', v['note'])
for g in c['data_gaps']: print('data gap', g)"
```
```text
2339a3c36353d5ee
T1053.005 Scheduled Task | tactics: execution, persistence, privilege-escalation
Detection strategy DET0441: Detection of Suspicious Scheduled Task Creation and Execution on Windows
  analytic AN1221 (Windows) log sources:
    WinEventLog:Security EventCode=4698
    WinEventLog:Security EventCode=4702
    WinEventLog:Sysmon EventCode=1
    WinEventLog:Sysmon EventCode=11
    WinEventLog:Sysmon EventCode=13, 14
Mitigations:
  M1018 User Account Management: Limit privileges of user accounts and remediate Privilege Escalation vectors so only authorized admi
  M1026 Privileged Account Management: Configure the Increase Scheduling Priority option to only allow the Administrators group the rights 
  M1028 Operating System Configuration: Configure settings for scheduled tasks to force tasks to run under the context of the authenticated 
  M1047 Audit: Toolkits like the PowerSploit framework contain PowerUp modules that can be used to explore systems 
detection NS-DET-019a | Sysmon EventCode=1 | 3 positive and 4 negative samples, backtest of November 2-9
detection NS-YARA-019 | task files collected from hosts | 4 lab task files
mitigation M1018 PARTIAL | jdoe | the intruder's account could create tasks; limit task creation to the admin tier
mitigation M1026 IN PLACE | jdoe | scheduling priority right limited to Administrators by GPO, checked 2026-11-09
mitigation M1028 NOT STARTED | jdoe | SubmitControl change needs a test ring first
mitigation M1047 NOT STARTED | jlee | review task permissions for weaknesses; not the same as event auditing
data gap db01: EventCode=4698 not audited
data gap ws09: no Sysmon since 2026-11-05
```

Start with the analytic's log sources, because they're a checklist for the hunt's gaps. AN1221 uses Security events 4698 (task created) and 4702 (task updated), and Sysmon events 1 (process creation), 11 (file creation) and 13 and 14 (registry changes). Northstar's tested rule uses only Sysmon event 1. db01 doesn't audit 4698 at all. Nobody has checked whether Northstar's Sysmon configuration records file and registry changes for scheduled tasks. Each of those is a candidate for the next detection, and each is cheaper than waiting for the next hunt.

Then the mitigations, and one trap. M1047 is named "Audit", but its text here is about reviewing scheduled-task permissions for weaknesses that tools like PowerUp look for, not about turning on event auditing. Northstar's record says so explicitly, because "Audit: done, we enabled 4698" would be a confident wrong answer. M1026 is in place, M1018 is partial (in the incident, the intruder's account `svc-backup2` could create tasks), and M1028, making tasks run under the authenticated account instead of SYSTEM, needs testing in a deployment ring before it goes out.

That record is Northstar's detection coverage for T1053.005, in the sense of [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5), with something added: the gaps are listed beside the detections. Pat's answer is now honest in both directions. A repeat of PortalSync on a host with Sysmon would raise an alert within one run. A task on ws09 today would not, and three of four mitigations still have work to do.

### Check your understanding

4. Your teammate's mitigation tracker shows M1047 complete, with a note that only db01 lacks 4698 auditing. Explain why you'd reopen it.
5. A manager only wants a count of detections per analytic. Explain why the analytic's log sources should be listed beside them.

## Common mistakes

**Scheduling the hunt query as an alert.** A hunt query is tuned for one reader. Test it with samples and backtest it before it reaches a queue.

**Writing broad exceptions.** Excluding by task name or a single field lets an attacker hide behind the approved activity. Scope each exception to the change: hosts, exact values, owner, review date.

**Trusting a backtest on data with gaps.** A rule can't fire on events that were never collected. Report the backtest's coverage with its results.

**One rule per technique and done.** Process events, task files and registry changes fail in different ways. Use the detection strategy's log sources to pick the next layer.

**Reading ATT&CK mitigation names without their text.** "Audit" for T1053.005 means permission review, not logging. Read the relationship description before marking anything done.

## Try it

This exercise takes about 25 minutes. Work in `~/m19lab/detect`. It reuses files from the worked examples: `sigmatest.py` and `rule-v2.yml` (Part 1), `tasks/`, `r3_task.yar` and `yarascan.py` (Part 2), and `attackmap.py` with `~/m19lab/data/enterprise-attack.json` (Part 3). If any is missing, rerun the worked examples' blocks in order; "Before you start" says how to recreate the files from earlier lessons. Every part is safe to repeat.

**Part 1: Does the exception hide a changed script?**

Purpose: check that the exception covers only the approved command, so a change to Joe's task on an approved host still alerts.

Do: someone changes InvSync on lab-02 to run `collect2.ps1`. The block writes that one event to `changed.jsonl`, replacing any earlier copy, and tests it against version 2 as a positive, an event the rule must alert on.

**Linux**

```bash
# Work in the detection folder
cd ~/m19lab/detect
# Write one event to changed.jsonl, replacing any earlier copy: InvSync on lab-02 now running collect2.ps1
echo '{"EventID": 1, "Computer": "lab-02", "ParentImage": "C:\\Windows\\System32\\svchost.exe", "ParentCommandLine": "C:\\Windows\\System32\\svchost.exe -k netsvcs -p -s Schedule", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -NoProfile -File \\\\files02\\it$\\inventory\\collect2.ps1"}' > changed.jsonl
# Test that event against version 2 as a positive, an event the rule must alert on
python3 sigmatest.py rule-v2.yml changed.jsonl /dev/null
```
```text
rule: PowerShell started by Task Scheduler
  PASS  positive svchost.exe  -> powershell.exe  powershell.exe -NoProfile -File \\files02\it$\in
0 failed
```

Expected: one `PASS  positive` line and `0 failed`. The rule alerts on the changed command.

If it differs: a `FAIL` means your `rule-v2.yml` isn't the version 2 file, so rerun the second block of "Write and test the rule". A `No such file or directory` error means `sigmatest.py` or `rule-v2.yml` is missing: rerun the first two blocks of that worked example.

**Part 2: Evade the YARA rule**

Purpose: see how cheaply an attacker can step around a string rule, and what still catches the task.

Do: an attacker edits VendorUpdaterSvc to use shorter spellings of its PowerShell options, which PowerShell accepts. The block copies the four task files to `tasks-v2`, replaces the long options in the copy of VendorUpdaterSvc with `-w h -e`, and scans the copies. The `assert` stops the block if the text to replace isn't there exactly once. The originals in `tasks/` are untouched.

**Linux**

```bash
# Work in the detection folder
cd ~/m19lab/detect
# Copy the four task files to tasks-v2, leaving the originals untouched
mkdir -p tasks-v2 && cp tasks/*.xml tasks-v2/
# Run the Python below: in the copy of VendorUpdaterSvc, replace the long PowerShell options with -w h -e (assert: stop unless the text is there once)
python3 - <<'PY'
p = 'tasks-v2/VendorUpdaterSvc.xml'
t = open(p, encoding='utf-16').read()
assert t.count('-WindowStyle Hidden -EncodedCommand JABwAD0A') == 1
open(p, 'w', encoding='utf-16').write(t.replace('-WindowStyle Hidden -EncodedCommand JABwAD0A', '-w h -e JABwAD0A'))
PY
# Scan the copies
python3 yarascan.py tasks-v2
```
```text
yara-python 4.5.0, libyara 4.5.0
BrowserUpdateCheck.xml   no match 
InvSync.xml              no match 
PortalSync.xml           MATCH $hidden $interval $ps
VendorUpdaterSvc.xml     no match 
```

Expected: PortalSync still matches, and VendorUpdaterSvc shows `no match`.

If it differs: a `ModuleNotFoundError` for `yara` means `python3-yara` isn't installed: read the captured output above. An `AssertionError` or a missing-file error means `tasks/` is missing or was changed: rerun the YARA worked example. Running the block twice is safe, because `cp` restores the original files before the edit.

**Part 3: Map a second technique**

Purpose: use ATT&CK's log source lists to find the next telemetry gap.

Do: ATT&CK lists PowerShell itself as T1059.001. Map it the same way, then compare its log sources with T1053.005's from the worked example.

**Linux**

```bash
# Work in the detection folder
cd ~/m19lab/detect
# Look up T1059.001 (PowerShell) instead
python3 attackmap.py T1059.001
```
```text
T1059.001 PowerShell | tactics: execution
Detection strategy DET0455: Abuse of PowerShell for Arbitrary Execution
  analytic AN1252 (Windows) log sources:
    WinEventLog:Sysmon EventCode=1
    WinEventLog:PowerShell EventCode=4103, 4104, 4105, 4106
    WinEventLog:PowerShell EventCode=400, 403
    WinEventLog:Sysmon EventCode=7
Mitigations:
  M1026 Privileged Account Management: When PowerShell is necessary, consider restricting PowerShell execution policy to administrators
  M1038 Execution Prevention: Use application control where appropriate
  M1042 Disable or Remove Feature or Program: It may be possible to remove PowerShell from systems when not needed, but a review should be perform
  M1045 Code Signing: Set PowerShell execution policy to execute only signed scripts.
  M1049 Antivirus/Antimalware: Anti-virus can be used to automatically quarantine suspicious files
```

Expected: detection strategy DET0455 with analytic AN1252, and five mitigations. Only Sysmon event 1 appears in both techniques' log source lists.

If it differs: a `FileNotFoundError` means the ATT&CK file is missing: recreate it as "Before you start" says, or read the captured output. An `IndexError` means no live technique has that ID, so check the spelling. With a newer ATT&CK download than the pinned copy (hash prefix `2339a3c36353d5ee`), IDs and text may differ.

**Part 4: Write the exception record**

Purpose: write the record a manager or the next analyst reads before trusting the exception in version 2. This is the analyst's writing, not a tool run.

Do: the block writes a skeleton record only if the file doesn't exist yet, so it never overwrites your work, then lists the lines still marked TODO. Open the file in a text editor, for example `nano exception-CHG-2026-311.txt` (Ctrl+O saves, Ctrl+X exits), and replace each TODO using only facts from this lesson: the change record, the owner, the hosts, the parent process, the exact command line, the review date, and at least two things the exception does not cover. Rerun the block until it prints `no TODO left`.

**Linux**

```bash
# Work in the detection folder
cd ~/m19lab/detect
# Write the skeleton exception record only if the file doesn't exist yet, so your work is never overwritten
test -f exception-CHG-2026-311.txt || cat > exception-CHG-2026-311.txt <<'EOF'
Detection: NS-DET-019a, filter filter_chg_2026_311
Change record: TODO
Owner: TODO
Hosts covered: TODO
Parent process: TODO
Exact command line: TODO
Review date: TODO
Does not cover: TODO
EOF
# List the lines still marked TODO with their line numbers (-n), or say none are left
grep -n TODO exception-CHG-2026-311.txt || echo "no TODO left"
```
```text
2:Change record: TODO
3:Owner: TODO
4:Hosts covered: TODO
5:Parent process: TODO
6:Exact command line: TODO
7:Review date: TODO
8:Does not cover: TODO
```

Expected: on the first run, seven numbered lines that end in TODO. After your edits, `no TODO left`.

If it differs: if the block shows old text, the file already exists from an earlier run. To start again, run `rm exception-CHG-2026-311.txt` and rerun the block. Compare your record with the model under "Check your answers".

## Summary

- A hunt query becomes a detection when its positives and negatives come from the hunt, its exceptions are exact and documented, and it has been backtested.
- A detection exception names the approved activity precisely, with its change record, owner and review date. Broad exceptions become hiding places.
- Backtesting shows alert volume before deployment, and it inherits every visibility gap in the data it runs on.
- The same behavior can be detected at several layers. Process events and task files fail differently, so each covers some of the other's blind spots.
- ATT&CK's detection strategies list the log sources each analytic needs, which makes them a checklist for telemetry gaps.
- Read each ATT&CK mitigation's description, record its status with an owner, and keep gaps beside detections in the coverage record.

### Key terms

- **Detection exception:** A narrowly written exclusion in a detection rule for a specific, documented legitimate activity, with an owner, the change record that approved it, and a review date.
- **Backtesting:** Running a new or changed detection over historical data to see what it would have alerted on before it's deployed.
- **ATT&CK mitigation:** A security concept or class of technology that ATT&CK records as able to prevent a technique from being successfully executed.
- **Detection strategy:** ATT&CK's description of how to detect a technique, made of platform-specific analytics that each name the log sources and events they need.

## Check your answers

1. **So the approval can't be borrowed.** The change approved one command on four laptops. Matching on the command alone would hide the same command anywhere; matching on the hosts alone would hide anything on those laptops. Requiring both keeps the exception the size of the approval.
2. **Not yet.** It's accurate on samples and history, but it would fire once per run, about 48 times a day for one task. It needs grouping by host and command line in a time window, a triage note for analysts, and a status of `stable` only after it has run cleanly for a while.
3. **ws09's missing Sysmon.** The task's XML file exists on the host whether or not Sysmon is running. Collected and scanned, it shows the task the process rule can't see.
4. **M1047 isn't about event logging.** For T1053.005, ATT&CK's M1047 text is about reviewing task permissions for weaknesses. 4698 auditing is a detection data source, valuable but a different thing. The mitigation is still not started.
5. **Counting hides what's missing.** Two detections sound like coverage. The log source list shows that Northstar uses one of the six events the analytic names and has a host that doesn't collect another, which tells you exactly where to work next.

**Try it answers.**

1. The real run printed `PASS  positive svchost.exe  -> powershell.exe  powershell.exe -NoProfile -File \\files02\it$\in` and `0 failed`. **The changed script alerts.** The exception matches only the exact approved command line, so a different script on the same host, with the same task, is treated like any other scheduled PowerShell.
2. The real run printed `VendorUpdaterSvc.xml     no match` while PortalSync still matched. **String rules are easy to evade.** The task still runs PowerShell every 30 minutes; only the spelling of its options changed. Option spellings are host artifacts, in the middle of the Pyramid of Pain: changing them costs the attacker one edit. That's why the Sigma rule keys on the behavior and the YARA rule is a triage aid.
3. The real run printed `Detection strategy DET0455: Abuse of PowerShell for Arbitrary Execution`, with PowerShell log events 4103 to 4106 and 400 and 403 beside Sysmon events 1 and 7. **PowerShell's own logs matter more for T1059.001.** Script block logging (event 4104, [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5)) records the text of the code PowerShell runs, which would have shown what VendorUpdaterSvc's encoded command did. Northstar's tested rule uses none of those events, so that's the next gap to check.
4. A model record: change record CHG-2026-311; owner `jdoe`; hosts lab-01, lab-02, lab-03 and lab-04 only; parent process the Task Scheduler service (`svchost.exe -k netsvcs -p -s Schedule`); exact command line `powershell.exe -NoProfile -File \\files02\it$\inventory\collect.ps1`, deployed in the doubled form of `rule-v2-backend.yml`; review date 2027-02-10. **Say what it doesn't cover.** The same command on any other host still alerts (ws14 in the samples), any other script or argument still alerts (`collect2.ps1` in Part 1), and the exception depends on Sysmon event 1 from those laptops, so it says nothing about hosts without Sysmon.

## Sources and further reading

Sources and facts checked as of November 6, 2026.

- Mandiant (FireEye), [Unauthorized Access of FireEye Red Team Tools](https://cloud.google.com/blog/topics/threat-intelligence/unauthorized-access-of-fireeye-red-team-tools) (December 8, 2020): the theft, hundreds of countermeasures in OpenIOC, YARA, Snort and ClamAV, the CVE list, and no zero-day exploits in the tools.
- Mandiant, [red_team_tool_countermeasures](https://github.com/mandiant/red_team_tool_countermeasures) (archived May 8, 2025): production rules expected to need minimal tuning, and supplemental rules that need environment-specific tuning and are often used for hunting.
- SigmaHQ, [Sigma rules specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md) and [tags specification](https://github.com/SigmaHQ/sigma-specification/blob/main/Tags_specification.md) (accessed November 6, 2026): status values, `falsepositives`, levels, and the `attack.` tag namespace. Rechecked November 8, 2026 (version 2.1.0, August 2, 2025): a plain backslash not followed by a wildcard can be written as `\` or `\\`.
- SigmaHQ, [sigma-cli](https://github.com/SigmaHQ/sigma-cli): `sigma convert -t splunk -p sysmon`. The conversions in this lesson came from sigma-cli 4.0.0 with the Splunk backend and the Sysmon pipeline 3.0.0.
- SigmaHQ, [pySigma-backend-sqlite](https://github.com/SigmaHQ/pySigma-backend-sqlite): converts Sigma rules into SQLite queries. The real-backend backtest ran version 2.1.1 with sigma-cli 4.0.1 and pySigma 2.1.0 on November 14, 2026.
- SQLite, [Core Functions: coalesce()](https://www.sqlite.org/lang_corefunc.html#coalesce): returns its first argument that isn't NULL.
- YARA documentation, [Writing YARA rules](https://yara.readthedocs.io/en/stable/writingrules.html) (YARA 4.4.0 documentation): the `wide`, `ascii` and `nocase` modifiers.
- MITRE ATT&CK, [Mitigations](https://attack.mitre.org/mitigations/enterprise/) (definition of mitigations) and [Updates, October 2025](https://attack.mitre.org/resources/updates/updates-october-2025/) (v18: detection strategies and analytics replace detections, and data sources are deprecated). Technique, detection strategy, analytic and mitigation data from the ATT&CK v20.0 STIX bundle pinned in [Indicators and OSINT](19-02_iocs-and-osint.md) (Lesson 19.2).
- MITRE, [D3FEND, About](https://d3fend.mitre.org/about/) (accessed November 6, 2026): a knowledge graph of countermeasures, funded by the NSA Cybersecurity Directorate, that can map countermeasures to attacker techniques.
- MITRE ATT&CK, [Scheduled Task/Job: Scheduled Task, T1053.005](https://attack.mitre.org/techniques/T1053/005/): detection strategy DET0441, analytic AN1221, and the full text of mitigations M1018, M1026, M1028 and M1047.
- David Bianco, [The Pyramid of Pain](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html) (2013): the six levels, with network and host artifacts in the middle.
- VirusTotal, [YARA-X](https://virustotal.github.io/yara-x/): YARA-X described as a re-incarnation of YARA.

---

Previous: [Hypothesis-driven hunting](19-03_threat-hunting.md) (Lesson 19.3)

[Module 19 overview](00_Module_overview.md)

Next: [Mission 19](99_Mission.md)

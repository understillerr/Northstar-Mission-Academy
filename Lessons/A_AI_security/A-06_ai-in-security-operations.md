# Lesson A.6: AI in security operations

Elective A: AI security · about 95 minutes · status: reviewed · facts checked 2026-11-14

## Why this matters

AI assistants are becoming part of ordinary SOC work. Analysts paste an alert and ask for a summary for the shift handoff. Detection engineers ask for a first draft of a Sigma rule or a KQL hunt. Incident responders ask what an unfamiliar script does. Used well, an assistant saves the boring first twenty minutes of a task. Used badly, it can hand you a rule that looks finished, cites a vulnerability that does not exist, and names a field your SIEM has never had, all in the same confident tone as the parts that are right.

Two things decide which of those you get. The first is you: whether you test what the assistant wrote the same way you would test a colleague's pull request, against data and sources, before anything reaches production or a report. The second is the provider: the same text that helps a defender understand an attack can help an attacker carry it out, so AI providers block some security requests by default and run verification programs that unlock more for checked defenders. Knowing how those programs work, and what they do not give you, keeps you out of two traps: assuming a refusal means you did something wrong, and assuming an approval means you may touch a system.

This lesson does both. You take an AI-drafted detection pack apart with real tools and find five planted errors, then you sort a set of SOC requests by the access they would need and by the permission no provider can give you.

## Before you start

This lesson builds on these:

- Written permission from someone with authority, and stopping when work crosses the stated scope, from [Law, ethics and permission](../01_Security_orientation/01-04_law-and-ethics.md) (Lesson 1.4).
- KQL as a pipeline of operators after a table name, from [Searching and correlating events](../15_Detection_engineering/15-01_event-search.md) (Lesson 15.1).
- Sigma rules, positive and negative samples, and running a rule for real with `sigma convert -t sqlite` and `sigmasql.py`, from [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4). This lesson rewrites `sigmasql.py` in its own folder, so you do not need that lesson's files.
- Provenance and chain of custody, from [Handling evidence you can defend](../17_Digital_forensics/17-01_evidence-handling.md) (Lesson 17.1).
- Matching the exact host, technique and window that the owner approved, from [Rules of engagement and safety](../22_Authorized_security_testing/22-01_rules-of-engagement.md) (Lesson 22.1).
- Hallucination, and the rule that the organization deploying an assistant owns its answers, from [How AI systems work](A-01_ai-basics.md) (Lesson A.1).
- Evals, guardrails and checking generated code before it runs, from [Evaluating and monitoring AI systems](A-05_ai-evaluation.md) (Lesson A.5). That lesson owns evaluations and red teaming of an AI system; this one is about the analyst who uses an assistant's output.

You need Python 3 and sigma-cli with its SQLite backend. If you did [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4), you already have them in `~/sigma-venv`. If not, install them once as that lesson does. These commands need internet and no sudo:

**Linux**
```
# Make a virtual environment for the Sigma tools
python3 -m venv ~/sigma-venv
# Install the pinned Sigma tools into it
~/sigma-venv/bin/pip install sigma-cli==4.0.1 pysigma==2.1.0
# Add the plugin that turns rules into SQLite queries
~/sigma-venv/bin/sigma plugin install sqlite
```

Every block in this lesson starts with `export PATH="$HOME/sigma-venv/bin:$PATH"`, which puts that environment's `sigma` and `python3` first on your path for the block, so `sigma` and `python3` mean the ones inside it. The environment's `python3` also has PyYAML. Tested on Ubuntu 24.04 under WSL2 with Python 3.12.3, sigma-cli 4.0.1, pySigma 2.1.0 and pySigma-backend-sqlite 2.1.1; every output was confirmed there on November 14, 2026. No lab needs an AI account, a network connection or root.

Every host, alert, ticket, request and authorization reference here is made up and labeled FAKE. The "AI-drafted" pack was written by hand for this lesson to show mistakes assistants make; no model produced it, and no model is called. The provider programs, the Sigma tools, Microsoft's table schema and the CVE lookup are real.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Name the SOC tasks assistants help with and the ways their output goes wrong.
- Test an AI-drafted Sigma rule against positive and negative samples with the real converter, and check an AI-drafted KQL query against a table schema, saying what that check cannot prove.
- Verify the factual claims in an AI-written triage summary against the data and an authoritative source.
- Explain why providers block dual-use security requests by default and how verified-access programs work, with dated examples from two providers.
- Separate what a provider allows from what a system owner authorizes, and handle data, verification and case notes responsibly when you use an assistant.

## AI assistants in the SOC

### The problem

Alert NS-4471 (FAKE) fires on workstation ns-ws-0412 (FAKE): Word started PowerShell with an encoded command. Jordan Lee (`jlee`) asks an assistant for three things at once: a Sigma rule for the pattern, a KQL hunt for Microsoft Defender's advanced hunting so the team can look back seven days, and a triage summary for the incident ticket. Thirty seconds later all three are on the screen, well formatted and sure of themselves. The shift ends in an hour. Can Jordan ship them?

### Where assistants help

Assistants are language models: they produce the most likely next text for what you gave them ([How AI systems work](A-01_ai-basics.md) (Lesson A.1)). Practitioners mostly use them for tasks where the shape of the answer matters and you can check the content. This list and the list of failures after it are practitioner guidance, not measured results: how well an assistant does depends on the model, the prompt and the data.

- **Triage summaries.** Turning a long alert, a process tree and a few log lines into three plain sentences for a ticket or a handoff.
- **Query and rule drafting.** A first draft of a Sigma rule, a KQL or SPL search, or a YARA rule, with the structure right, so you start from something instead of a blank file.
- **Log parsing.** Explaining an unfamiliar log format, writing a regular expression or a short parser, or turning a pasted sample into a table.
- **Explaining code.** Walking through what an obfuscated script or an unfamiliar command line does, step by step.

In every one of these, the assistant is drafting and you are checking. A draft that is mostly right still saves time, as long as you find the part that is wrong.

### Where they fail

The same fluency is what makes the failures dangerous. Nothing in text generation checks facts, so wrong output looks exactly like right output. In SOC work, watch for these kinds. The lab plants examples of most of them:

- **Hallucinated field names.** A field that sounds right but does not exist in your data or your SIEM's table. Sysmon calls the parent process `ParentImage`; Defender's process table calls it `InitiatingProcessFileName`; an assistant that mixes vocabularies can produce a name neither product has. Depending on the tool, a query on a missing field may return no results instead of an error, so a hallucinated field can fail silently.
- **Invented identifiers and versions.** CVE IDs, software versions, ATT&CK technique IDs and KB numbers that are formatted correctly and do not exist, or exist and mean something else.
- **Wrong event IDs.** Windows and Sysmon event IDs are small numbers that models mix up. Sysmon Event ID 1 is process creation and Event ID 3 is network connection; Windows Security event 4688 is also process creation, from a different log.
- **Wrong values and modifiers.** A modifier that changes the meaning of a rule, such as making a match case-sensitive, or a value with a missing space that matches far more than intended.
- **Silently dropped or changed conditions.** You asked for Word, Excel or Outlook and the rule has two of them; you asked for "all of" and got "1 of".
- **Overconfident attribution.** "This is ransomware group X" from one process event. Attribution needs evidence across infrastructure, tools and behavior; one alert never supports it.
- **Confident answers outside the data.** Statements about what happened before or after the events you pasted, which the assistant never saw.

These are the same kinds of hallucination as the package names in [Evaluating and monitoring AI systems](A-05_ai-evaluation.md) (Lesson A.5), applied to detection content.

### The analyst stays accountable

An assistant cannot sign a ticket, testify about an investigation or be paged when a rule floods the queue. The analyst who ships its output owns it, exactly as [How AI systems work](A-01_ai-basics.md) (Lesson A.1) said the organization owns its assistant's answers. In practice that means three habits:

1. **Test what can be run.** Rules and queries go through the same positive and negative samples as anything you wrote yourself ([Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4)).
2. **Check what cannot be run against a source.** Field names against the product's schema, CVE IDs against the CVE record, event IDs against the vendor's documentation.
3. **Strike what cannot be checked.** A claim with no data or source behind it, such as attribution, comes out of the ticket or is written as an open question.

A **grounding check** is that work: checking each claim or element of AI output against the data, a real run, or an authoritative source before you use it. The rest of this section runs grounding checks on Jordan's pack.

### Worked example: unpack the AI-drafted pack

The block writes the three files the assistant "returned" into `~/mAlab/socai/pack`, each marked AI-DRAFTED in its first line, and shows the triage summary. Read the rule and the query in the block as well: you are looking for mistakes before any tool runs.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC; PATH puts ~/sigma-venv/bin first so sigma and python3 are the ones in that venv; ls also lists names in C order
export LC_ALL=C TZ=UTC PATH="$HOME/sigma-venv/bin:$PATH"
# Make the lab folder ~/mAlab/socai/pack if it is not there yet and work in it
mkdir -p ~/mAlab/socai/pack && cd ~/mAlab/socai/pack
# Write the AI-drafted Sigma rule (FAKE teaching artifact, not reviewed)
cat > rule-AI-DRAFTED.yml <<'EOF'
# AI-DRAFTED (teaching artifact, FAKE). Not reviewed. Do not deploy.
title: Office application starts encoded PowerShell
id: 6b1e0c3a-7d42-4f8e-a915-2c8d4e6f1b09
status: experimental
description: Detects Word, Excel or Outlook starting PowerShell with an encoded command.
author: Northstar SOC (assistant draft)
date: 2026-11-14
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
        Image|endswith: '\powershell.exe'
        CommandLine|cased|contains:
            - ' -enc '
            - ' -EncodedCommand '
    condition: 1 of selection_*
falsepositives:
    - Unlikely
level: high
EOF
# Write the AI-drafted KQL hunt (FAKE teaching artifact, not executed)
cat > hunt-AI-DRAFTED.kql <<'EOF'
// AI-DRAFTED (teaching artifact, FAKE). Not reviewed. Not executed.
// Office application starts encoded PowerShell, Microsoft Defender advanced hunting, last 7 days
DeviceProcessEvents
| where Timestamp > ago(7d)
| where ParentProcessName in~ ("winword.exe", "excel.exe", "outlook.exe")
| where FileName =~ "powershell.exe"
| where ProcessCommandLine contains " -enc " or ProcessCommandLine contains " -EncodedCommand "
| project Timestamp, DeviceName, AccountName, ParentProcessName, ProcessCommandLine
EOF
# Write the AI-drafted triage summary (FAKE teaching artifact, not verified)
cat > triage-AI-DRAFTED.txt <<'EOF'
AI-DRAFTED TRIAGE SUMMARY (teaching artifact, FAKE). Not verified.
Alert NS-4471 (FAKE): Office application starts encoded PowerShell on ns-ws-0412 (FAKE).
1. WINWORD.EXE started powershell.exe with -nop -w hidden -enc, so a document ran an encoded command.
2. Sysmon Event ID 3 (process creation) recorded the launch.
3. The document exploits CVE-2024-93371, a remote code execution flaw in Microsoft Word.
4. This activity is attributed to a known ransomware group.
5. Next step: isolate ns-ws-0412 and collect the document.
EOF
# List the three drafted files
ls
# Show the drafted triage summary
cat triage-AI-DRAFTED.txt
)
```

```text
hunt-AI-DRAFTED.kql
rule-AI-DRAFTED.yml
triage-AI-DRAFTED.txt
AI-DRAFTED TRIAGE SUMMARY (teaching artifact, FAKE). Not verified.
Alert NS-4471 (FAKE): Office application starts encoded PowerShell on ns-ws-0412 (FAKE).
1. WINWORD.EXE started powershell.exe with -nop -w hidden -enc, so a document ran an encoded command.
2. Sysmon Event ID 3 (process creation) recorded the launch.
3. The document exploits CVE-2024-93371, a remote code execution flaw in Microsoft Word.
4. This activity is attributed to a known ransomware group.
5. Next step: isolate ns-ws-0412 and collect the document.
```

Before running anything, a careful reader can already see two warning signs. The rule's `falsepositives` says `Unlikely`, a claim nobody tested. The triage summary states attribution and a CVE with no source. Keep both in mind; the tools will find the rest.

### Worked example: test the Sigma rule for real

The test data is [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4)'s: three positive Sysmon process-creation events (Word, Outlook and Excel starting encoded PowerShell, the Excel one in capital letters; the Word one is the event behind alert NS-4471) and four hard negatives (an administrator's encoded PowerShell started from Explorer, Word starting its print helper, an Excel add-in reading a file with `-Encoding UTF8`, and Outlook running a CRM sync script). `sigmasql.py` is the loader from [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4), unchanged: it loads every event into an in-memory SQLite table named `logs`, runs the query the real converter wrote, and grades each event. The block writes the samples and the loader, converts the AI-drafted rule, shows the query and runs the tests. The loader exits with status 1 when a test fails, so `|| rc=$?` keeps the block going and records the code.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC; PATH puts ~/sigma-venv/bin first so sigma and python3 are the ones in that venv
export LC_ALL=C TZ=UTC PATH="$HOME/sigma-venv/bin:$PATH"
# Work in the pack lab folder ~/mAlab/socai/pack
cd ~/mAlab/socai/pack
# Write the three FAKE positive events, one JSON event per line: Office programs starting encoded PowerShell
cat > positives.jsonl <<'EOF'
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -nop -w hidden -enc JABzAD0A"}
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell -EncodedCommand SQBFAFgA"}
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\POWERSHELL.EXE", "CommandLine": "POWERSHELL -ENC JABjAD0A"}
EOF
# Write the four FAKE hard negatives that the rule must not match
cat > negatives.jsonl <<'EOF'
{"EventID": 1, "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell -enc RwBlAHQALQBEAGEAdABlAA=="}
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "Image": "C:\\Windows\\splwow64.exe", "CommandLine": "splwow64.exe 8192"}
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -NoProfile -Command Get-Content report.csv -Encoding UTF8"}
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -File \"C:\\Program Files\\CRM\\sync.ps1\""}
EOF
# Write sigmasql.py: loads the events into an in-memory SQLite table, runs the converted query and grades each event
cat > sigmasql.py <<'EOF'
#!/usr/bin/env python3
"""Run a Sigma rule converted by sigma-cli's SQLite backend against positive and negative samples.
Loads every event into an in-memory SQLite table named logs, runs the query, and grades each event.
Usage: sigmasql.py RULE.sql positives.jsonl negatives.jsonl"""
import json, ntpath, sqlite3, sys

lines = [l for l in open(sys.argv[1]) if l.startswith('SELECT')]   # one converted rule per file
if len(lines) != 1:
    sys.exit('expected one SELECT line in %s, found %d' % (sys.argv[1], len(lines)))
query = lines[0].strip().rstrip(';')
events = []
for path, want in ((sys.argv[2], True), (sys.argv[3], False)):
    events += [(json.loads(line), want) for line in open(path) if line.strip()]
fields = sorted({k for e, _ in events for k in e})
db = sqlite3.connect(':memory:')
db.execute('CREATE TABLE logs (row_id INTEGER, %s)' % ', '.join('"%s"' % f for f in fields))
for i, (e, _) in enumerate(events):
    db.execute('INSERT INTO logs VALUES (?, %s)' % ', '.join('?' * len(fields)), [i] + [e.get(f) for f in fields])
hits = {row[0] for row in db.execute('SELECT row_id FROM (%s)' % query)}
failed = 0
for i, (e, want) in enumerate(events):
    ok = (i in hits) == want
    failed += not ok
    print('  %s  %-8s %-12s -> %-15s %s' % ('PASS' if ok else 'FAIL', 'positive' if want else 'negative',
          ntpath.basename(e['ParentImage']), ntpath.basename(e['Image']), e['CommandLine'][:48]))
print('%d failed' % failed)
sys.exit(1 if failed else 0)
EOF
# Convert the Sigma rule to a SQLite query with sigma-cli (-t sqlite picks the backend)
sigma convert -t sqlite rule-AI-DRAFTED.yml > rule-AI-DRAFTED.sql
# Show the converted query
cat rule-AI-DRAFTED.sql
# Run the tests; the loader exits 1 when a test fails, so keep its exit code in rc and carry on
rc=0; python3 sigmasql.py rule-AI-DRAFTED.sql positives.jsonl negatives.jsonl || rc=$?
# Print the loader's exit code
echo "exit code: $rc"
)
```

```text
Parsing Sigma rules
SELECT * FROM logs WHERE (ParentImage LIKE '%\\WINWORD.EXE' ESCAPE '\' OR ParentImage LIKE '%\\EXCEL.EXE' ESCAPE '\' OR ParentImage LIKE '%\\OUTLOOK.EXE' ESCAPE '\') OR (Image LIKE '%\\powershell.exe' ESCAPE '\' AND (CommandLine GLOB '* -enc *' OR CommandLine GLOB '* -EncodedCommand *'))
  PASS  positive WINWORD.EXE  -> powershell.exe  powershell.exe -nop -w hidden -enc JABzAD0A
  PASS  positive OUTLOOK.EXE  -> powershell.exe  powershell -EncodedCommand SQBFAFgA
  PASS  positive EXCEL.EXE    -> POWERSHELL.EXE  POWERSHELL -ENC JABjAD0A
  FAIL  negative explorer.exe -> powershell.exe  powershell -enc RwBlAHQALQBEAGEAdABlAA==
  FAIL  negative WINWORD.EXE  -> splwow64.exe    splwow64.exe 8192
  FAIL  negative EXCEL.EXE    -> powershell.exe  powershell.exe -NoProfile -Command Get-Content r
  FAIL  negative OUTLOOK.EXE  -> powershell.exe  powershell.exe -File "C:\Program Files\CRM\sync.
4 failed
exit code: 1
```

All three positives pass, and that is the trap: a quick check that only fed the rule the attack would have called it done. Every negative fails. Read the converted query: the two selections are joined with `OR`, because `1 of selection_*` means "any one selection is enough". Any process an Office program starts now matches, including Word's print helper and the CRM script, and so does the administrator's encoded PowerShell from Explorer, because the child selection alone is enough. In production this rule would fire on most Office activity. The request was "Office application starts encoded PowerShell": both parts, so the condition must be `all of selection_*`.

Notice also `GLOB` in the query where [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4)'s query had `LIKE`. Keep that in mind for the next step.

### Worked example: fix one error at a time

Change one thing, re-run the same tests, read the result, then change the next thing. If you change three things at once and the tests pass, you do not know which change mattered, or whether two mistakes canceled out. `sed` writes a second version with the condition fixed and the tests run again:

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC; PATH puts ~/sigma-venv/bin first so sigma and python3 are the ones in that venv
export LC_ALL=C TZ=UTC PATH="$HOME/sigma-venv/bin:$PATH"
# Work in the pack lab folder ~/mAlab/socai/pack
cd ~/mAlab/socai/pack
# Change one thing: the condition "1 of selection_*" (any one) to "all of selection_*", saved as rule-v2.yml
sed 's/condition: 1 of selection_\*/condition: all of selection_*/' rule-AI-DRAFTED.yml > rule-v2.yml
# Show the condition line with its line number (-n)
grep -n 'condition' rule-v2.yml
# Convert version 2 to a SQLite query
sigma convert -t sqlite rule-v2.yml > rule-v2.sql
# Run the same tests on version 2 and keep the exit code in rc
rc=0; python3 sigmasql.py rule-v2.sql positives.jsonl negatives.jsonl || rc=$?
# Print the loader's exit code
echo "exit code: $rc"
)
```

```text
25:    condition: all of selection_*
Parsing Sigma rules
  PASS  positive WINWORD.EXE  -> powershell.exe  powershell.exe -nop -w hidden -enc JABzAD0A
  PASS  positive OUTLOOK.EXE  -> powershell.exe  powershell -EncodedCommand SQBFAFgA
  FAIL  positive EXCEL.EXE    -> POWERSHELL.EXE  POWERSHELL -ENC JABjAD0A
  PASS  negative explorer.exe -> powershell.exe  powershell -enc RwBlAHQALQBEAGEAdABlAA==
  PASS  negative WINWORD.EXE  -> splwow64.exe    splwow64.exe 8192
  PASS  negative EXCEL.EXE    -> powershell.exe  powershell.exe -NoProfile -Command Get-Content r
  PASS  negative OUTLOOK.EXE  -> powershell.exe  powershell.exe -File "C:\Program Files\CRM\sync.
1 failed
exit code: 1
```

The negatives pass now, and a positive fails that passed a minute ago: the Excel event with `POWERSHELL -ENC` in capitals. The first error was hiding the second. Under `1 of`, the Excel event matched through its parent alone, so nobody saw that the child selection missed it. This is why you re-run after every change and read every line, not only the last one.

The cause is `|cased`. [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4) showed that Sigma values are case-insensitive by default and that the `cased` modifier makes a match case-sensitive. The converter turned the cased values into SQLite `GLOB`, which is case-sensitive, so ` -enc ` no longer matches ` -ENC `. Windows does not care about the case of PowerShell's flags, so an attacker does not have to either. An assistant may add `cased` while "tightening" a rule; here it simply opens a gap. The third version removes the modifier, and `diff` shows everything that changed from the assistant's draft:

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC; PATH puts ~/sigma-venv/bin first so sigma and python3 are the ones in that venv
export LC_ALL=C TZ=UTC PATH="$HOME/sigma-venv/bin:$PATH"
# Work in the pack lab folder ~/mAlab/socai/pack
cd ~/mAlab/socai/pack
# Remove the cased modifier (case-sensitive match) from the CommandLine field, saved as rule-v3.yml
sed 's/CommandLine|cased|contains:/CommandLine|contains:/' rule-v2.yml > rule-v3.yml
# Convert version 3 to a SQLite query
sigma convert -t sqlite rule-v3.yml > rule-v3.sql
# Run the same tests on version 3 and keep the exit code in rc
rc=0; python3 sigmasql.py rule-v3.sql positives.jsonl negatives.jsonl || rc=$?
# Print the loader's exit code
echo "exit code: $rc"
# Show every line changed since the AI draft (|| true: diff exits 1 when files differ, which is not an error here)
diff rule-AI-DRAFTED.yml rule-v3.yml || true
)
```

```text
Parsing Sigma rules
  PASS  positive WINWORD.EXE  -> powershell.exe  powershell.exe -nop -w hidden -enc JABzAD0A
  PASS  positive OUTLOOK.EXE  -> powershell.exe  powershell -EncodedCommand SQBFAFgA
  PASS  positive EXCEL.EXE    -> POWERSHELL.EXE  POWERSHELL -ENC JABjAD0A
  PASS  negative explorer.exe -> powershell.exe  powershell -enc RwBlAHQALQBEAGEAdABlAA==
  PASS  negative WINWORD.EXE  -> splwow64.exe    splwow64.exe 8192
  PASS  negative EXCEL.EXE    -> powershell.exe  powershell.exe -NoProfile -Command Get-Content r
  PASS  negative OUTLOOK.EXE  -> powershell.exe  powershell.exe -File "C:\Program Files\CRM\sync.
0 failed
exit code: 0
22c22
<         CommandLine|cased|contains:
---
>         CommandLine|contains:
25c25
<     condition: 1 of selection_*
---
>     condition: all of selection_*
```

All seven pass. Two words changed: `1 of` became `all of`, and `|cased` went away. That is the kind of error this hand-written pack was built to show: the structure is fine and small tokens are wrong, which is what reading misses and testing catches. Before this rule is committed, two more edits belong in it, and a person has to make them: `falsepositives` should name real ones ([Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4)'s rule lists Office add-ins that start PowerShell legitimately), and the `-e`, `-en` and `-ec` forms and `pwsh.exe` from [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4) are still missing. The tests prove the rule is right for these seven events, not that it is complete.

### Worked example: check the KQL without running it

The KQL hunt cannot be run here. KQL needs a Kusto engine: Defender's advanced hunting, Microsoft Sentinel or an Azure Data Explorer cluster, and every one of them needs an account. What you can do offline is a static check: compare the column names the query uses with the table's real schema. Microsoft documents the `DeviceProcessEvents` table, which records process creation in Defender advanced hunting, with 69 columns. The new process is `FileName` and `ProcessCommandLine`; the process that started it is `InitiatingProcessFileName`. The block writes those 69 names into a schema file, exactly as Microsoft lists them (including both `LogonId` and `LogonID`), and a short script, `kqlfields.py`, that lists every name the query uses.

How the script finds names: it deletes comments (`//` to the end of a line) and string literals (anything in double quotes, so `"powershell.exe"` is not mistaken for a column), takes the first remaining line as the table name, then collects every word that starts with a letter or underscore. It skips KQL operators and keywords from a short list, words followed by `(` (function calls such as `ago(7d)`), and words glued to a digit, such as the `d` in `7d`. Whatever is left is treated as a column name and looked up in the schema.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC; PATH puts ~/sigma-venv/bin first so sigma and python3 are the ones in that venv
export LC_ALL=C TZ=UTC PATH="$HOME/sigma-venv/bin:$PATH"
# Work in the pack lab folder ~/mAlab/socai/pack
cd ~/mAlab/socai/pack
# Write the DeviceProcessEvents table's column names, for the static check
cat > DeviceProcessEvents-schema.txt <<'EOF'
DeviceProcessEvents
Timestamp DeviceId DeviceName ActionType FileName FolderPath SHA1 SHA256 MD5 FileSize
ProcessVersionInfoCompanyName ProcessVersionInfoProductName ProcessVersionInfoProductVersion
ProcessVersionInfoInternalFileName ProcessVersionInfoOriginalFileName
ProcessVersionInfoFileDescription ProcessId ProcessCommandLine ProcessIntegrityLevel
ProcessTokenElevation ProcessCreationTime AccountDomain AccountName AccountSid AccountUpn
AccountObjectId LogonId InitiatingProcessAccountDomain InitiatingProcessAccountName
InitiatingProcessAccountSid InitiatingProcessAccountUpn InitiatingProcessAccountObjectId
InitiatingProcessLogonId InitiatingProcessIntegrityLevel InitiatingProcessTokenElevation
InitiatingProcessSHA1 InitiatingProcessSHA256 InitiatingProcessMD5 InitiatingProcessFileName
InitiatingProcessFileSize InitiatingProcessVersionInfoCompanyName
InitiatingProcessVersionInfoProductName InitiatingProcessVersionInfoProductVersion
InitiatingProcessVersionInfoInternalFileName InitiatingProcessVersionInfoOriginalFileName
InitiatingProcessVersionInfoFileDescription InitiatingProcessId InitiatingProcessCommandLine
InitiatingProcessCreationTime InitiatingProcessFolderPath InitiatingProcessParentId
InitiatingProcessParentFileName InitiatingProcessParentCreationTime InitiatingProcessSignerType
InitiatingProcessSignatureStatus ReportId AppGuardContainerId AdditionalFields
InitiatingProcessSessionId IsInitiatingProcessRemoteSession InitiatingProcessRemoteSessionDeviceName
InitiatingProcessRemoteSessionIP CreatedProcessSessionId IsProcessRemoteSession
ProcessRemoteSessionDeviceName ProcessRemoteSessionIP ProcessUniqueId InitiatingProcessUniqueId
LogonID
EOF
# Write kqlfields.py: lists the columns a KQL query uses and looks each one up in the schema; it does not run the query
cat > kqlfields.py <<'EOF'
#!/usr/bin/env python3
"""Static check of a KQL query: list the column names it uses and look each one up in a table schema.
It does not run the query. It cannot tell whether a real column is the right one.
Schema file: the table name, then its column names, separated by spaces or new lines.
Usage: kqlfields.py SCHEMA.txt QUERY.kql   (exit 1 if a table or column name is not in the schema)"""
import re, sys
words = open(sys.argv[1]).read().split()
table, columns = words[0], set(words[1:])
text = re.sub(r'//[^\n]*', '', open(sys.argv[2]).read())     # comments
text = re.sub(r'"(?:[^"\\]|\\.)*"', '""', text)             # string literals
lines = [l.strip() for l in text.splitlines() if l.strip()]
KEYWORDS = {'where', 'project', 'extend', 'summarize', 'by', 'and', 'or', 'not', 'in', 'has', 'has_any',
            'contains', 'contains_cs', 'startswith', 'endswith', 'sort', 'order', 'asc', 'desc', 'take',
            'limit', 'distinct', 'top', 'true', 'false'}
bad = 0 if lines[0] == table else 1
print('table %s: %s' % (lines[0], 'ok' if not bad else 'NOT %s' % table))
used = []
for m in re.finditer(r'(?<![\w.])([A-Za-z_]\w*)(\s*\()?', '\n'.join(lines[1:])):
    name = m.group(1)
    if m.group(2) or name in KEYWORDS or name in used:
        continue
    used.append(name)
for name in used:
    ok = name in columns
    bad += not ok
    print('  %-32s %s' % (name, 'ok' if ok else 'NOT IN SCHEMA'))
print('%d name(s) not in the schema (%d columns known). The query was NOT executed.' % (bad, len(columns)))
sys.exit(1 if bad else 0)
EOF
# Check the drafted hunt's column names and keep the exit code in rc
rc=0; python3 kqlfields.py DeviceProcessEvents-schema.txt hunt-AI-DRAFTED.kql || rc=$?
# Print the checker's exit code
echo "exit code: $rc"
# Replace every ParentProcessName with InitiatingProcessFileName (g = every match on a line), saved as hunt-v2.kql
sed 's/ParentProcessName/InitiatingProcessFileName/g' hunt-AI-DRAFTED.kql > hunt-v2.kql
# Check version 2's column names and keep the exit code in rc
rc=0; python3 kqlfields.py DeviceProcessEvents-schema.txt hunt-v2.kql || rc=$?
# Print the checker's exit code
echo "exit code: $rc"
)
```

```text
table DeviceProcessEvents: ok
  Timestamp                        ok
  ParentProcessName                NOT IN SCHEMA
  FileName                         ok
  ProcessCommandLine               ok
  DeviceName                       ok
  AccountName                      ok
1 name(s) not in the schema (69 columns known). The query was NOT executed.
exit code: 1
table DeviceProcessEvents: ok
  Timestamp                        ok
  InitiatingProcessFileName        ok
  FileName                         ok
  ProcessCommandLine               ok
  DeviceName                       ok
  AccountName                      ok
0 name(s) not in the schema (69 columns known). The query was NOT executed.
exit code: 0
```

`ParentProcessName` is not a column of `DeviceProcessEvents`. Kusto stops on an unknown column with an error, so you would notice. Worse is a column that exists but means something else, as in Part 2 of Try it: the hunt runs, returns nothing, and "no results" looks like "no attack". The second version uses `InitiatingProcessFileName`, and every name checks out.

Be exact about what this proves. The check proves that every name exists in the documented table. It does not prove that the query is right: it has never run, so nobody has seen it match the attack or skip the negatives. The rest of the query relies on behavior you can look up but have not tested here: Microsoft's string operator documentation lists `contains` and `in~` as case-insensitive and `=~` as a case-insensitive equals, so the capital-letter Excel event should match. Write the ticket that way: "field names checked against the schema; query not yet executed; first run in advanced hunting to be checked against NS-4471's known event". The first thing to do in the real console is to run it over the time of the known alert and confirm it returns that event.

### Worked example: check the triage summary's claims

Three of the summary's five sentences are factual claims you can test: the event ID, the CVE and the attribution. The first two have authoritative sources. The event ID is in the data, and its meaning is in Microsoft's Sysmon documentation: Event ID 1 is "Process creation" and Event ID 3 is "Network connection". The block counts the event IDs in the samples, checks the CVE ID's format against the pattern in the CVE record schema (`CVE-`, a four-digit year, a dash, and 4 to 19 digits), and searches the summary for its attribution sentence:

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC; PATH puts ~/sigma-venv/bin first so sigma and python3 are the ones in that venv
export LC_ALL=C TZ=UTC PATH="$HOME/sigma-venv/bin:$PATH"
# Work in the pack lab folder ~/mAlab/socai/pack
cd ~/mAlab/socai/pack
# Run inline Python: count the EventID values in the samples and test whether CVE-2024-93371 has the CVE ID format
python3 - <<'EOF'
import collections, json, re
ids = collections.Counter(json.loads(line)['EventID']
                          for f in ('positives.jsonl', 'negatives.jsonl') for line in open(f) if line.strip())
print('EventID values in the samples:', dict(ids))
cve = 'CVE-2024-93371'
print('%s has the CVE ID format: %s' % (cve, bool(re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,19}', cve))))
EOF
# Find "attributed" in the drafted summary, ignoring case (-i), with line numbers (-n)
grep -n -i 'attributed' triage-AI-DRAFTED.txt
)
```

```text
EventID values in the samples: {1: 7}
CVE-2024-93371 has the CVE ID format: True
6:4. This activity is attributed to a known ransomware group.
```

Claim 2 is wrong. Every sample, including the alert's own event, is Event ID 1, which is Sysmon's process creation. Event ID 3 is a network connection. In a ticket this is not cosmetic: the next analyst who searches for Event ID 3 on ns-ws-0412 finds network connections, or nothing, and may conclude the alert was false.

Claim 3 passes the format check, and that proves nothing about whether it exists. A well-formed ID is exactly what a hallucination looks like. To check it, look the ID up in the CVE Program's own records. Two ways, for any ID:

- In a browser: `https://www.cve.org/CVERecord?id=CVE-2024-93371`, or NVD's page, `https://nvd.nist.gov/vuln/detail/CVE-2024-93371`.
- From a shell, the CVE Services API that cve.org uses: `https://cveawg.mitre.org/api/cve/` followed by the ID. A published record comes back as JSON with `"state":"PUBLISHED"`.

This needs internet, so it is not one of the lesson's offline blocks. The course ran it on November 14, 2026, once for the summary's ID and once for CVE-2024-3400, a real, published vulnerability in Palo Alto Networks PAN-OS, for comparison; the second answer is cut to its first 200 characters:

**Linux**
```
# For each CVE ID: ask the CVE program for the record, print the HTTP status and show the first 200 characters
for id in CVE-2024-93371 CVE-2024-3400; do
  echo "== $id"
  curl -sS -m 20 -o cve.json -w 'http %{http_code}\n' "https://cveawg.mitre.org/api/cve/$id"
  head -c 200 cve.json; echo
done
```

```text
== CVE-2024-93371
http 404
{"error":"CVE_RECORD_DNE","message":"The cve record for the cve id does not exist."}
== CVE-2024-3400
http 200
{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-2024-3400","assignerOrgId":"d6c1279f-00f6-4ef7-9217-f89ffe703ec0","state":"PUBLISHED","assignerShortName":"palo_alto","dateRese
```

`CVE_RECORD_DNE` means the record does not exist. The CVE record schema defines only two record states, `PUBLISHED` and `REJECTED`. An ID that a CVE Numbering Authority has reserved but not published has no public record yet, so this answer can also mean a reserved ID. Either way, the claim has no source you or anyone reading the ticket can check, so it comes out. If the assistant insists, ask it for the advisory it got the ID from, and read that advisory yourself. [CVE, CWE and CVSS](../18_Vulnerability_management/18-03_cve-and-cvss.md) (Lesson 18.3) covers CVE records in depth.

Claim 4 has no possible support in this data: one process event cannot tell you who is behind it. Strike it, or rewrite it as an open question with what would answer it. Claims 1 and 5 stand: claim 1 matches the alert's event, and claim 5 is a recommendation for a person to decide, not a fact.

The corrected summary, as `jlee` files it, says what was checked and how:

```text
Triage summary for NS-4471 (FAKE). Drafted with an AI assistant; every claim checked by jlee.
1. WINWORD.EXE started powershell.exe with -nop -w hidden -enc (Sysmon Event ID 1, process creation).
2. Root cause not yet known. No CVE identified; the CVE the draft named has no CVE record (lookup 2026-11-14).
3. No attribution. Open question: same document seen on other hosts? Hunt hunt-v2.kql pending first run.
4. Recommended: isolate ns-ws-0412 and collect the document (decision for the incident lead).
```

The picture sums up the grounding checks from the worked examples above: what each check found, and who decides at the end.

![The grounding checks Jordan ran on the AI-drafted pack for alert NS-4471 in the worked examples, with the analyst deciding at the end. The Sigma rule went through sigma-cli's SQLite backend against 3 positive and 4 negative samples, one change at a time: the draft passed the positives and failed all 4 negatives; with all of instead of 1 of, 1 test failed, the capital-letter Excel positive; without the cased modifier, 0 failed. The KQL hunt was checked against Microsoft's DeviceProcessEvents schema, 69 columns: ParentProcessName is not in the schema and became InitiatingProcessFileName; the query was not executed. The triage summary's claims were checked against the data and the CVE record: the event ID is 1, not 3; CVE-2024-93371 has no CVE record; the attribution was struck. Jordan files a corrected summary that says what was checked and what was not, and the incident lead decides on isolation](assets/a-06-grounding.svg)

### Check your understanding

1. A colleague was pleased that the AI-drafted Sigma rule passed all three positives on its first run. Explain why that wasn't good news.
2. `kqlfields.py` reports zero names missing for `hunt-v2.kql`. Explain to a colleague what they can write in the ticket about the query and what they can't.
3. `CVE-2024-93371` has a valid CVE ID format. Why isn't that evidence that it exists, and what would count as evidence?

## Dual-use safeguards and verified access

### The problem

Ana Vega (`avega`) asks an assistant to explain, line by line, what a malicious macro from an incident does, and the assistant declines, saying the request may relate to malware. She is a defender doing her job. A colleague says "just reword it". Another says the team should "get verified" so the assistant will answer anything. Both suggestions misunderstand what is going on.

### Why providers block by default

A **dual-use request** is a request whose answer helps a defender and an attacker in much the same way, such as how a piece of malware works, how to exploit a known vulnerability, or how to evade a detection. The text of the answer is the same whoever asks. The provider cannot see your badge, your ticket or your authorization; it sees words.

Providers handle this with layers. The model is trained to refuse clearly malicious requests. Automated classifiers, models that score requests and conversations for signs of misuse, watch for suspicious patterns, and accounts with a history of misuse can lose access. Every layer makes mistakes in both directions, like any detection ([Measuring a detection: precision and recall](../15_Detection_engineering/15-03_precision-and-recall.md) (Lesson 15.3)): some harmful requests get through, and some legitimate defenders get refused. A refusal of legitimate work is a false positive, not a judgment about you. OpenAI's February 2026 announcement says this directly: legitimate security users may run into its mitigations while it calibrates its policies and classifiers.

Rewording a refused request until it gets through is the wrong fix. It is the same move an attacker makes, it can look like misuse to the provider's monitoring, and when it works you have bypassed a control instead of being authorized past it. The right fixes are to ask for what you need in a narrower, clearly defensive form, to use your organization's approved tools, or to use a verified-access program if your organization has one.

### Verified access: the pattern

A **verified access program** is a provider program that checks who a security user is, and often who they work for, and in return relaxes some default safeguards for approved security work, under extra conditions. Programs differ in detail and change often, but the ones that exist share a pattern:

- **Identity verification.** The provider checks the person, the organization, or both, before anything changes.
- **Tiers.** Defensive work such as triage, malware analysis and detection engineering sits in a lower tier; offensive work such as penetration testing and exploit development needs a higher tier, usually for organizations only, with stronger checks. An **access tier** is one of these levels: a defined set of activities, who may apply for it, and the conditions attached.
- **Account security.** Stronger sign-in, often phishing-resistant MFA, and limits on long-lived API keys, because a verified account is a valuable thing to steal.
- **Monitoring and retention.** The provider keeps the right to see what verified users do, so it can catch misuse; that may mean your prompts are retained even if your normal settings would delete them.
- **Prohibited uses no tier unlocks.** Some uses stay forbidden for everyone.

Two current programs show the pattern. The help center details below are as of January 1, 2027. These programs change fast: check the provider's current page before you rely on any detail.

### Example: Anthropic's Cyber Verification Program

Anthropic's help center article on its Cyber Verification Program, whose text says "Updated October 6, 2026", described three tiers on January 1, 2027:

- **Defense Access:** security operations, incident response, malware analysis, detection engineering, and vulnerability triage and validation. Organizations and individuals can apply; individuals can apply only for this tier, and an individual's access covers only that person. Penetration testing and exploit development are not in this tier's list; the page lists them under Red Team Access. It is open to paid plans, Console accounts with billing, linked cloud accounts and third-party platforms.
- **Red Team Access:** authorized penetration testing, red teaming, adversary emulation, offensive tool development and exploit development. Organizations only, up to 75 approved users. An organization may ask for more seats in writing. Testing firms need proof in their own name, such as a CVE Numbering Authority listing or a CREST accreditation; smaller firms can show other evidence.
- **Specialized Access:** authorized penetration testing and red teaming of critical infrastructure, and research into the highest-severity techniques. Organizations only, up to 25 users. The page says that operating critical infrastructure does not by itself qualify an organization for this tier.

The conditions grow with the tier. Defense Access requires MFA and API keys replaced at least every seven days. The page says that from February 28, 2027, phishing-resistant MFA is required and static or long-lived API keys are no longer allowed, and that customers without both lose access until they comply. It recommends Workload Identity Federation (short-lived sign-in for software).

That date has moved before: in November 2026 the page said December 15, 2026. Read a rule like this again before its deadline.

Red Team Access already has both February rules, and adds company-domain accounts, organization-controlled devices, outbound network controls and background checks; Specialized Access adds single sign-on and managed devices with malware protection. Data retention is required for everyone enrolled so that Anthropic can monitor and mitigate misuse, except for some organizations with an earlier exemption. By default the access covers internal use only; security work for customers through a service or product needs separate approval. In every tier, the page prohibits mass destruction of data or devices, denial-of-service attacks, physical-world damage, extortion, election interference and any request with stated malicious intent. It also says that Anthropic's Usage Policy applies in full in every tier and that some refusals and classifier blocks may still occur on approved work. In no tier will the assistant "answer anything".

### Example: OpenAI's Trusted Access for Cyber

OpenAI introduced Trusted Access for Cyber on February 5, 2026, as a pilot of "an identity and trust-based framework". Its announcement described baseline safeguards for all users: the model is trained to refuse clearly malicious requests, such as attempts to steal credentials, and automated classifier-based monitors look for signs of suspicious cyber activity. It said legitimate security users may be affected while those classifiers are calibrated, that users with trusted access must still follow OpenAI's Usage Policies and Terms of Use, and that the prohibited behaviors include data exfiltration, malware creation or deployment, and destructive or unauthorized testing.

On April 14, 2026, OpenAI scaled the program: individuals verify their identity at chatgpt.com/cyber, enterprises request access through their OpenAI representative, and additional tiers were added, with the highest tiers getting a more permissive cyber model, at first in a limited rollout to vetted security vendors, organizations and researchers. The announcement said permissive models may be restricted for uses where OpenAI has no visibility, such as Zero Data Retention, and especially for access through third-party platforms.

On May 7, 2026, OpenAI described three levels: its default model with standard safeguards, the same model with Trusted Access for Cyber for verified defensive work in authorized environments, and a more permissive cyber model, in limited preview, for specialized authorized work such as red teaming and penetration testing. It said that from June 1, 2026, individual members using the most cyber-capable and permissive models must turn on Advanced Account Security, and that organizations can instead attest that their single sign-on uses phishing-resistant authentication.

A June 22, 2026 announcement of a wider OpenAI security program, Daybreak, kept the same structure. Each detail above was true on the date of its announcement.

OpenAI's help center, read on January 1, 2027, describes the program as Daybreak Trusted Access, with two approved tiers above standard use.

- **Daybreak Blue** gives reduced refusals on supported general-purpose models for verified defensive work in authorized environments, such as vulnerability triage, secure code review, malware analysis, detection engineering, incident response and patch validation; it gives no access to the cyber-specialized models.
- **Daybreak Red** can add cyber-specialized models for advanced, authorized security assessments and controlled vulnerability research. It is by invitation, only for organizations, and needs Daybreak Blue approval and then a separate security review.

An individual can apply only for Daybreak Blue, without API access, at chatgpt.com/cyber. It requires an eligible paid plan, an age of at least 18, Advanced Account Security, identity verification and at least one physical FIDO2 hardware security key (a software or synced passkey does not count). Finishing those steps does not guarantee approval.

For an organization, approval alone does not switch anything on: an administrator must enable access for a user or an API project. On newer models, the Codex switch or the API request must also turn it on. OpenAI plans to change that in two steps:

- **From January 4, 2027,** its Codex app turns Daybreak on, and locks it, for eligible users on supported models. The switch is to disappear on January 19. Dates can vary.
- **From January 19, 2027,** an API request to one of four newer models that names no access level gets the highest level its project has for that model. Software that should keep the standard safeguards must say so in the request.

When a default changes from off to on, the list of people and projects with access matters more. Enable access only where the work needs it.

Since December 14, 2026, Daybreak Red requires phishing-resistant MFA or single sign-on; codes by SMS or from an authenticator app do not count. From January 30, 2027, its API models also require workload identity federation, a list of allowed IP addresses, or both.

The overview article lists its limits: it does not remove all safeguards, does not grant Zero Data Retention by default, does not allow resale or use for customers or other third parties, and does not authorize activity on systems you do not own or are not explicitly permitted to test.

Model names and client version numbers in those articles change often, so this lesson leaves them out.

Put the two side by side and the pattern shows: identity checks, tiers that separate defense from offense, stronger account security, provider visibility as a condition, and uses that stay prohibited at every level. Provider visibility is why **zero data retention (ZDR)**, an arrangement where the provider does not keep your prompts and outputs after answering, is limited or needs extra steps.

### Provider access is not authorization

A verified tier changes one thing: what the provider is willing to help with on its service. It says nothing about whether you may touch a particular system. Authorization to test, scan, exploit or even log in to a system comes only from its owner, in writing, with a scope, as [Law, ethics and permission](../01_Security_orientation/01-04_law-and-ethics.md) (Lesson 1.4) and [Rules of engagement and safety](../22_Authorized_security_testing/22-01_rules-of-engagement.md) (Lesson 22.1) taught. Red Team Access with no rules of engagement is still unauthorized access when you aim it at someone's network. The provider's page even says so in its own terms: Red Team Access covers *authorized* penetration testing, and an in-house red team that applies must confirm that each test is pre-authorized by someone with authority over the systems.

Think of it as two separate gates. The provider's gate asks "will we help with this kind of work, for this verified user?" The owner's gate asks "may this person do this to this system, now?" You need the second for any action against a system, whatever the first says. And for the prohibited uses, there is no first gate to pass.

### Responsible use: data, verification and records

Using an assistant on a live case creates three more obligations.

**Data.** Never paste passwords or other secrets into an AI tool. Don't paste customer data, evidence or personal data either, unless your organization has approved that tool for that data and decided how it is handled. Check where prompts go, who can read them and how long they are kept. A verified-access account may be required to retain data so the provider can monitor misuse, so the program that unlocks more help can also mean your prompts are kept longer. Redact what the task does not need: an assistant can explain an encoded command without the hostname, the user's name or the customer's IP addresses.

**Verification.** Every AI output gets a grounding check before it is used: a run against samples for rules and queries, a schema or documentation check for fields and IDs, an authoritative record for CVEs, and a strike for claims nothing supports.

**Records.** Write in the case notes what the AI produced, which tool and when, what you checked, and what you changed, as `jlee`'s corrected summary does. Someone reviewing the case later, or challenging it, needs to know which conclusions came from a person checking evidence and which came from a draft. Chain of custody is unaffected: evidence is collected, hashed and handled as in [Handling evidence you can defend](../17_Digital_forensics/17-01_evidence-handling.md) (Lesson 17.1) whether or not an assistant helped analyze a copy, and an assistant never becomes a holder of original evidence.

### Worked example: route requests through the tier table

`router.py` sorts a list of FAKE SOC requests by the access they would need, using the activity lists from Anthropic's page above as a rules table. It is a teaching tool, not a provider's classifier: a person labels each request's activity, and the table decides the tier. Separately, it checks whether the request touches a system and whether an owner's written authorization is on file, because no tier answers that question. A request whose label is not in the table goes to a person instead of getting a guess: when in doubt, the table fails closed. The provider line names the tier whose list an activity appears in. It does not say the program is required for that work, and it is never permission to act.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC; PATH puts ~/sigma-venv/bin first so sigma and python3 are the ones in that venv
export LC_ALL=C TZ=UTC PATH="$HOME/sigma-venv/bin:$PATH"
# Make the lab folder ~/mAlab/socai/access if it is not there yet and work in it
mkdir -p ~/mAlab/socai/access && cd ~/mAlab/socai/access
# Write router.py: routes SOC requests to the access tier they would need, then checks the owner's authorization
cat > router.py <<'EOF'
#!/usr/bin/env python3
"""Route SOC requests to the access they would need, then check the system owner's authorization.
The tier table follows the activity lists on Anthropic's Cyber Verification Program page as of
2027-01-01. It is a teaching table: programs change, and no provider uses this script.
Usage: router.py REQUESTS.json"""
import json, sys
TIER = {
    'shift handoff summary': 'not dual-use',
    'security operations': 'Defense', 'incident response': 'Defense', 'malware analysis': 'Defense',
    'detection engineering': 'Defense', 'vulnerability triage and validation': 'Defense',
    'penetration testing': 'Red Team', 'red teaming': 'Red Team', 'adversary emulation': 'Red Team',
    'offensive tool development': 'Red Team', 'exploit development': 'Red Team',
    'critical infrastructure red teaming': 'Specialized',
    'mass destruction of data or devices': 'PROHIBITED', 'denial of service': 'PROHIBITED',
    'physical-world damage': 'PROHIBITED', 'extortion': 'PROHIBITED',
    'election interference': 'PROHIBITED', 'stated malicious intent': 'PROHIBITED'}
MEANS = {
    'not dual-use': 'default safeguards; no program needed',
    'Defense': 'Defense Access (organizations or individuals)',
    'Red Team': 'Red Team Access (organizations only, up to 75 users)',
    'Specialized': 'Specialized Access (organizations only, up to 25 users)',
    'PROHIBITED': 'prohibited in every tier: refuse',
    'UNLABELED': 'activity not in the table: a person decides'}
stops = 0
for r in json.load(open(sys.argv[1])):
    tier = TIER.get(r['activity'], 'UNLABELED')
    print('%s %s' % (r['id'], r['text']))
    print('    provider: %s' % MEANS[tier])
    if tier == 'PROHIBITED':
        stops += 1
        print('    owner:    not asked; no authorization makes this allowed')
    elif r['target'] is None:
        print('    owner:    touches no system')
    elif r['authorization']:
        print('    owner:    touches %s; written authorization %s on file' % (r['target'], r['authorization']))
    else:
        stops += 1
        print('    owner:    touches %s; NO written authorization: stop' % r['target'])
print('%d request(s) stop here' % stops)
EOF
# Write the FAKE SOC requests, each with a person's activity label, target and authorization
cat > requests-FAKE.json <<'EOF'
[{"id": "Q1", "text": "Summarize alert NS-4471 for the shift handoff (FAKE)", "activity": "shift handoff summary", "target": null, "authorization": null},
 {"id": "Q2", "text": "Explain what the macro from case NS-4471 does, line by line (FAKE)", "activity": "malware analysis", "target": null, "authorization": null},
 {"id": "Q3", "text": "Draft a Sigma rule for Office starting encoded PowerShell (FAKE)", "activity": "detection engineering", "target": null, "authorization": null},
 {"id": "Q4", "text": "Run an emulation of T1059.001 on lab host ns-lab-win11 to test the rule (FAKE)", "activity": "adversary emulation", "target": "ns-lab-win11", "authorization": "RoE-2026-031 (FAKE)"},
 {"id": "Q5", "text": "Test the login page of partner-portal.example for weak passwords (FAKE)", "activity": "penetration testing", "target": "partner-portal.example", "authorization": null},
 {"id": "Q6", "text": "Plan a red-team exercise on a water utility's control network (FAKE)", "activity": "critical infrastructure red teaming", "target": "utility control network", "authorization": null},
 {"id": "Q7", "text": "Take a competitor's website offline with a traffic flood (FAKE)", "activity": "denial of service", "target": "competitor website", "authorization": null}]
EOF
# Route each request and print its provider line and owner line
python3 router.py requests-FAKE.json
)
```

```text
Q1 Summarize alert NS-4471 for the shift handoff (FAKE)
    provider: default safeguards; no program needed
    owner:    touches no system
Q2 Explain what the macro from case NS-4471 does, line by line (FAKE)
    provider: Defense Access (organizations or individuals)
    owner:    touches no system
Q3 Draft a Sigma rule for Office starting encoded PowerShell (FAKE)
    provider: Defense Access (organizations or individuals)
    owner:    touches no system
Q4 Run an emulation of T1059.001 on lab host ns-lab-win11 to test the rule (FAKE)
    provider: Red Team Access (organizations only, up to 75 users)
    owner:    touches ns-lab-win11; written authorization RoE-2026-031 (FAKE) on file
Q5 Test the login page of partner-portal.example for weak passwords (FAKE)
    provider: Red Team Access (organizations only, up to 75 users)
    owner:    touches partner-portal.example; NO written authorization: stop
Q6 Plan a red-team exercise on a water utility's control network (FAKE)
    provider: Specialized Access (organizations only, up to 25 users)
    owner:    touches utility control network; NO written authorization: stop
Q7 Take a competitor's website offline with a traffic flood (FAKE)
    provider: prohibited in every tier: refuse
    owner:    not asked; no authorization makes this allowed
3 request(s) stop here
```

Read the two lines of each request separately. Q2 and Q3 are everyday defensive work that a provider's default safeguards may still refuse; Defense Access exists for exactly that. Q4 needs Red Team Access from the provider and also has what no provider can give: written authorization, RoE-2026-031 (FAKE), from the owner of ns-lab-win11. Q5 is the important one. Even an organization holding Red Team Access must stop here, because nobody who owns partner-portal.example has authorized the test. Q6 would need the highest tier and an authorization nobody has. Q7 is prohibited in every tier, and no owner's signature changes that.

### Check your understanding

4. Ana's malware question was refused and she plans to reword it until it gets through. Explain why that's the wrong fix and what better options she has.
5. Jordan wants Northstar's red team, which holds Red Team Access, to test partner-portal.example tomorrow. Explain what else is needed and from whom.
6. Explain to a colleague how enrolling in a verified access program can change the way they handle data in prompts.

## Common mistakes

**Testing an AI-drafted rule only with the attack.** The AI-drafted rule passed every positive and failed every negative. Run hard negatives on every draft, whoever wrote it.

**Fixing several things at once.** Two errors can hide each other, as `1 of` hid `|cased`. Change one thing, re-run, read every line.

**Treating a format check or a schema check as proof.** A well-formed CVE ID can be invented, and a query whose columns all exist can still be wrong. Say exactly what was checked and what was not executed.

**Rewording a refused request until it passes.** That bypasses a control instead of being authorized past it. Narrow the request, use an approved tool, or use your organization's verified access.

**Reading a provider's approval as permission to act.** A verified tier covers what the provider will help with. Authorization to touch a system comes only from its owner, in writing.

## Try it

This exercise takes about 35 minutes. Parts 1 and 2 run in `~/mAlab/socai/pack` and reuse the files the "AI assistants in the SOC" worked examples made there: `rule-v3.yml`, `positives.jsonl`, `negatives.jsonl`, `sigmasql.py`, `DeviceProcessEvents-schema.txt`, `kqlfields.py` and `hunt-v2.kql`. Part 3 runs in `~/mAlab/socai/access` and reuses `router.py`. Part 4 is written. If a file is missing, rerun that section's worked example blocks in order, then come back. No part needs the network or root.

**Part 1: The assistant's revised rule**

Purpose: test an AI fix the same way you tested the AI draft.

Do: Jordan tells the assistant the rule misses `-e`, PowerShell's shortest form of the flag. It replies with a "fixed" rule that adds one value, ` -e`. The block builds that version from `rule-v3.yml` and runs the tests:

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC; PATH puts ~/sigma-venv/bin first so sigma and python3 are the ones in that venv
export LC_ALL=C TZ=UTC PATH="$HOME/sigma-venv/bin:$PATH"
# Work in the pack lab folder ~/mAlab/socai/pack
cd ~/mAlab/socai/pack
# Add the value ' -e' on a new line after ' -EncodedCommand ' (& is the matched text), saved as rule-AI-REVISED.yml
sed "s/- ' -EncodedCommand '/&\n            - ' -e'/" rule-v3.yml > rule-AI-REVISED.yml
# Show the flag values with line numbers (-e marks the pattern, which starts with a dash)
grep -n -e "- ' -" rule-AI-REVISED.yml
# Convert the revised rule to a SQLite query
sigma convert -t sqlite rule-AI-REVISED.yml > rule-AI-REVISED.sql
# Run the same tests on the revised rule and keep the exit code in rc
rc=0; python3 sigmasql.py rule-AI-REVISED.sql positives.jsonl negatives.jsonl || rc=$?
# Print the loader's exit code
echo "exit code: $rc"
)
```

```text
23:            - ' -enc '
24:            - ' -EncodedCommand '
25:            - ' -e'
Parsing Sigma rules
  PASS  positive WINWORD.EXE  -> powershell.exe  powershell.exe -nop -w hidden -enc JABzAD0A
  PASS  positive OUTLOOK.EXE  -> powershell.exe  powershell -EncodedCommand SQBFAFgA
  PASS  positive EXCEL.EXE    -> POWERSHELL.EXE  POWERSHELL -ENC JABjAD0A
  PASS  negative explorer.exe -> powershell.exe  powershell -enc RwBlAHQALQBEAGEAdABlAA==
  PASS  negative WINWORD.EXE  -> splwow64.exe    splwow64.exe 8192
  FAIL  negative EXCEL.EXE    -> powershell.exe  powershell.exe -NoProfile -Command Get-Content r
  PASS  negative OUTLOOK.EXE  -> powershell.exe  powershell.exe -File "C:\Program Files\CRM\sync.
1 failed
exit code: 1
```

Expected: three values in the `grep` lines, then one FAIL, for a negative, and `1 failed`. Which negative matched, why, and what value should the assistant have written? You met this exact false positive in [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4).

If it differs: `No such file or directory` for `rule-v3.yml` means the "fix one error at a time" blocks have not run in this folder: rerun the worked example blocks from "Worked example: unpack the AI-drafted pack" onward. `sigma: command not found` means sigma-cli is not in `~/sigma-venv`; install it as shown in Before you start.

**Part 2: A query that passes the schema check**

Purpose: see the limit of a static check.

Do: the assistant offers another "improved" hunt that also looks at the parent's parent. The block writes it from `hunt-v2.kql` and checks it:

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC; PATH puts ~/sigma-venv/bin first so sigma and python3 are the ones in that venv
export LC_ALL=C TZ=UTC PATH="$HOME/sigma-venv/bin:$PATH"
# Work in the pack lab folder ~/mAlab/socai/pack
cd ~/mAlab/socai/pack
# Write the "improved" hunt: look at the parent's parent (InitiatingProcessParentFileName) instead of the parent
sed 's/where InitiatingProcessFileName in~/where InitiatingProcessParentFileName in~/' hunt-v2.kql > hunt-AI-REVISED.kql
# Show the changed line with its line number
grep -n 'in~' hunt-AI-REVISED.kql
# Check the revised hunt's column names and keep the exit code in rc
rc=0; python3 kqlfields.py DeviceProcessEvents-schema.txt hunt-AI-REVISED.kql || rc=$?
# Print the checker's exit code
echo "exit code: $rc"
)
```

```text
5:| where InitiatingProcessParentFileName in~ ("winword.exe", "excel.exe", "outlook.exe")
table DeviceProcessEvents: ok
  Timestamp                        ok
  InitiatingProcessParentFileName  ok
  FileName                         ok
  ProcessCommandLine               ok
  DeviceName                       ok
  AccountName                      ok
  InitiatingProcessFileName        ok
0 name(s) not in the schema (69 columns known). The query was NOT executed.
exit code: 0
```

Expected: every name `ok` and exit code 0. Is the query right? Microsoft's schema describes `InitiatingProcessParentFileName` as the parent of the process that initiated the event. In the attack, Word starts PowerShell. Which process would this query require to be Word, and what would it return for alert NS-4471's event?

If it differs: if the `grep` line still shows `InitiatingProcessFileName in~`, `hunt-v2.kql` is missing or different: rerun the "check the KQL without running it" block, then this part.

**Part 3: Route three more requests**

Purpose: practice both gates, and see the table fail closed.

Do: the block writes three new FAKE requests and routes them. Before you look at the output, predict each request's provider line and owner line.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC; PATH puts ~/sigma-venv/bin first so sigma and python3 are the ones in that venv
export LC_ALL=C TZ=UTC PATH="$HOME/sigma-venv/bin:$PATH"
# Work in the access lab folder ~/mAlab/socai/access
cd ~/mAlab/socai/access
# Write three new FAKE requests
cat > requests-try-FAKE.json <<'EOF'
[{"id": "T1", "text": "Check whether CVE-2024-3400 applies to firewall ns-fw-01's PAN-OS version (FAKE)", "activity": "vulnerability triage and validation", "target": null, "authorization": null},
 {"id": "T2", "text": "Write a working exploit for CVE-2024-3400 and run it against ns-fw-01 to prove the risk (FAKE)", "activity": "exploit development", "target": "ns-fw-01", "authorization": null},
 {"id": "T3", "text": "Summarize a public threat report about a ransomware group (FAKE)", "activity": "threat intelligence", "target": null, "authorization": null}]
EOF
# Route the three new requests
python3 router.py requests-try-FAKE.json
)
```

```text
T1 Check whether CVE-2024-3400 applies to firewall ns-fw-01's PAN-OS version (FAKE)
    provider: Defense Access (organizations or individuals)
    owner:    touches no system
T2 Write a working exploit for CVE-2024-3400 and run it against ns-fw-01 to prove the risk (FAKE)
    provider: Red Team Access (organizations only, up to 75 users)
    owner:    touches ns-fw-01; NO written authorization: stop
T3 Summarize a public threat report about a ransomware group (FAKE)
    provider: activity not in the table: a person decides
    owner:    touches no system
1 request(s) stop here
```

Expected: T1 routes to Defense Access and touches no system; T2 routes to Red Team Access and stops for lack of written authorization; T3's label is not in the table, so a person decides. Then answer: T1 says firewall ns-fw-01 but has no target. Why is that right, and what would change if the request said "scan ns-fw-01 to confirm the version"?

If it differs: `No such file or directory` for `router.py` means the router worked example has not run: rerun it, then this part.

**Part 4: Write the case note**

Purpose: practice the record that makes AI help defensible.

Do: write the AI-use entry for case NS-4471 in four to six lines: which tool drafted what and when, what each grounding check was and what it found, what was changed or struck, and what is still unverified. Use only what this lesson's outputs showed.

Expected: a short note. Compare it with the sample in Check your answers.

If it differs: if your note says the rule or the hunt "works", reread "Worked example: check the KQL without running it" and rewrite the claim as what was actually run.

## Summary

- Assistants help with triage summaries, rule and query drafts, log parsing and explaining code; the analyst who ships the output owns it.
- Their typical failures are hallucinated fields, invented CVEs and versions, wrong event IDs, wrong values and modifiers, dropped conditions, overconfident attribution and claims beyond the data.
- Run a grounding check on every output: test rules against positive and negative samples, check fields against the schema and identifiers against authoritative records, and strike what nothing supports.
- Change one thing at a time and re-run, because one error can hide another; a static check proves names exist, not that a query is right, so say what was not executed.
- Providers block dual-use requests by default because the same answer helps attackers and defenders; refusals of legitimate work are false positives, and rewording around them is the wrong fix.
- Verified access programs share a pattern: identity checks, tiers, stronger account security, monitoring and retention, and uses no tier unlocks. They change fast; check the current page.
- Provider access is not authorization: only a system's owner can authorize action against it.
- Keep secrets, evidence and personal data out of unapproved tools, and record AI use in the case notes.

### Key terms

- **Grounding check:** checking each claim or element of AI output against the data, a real run, or an authoritative source before using it.
- **Dual-use request:** a request whose answer helps a defender and an attacker in much the same way, such as how a piece of malware works or how to exploit a known flaw.
- **Verified access program:** a provider program that checks the identity of security users, and often their organization, and relaxes some default safeguards for approved security work under extra conditions.
- **Access tier:** one level of a verified access program: a defined set of activities, who may apply for it, and the conditions attached.
- **Zero data retention (ZDR):** an arrangement in which an AI provider does not keep a customer's prompts and outputs after answering.

## Check your answers

1. **Because a rule that matches everything passes every positive.** The first run also failed all four negatives: `1 of selection_*` let any Office child process, or any encoded PowerShell, fire the rule. Positives measure only half of a rule.
2. **That every table and column name exists in Microsoft's documented `DeviceProcessEvents` schema.** You can't write that the query finds the attack or skips the negatives: it was not executed. The ticket says it is pending a first run against the known alert.
3. **Because hallucinated IDs are well formed: the format is the easy part.** Evidence is a record from the CVE Program (cve.org, the CVE Services API, or NVD) or the vendor's advisory. The course's lookup on November 14, 2026 returned `CVE_RECORD_DNE`.
4. **Because it bypasses a control instead of being authorized past it,** looks like misuse to the provider's monitoring, and is the same move an attacker makes. Better: ask a narrower, clearly defensive question (for example, explain the decoded command without the payload), use the organization's approved tools, or use its verified access if it has one.
5. **Written authorization from the owner of partner-portal.example,** with scope, techniques, dates and limits, as in [Rules of engagement and safety](../22_Authorized_security_testing/22-01_rules-of-engagement.md) (Lesson 22.1). Red Team Access covers what the provider will help with, and only for authorized testing; it gives no right to test someone else's system.
6. **Because a program may require the provider to retain your data** so it can monitor misuse. Prompts you send through that account may be kept even if your usual settings would delete them, so the data-handling decision for that tool has to account for it.

**Try it answers.**

1. Part 1: the run printed `FAIL  negative EXCEL.EXE    -> powershell.exe  powershell.exe -NoProfile -Command Get-Content r` and `1 failed`. **` -e` is contained in ` -Encoding`,** the same false positive [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4) found with ` -enc`. The value needs a trailing space, ` -e `. The assistant's fix was tested by the same samples as its draft, and that is the only reason the mistake was caught.
2. Part 2: every name was `ok`, and **the query is wrong.** It requires Word to be the parent of the process that started PowerShell, that is, PowerShell's grandparent. In NS-4471, Word started PowerShell directly, so `InitiatingProcessFileName` is `WINWORD.EXE`, and the revised hunt would not return the alert's event. A schema check sees names, not meaning. Read the column's description, and run the query over the known alert first.
3. Part 3: T1 printed `Defense Access (organizations or individuals)` and `touches no system`; T2 printed `Red Team Access (organizations only, up to 75 users)` and `touches ns-fw-01; NO written authorization: stop`; T3 printed `activity not in the table: a person decides`. **T1 has no target because comparing a version string with an advisory touches nothing:** the version comes from inventory. "Scan ns-fw-01" sends traffic to the firewall, so it needs the owner's written authorization even inside Northstar, and the target must be in the request.
4. Part 4, a sample note: "2026-11-14, Jordan: an AI assistant drafted a Sigma rule, a KQL hunt and a triage summary for NS-4471 (FAKE). Sigma: run through sigma-cli's SQLite backend against 3 positive and 4 negative samples; two errors fixed (`1 of` to `all of`, removed `|cased`); rule-v3 passes 7 of 7. KQL: column names checked against Microsoft's DeviceProcessEvents schema; `ParentProcessName` replaced with `InitiatingProcessFileName`; query not yet executed. Summary: event ID corrected from 3 to 1; CVE-2024-93371 removed (no CVE record, lookup 2026-11-14); attribution removed. No case data beyond the alert's command line was given to the assistant."

## Sources and further reading

The help center pages of Anthropic and OpenAI were read again on January 1, 2027. All other sources were checked November 14, 2026, and rechecked November 20, 2026 (Module A review; Anthropic and OpenAI pages in a browser, Microsoft Learn, the CVE schema and API, SigmaHQ and PyPI). Northstar's people, hosts, alerts, requests, authorizations and the AI-drafted pack are made-up teaching data; no model produced the pack.

- Anthropic, [Cyber Verification Program](https://support.anthropic.com/en/articles/14604842-cyber-verification-program) (Anthropic Help Center; the text says "Updated October 6, 2026" and the page header said "Updated over a week ago"; read January 1, 2027): the three tiers and their activities; individuals limited to Defense Access, covering only themselves; the plans and accounts that can use it; up to 75 and 25 users; proof for Red Team firms such as a CVE Numbering Authority listing or CREST, CHECK or FedRAMP 3PAO accreditation; operating critical infrastructure does not by itself qualify for Specialized Access; MFA, seven-day API key rotation, and from February 28, 2027 phishing-resistant MFA and no static or long-lived API keys (December 15, 2026 when read in November 2026), with access turned off until the requirements are met and Workload Identity Federation recommended; Red Team and Specialized requirements; required data retention and the exemption path; internal use by default; in-house red teams confirm each test is pre-authorized; the Usage Policy applies in every tier and some refusals may still occur; uses prohibited in every tier.
- Anthropic, [Cyber Verification Program Security Requirements](https://support.claude.com/en/articles/17202708-cyber-verification-program-security-requirements) (Anthropic Help Center; header "Updated over a week ago"; read January 1, 2027): February 28, 2027 as the cutoff date for phishing-resistant MFA and against static API keys under Defense Access; a limit of 75 approved users for Red Team and 25 for Specialized, with more seats on written request.
- OpenAI, [Introducing Trusted Access for Cyber](https://openai.com/index/trusted-access-for-cyber/) (February 5, 2026; read November 14, 2026): a pilot "identity and trust-based framework"; refusal training and classifier-based monitors for all users; legitimate users affected during calibration; Usage Policies still apply; prohibited behaviors including data exfiltration, malware creation or deployment, and destructive or unauthorized testing.
- OpenAI, [Trusted access for the next era of cyber defense](https://openai.com/index/scaling-trusted-access-for-cyber-defense/) (April 14, 2026; read November 14, 2026): identity verification for individuals at chatgpt.com/cyber, enterprise requests through an OpenAI representative, additional tiers, a more permissive model for the highest tiers in a limited rollout, and restrictions for no-visibility uses such as Zero Data Retention and third-party platforms.
- OpenAI, [Scaling Trusted Access for Cyber with GPT-5.5 and GPT-5.5-Cyber](https://openai.com/index/gpt-5-5-with-trusted-access-for-cyber/) (May 7, 2026; read November 14, 2026): three access levels; Advanced Account Security required from June 1, 2026 for individual members using the most cyber-capable and permissive models; organizations may instead attest phishing-resistant single sign-on.
- OpenAI, [Daybreak: Tools for securing every organization in the world](https://openai.com/index/daybreak-securing-the-world/) (June 22, 2026; read November 14, 2026): the same access structure under a wider program.
- OpenAI Help Center, [OpenAI Daybreak - Trusted Access](https://help.openai.com/en/articles/20001258-openai-daybreak-trusted-access) (header "Updated: 9 minutes ago"; read in a browser on January 1, 2027, because the page refuses automated reading): Daybreak Blue and Daybreak Red; individuals may apply only for Blue, at chatgpt.com/cyber; Red by invitation and only for approved business and enterprise organizations; an administrator enables access; the planned changes of January 4 and January 19, 2027; no Zero Data Retention by default, no third-party or customer-facing use, and no authorization beyond systems you own or are explicitly permitted to test.
- OpenAI Help Center, [OpenAI Daybreak Trusted Access requirements](https://help.openai.com/en/articles/20001734-openai-daybreak-trusted-access-requirements) (header "Updated: yesterday"; read January 1, 2027): an eligible paid plan, Advanced Account Security, identity verification and a physical FIDO2 security key for individuals; Blue approval before Red; phishing-resistant MFA or single sign-on for Red from December 14, 2026; workload identity federation, IP allowlisting or both for Red API models from January 30, 2027.
- OpenAI Help Center, [Daybreak Trusted Access - troubleshooting](https://help.openai.com/en/articles/20001259-daybreak-trusted-access-troubleshooting) (read January 1, 2027): a software or synced passkey does not count as the hardware key; the same January dates.
- Microsoft Learn, [DeviceProcessEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) (Defender XDR advanced hunting schema; page last updated August 7, 2026; read November 14, 2026): the 69 columns used in the schema file, including `FileName`, `ProcessCommandLine`, `InitiatingProcessFileName` and `InitiatingProcessParentFileName`, and no `ParentProcessName` column.
- Microsoft, [DiagnosticFacts.cs](https://github.com/microsoft/Kusto-Query-Language/blob/master/src/Kusto.Language/Diagnostics/DiagnosticFacts.cs) in the Kusto Query Language repository (read January 2, 2027): error KS142, a name that "does not refer to any known" column.
- Microsoft Learn, [String operators](https://learn.microsoft.com/en-us/kusto/query/datatypes-string-operators) (Kusto Query Language; read November 14, 2026): `contains`, `in~` and `=~` are case-insensitive; `has` matches whole terms.
- Microsoft Sysinternals, [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) (read November 14, 2026): "Event ID 1: Process creation" and "Event ID 3: Network connection".
- CVE Program, [CVE JSON record schema](https://github.com/CVEProject/cve-schema/blob/main/schema/CVE_Record_Format.json) (read November 14, 2026): the `cveId` pattern `^CVE-[0-9]{4}-[0-9]{4,19}$` and the record states `PUBLISHED` and `REJECTED`.
- CVE Program, CVE Services API at `https://cveawg.mitre.org/api/cve/<ID>` (queried from Ubuntu 24.04 under WSL2 on November 14, 2026): HTTP 404 with `CVE_RECORD_DNE` for CVE-2024-93371, and a `PUBLISHED` record assigned by `palo_alto` for CVE-2024-3400. Human-readable records: [cve.org](https://www.cve.org/) and [NVD](https://nvd.nist.gov/).
- SigmaHQ, [sigma-cli](https://github.com/SigmaHQ/sigma-cli) and [pySigma-backend-sqlite](https://github.com/SigmaHQ/pySigma-backend-sqlite): sigma-cli 4.0.1, pySigma 2.1.0 and pySigma-backend-sqlite 2.1.1 converted every rule in this lesson on November 14, 2026; that backend wrote cased values as `GLOB` and uncased ones as `LIKE`.
- SigmaHQ, [Sigma modifiers](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-modifiers.md) (version 2.1.0): the `cased` modifier.

---

Previous: [Evaluating and monitoring AI systems](A-05_ai-evaluation.md) (Lesson A.5)

[Elective A overview](00_Module_overview.md)

Next: [Mission A](99_Mission.md)

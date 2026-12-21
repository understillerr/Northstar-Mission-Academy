# Lesson 15.4: Writing rules: Sigma and YARA

Module 15: Detection engineering · about 105 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

Every SIEM has its own query language: you met KQL and SPL in [Searching and correlating events](15-01_event-search.md) (Lesson 15.1), and there are many more. A detection written for one is useless in another, so for years every team rewrote the same detections by hand, and good detections stayed locked inside the tool they were written for. Two open formats changed that. Sigma describes what to look for in logs in one vendor-neutral file that tools convert into each SIEM's query language; the public SigmaHQ repository holds thousands of community rules. YARA describes what to look for inside files and memory, and is used across malware analysis, email security and incident response.

Writing a rule in either format is easy. Writing one that catches the attack without also catching your own administrators, training documents and add-ins is the actual skill, and the only way to know is to test the rule against examples you know the answer for, both ones it should match and ones it must not. This lesson writes one rule of each kind, tests both, and shows each failing in a way you'd only discover by testing.

## Before you start

This lesson builds on these:

- Process creation events and Sysmon, from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5).
- Encoded PowerShell and Office starting PowerShell, from [SIEM, EDR, NDR and XDR](../14_Logging_SIEM_and_security_operations/14-03_siem-and-edr.md) (Lesson 14.3).
- Version control, from [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7), and tests, from [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6).
- Precision and recall, from [Measuring a detection: precision and recall](15-03_precision-and-recall.md) (Lesson 15.3).
- ATT&CK technique IDs, from [Attack frameworks: kill chain and ATT&CK](../12_Threats_attacks_and_threat_modeling/12-07_attack-frameworks.md) (Lesson 12.7).
- The real tools: `yara`, a Python virtual environment for sigma-cli, and sigma-cli's Splunk backend and Sysmon pipeline, installed once as shown below. Installing needs internet. Without it, read the captured outputs in this lesson instead: the worked examples that run `yara` or `sigma`, and Try it Parts 3 and 4, need the real tools.
- PyYAML, the Python module that reads YAML (`import yaml`). It comes from Ubuntu's `python3-yaml` package, which Ubuntu 24.04 installs by default. If a command here stops with `ModuleNotFoundError: No module named 'yaml'`, run the same command with `~/sigma-venv/bin/python3` in place of `python3` (sigma-cli's pySigma library installs PyYAML into that environment), or add `python3-yaml` with the `apt` line below.

The next command changes the system: run it in WSL2 or the lab guest only. `apt` asks for your sudo password.

```
sudo apt install yara python3-venv python3-yaml
```

Ubuntu 24.04 refuses `pip install` into the system Python, so sigma-cli gets its own virtual environment, as in [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6). These commands need no sudo:

**Linux**

```bash
# Make a Python virtual environment for sigma-cli in ~/sigma-venv
python3 -m venv ~/sigma-venv
# Install sigma-cli and pySigma into it, pinned (==) to the versions this lesson was tested with
~/sigma-venv/bin/pip install sigma-cli==4.0.1 pysigma==2.1.0
# Add the Splunk backend (converts rules to Splunk searches)
~/sigma-venv/bin/sigma plugin install splunk
# Add the Sysmon pipeline (maps generic fields to Sysmon's)
~/sigma-venv/bin/sigma plugin install sysmon
# Add the SQLite backend
~/sigma-venv/bin/sigma plugin install sqlite
```

This lesson's outputs came from yara 4.5.0 and sigma-cli 4.0.0 (pySigma 2.0.2, Splunk backend and Sysmon pipeline 3.0.0) on Ubuntu 24.04. On November 13, 2026, `pip` installed newer releases, sigma-cli 4.0.1 and pySigma 2.1.0 (with the same Splunk backend and Sysmon pipeline), and the converter printed the same search; a later release may word its messages differently. The SQLite backend that runs the rules for real later in this lesson was pySigma-backend-sqlite 2.1.1, installed with sigma-cli 4.0.1 and pySigma 2.1.0 on November 14, 2026. The install line pins sigma-cli 4.0.1 and pySigma 2.1.0, so a newer release can't change what you see. On December 18, 2026 that pinned install, with the Splunk backend 3.3.0, Sysmon pipeline 3.1.0 and SQLite backend 2.2.0 that `sigma plugin install` chose, printed the same search and the same test results as this lesson.

## What you'll be able to do

- Read and write a Sigma rule: log source, detection selections, modifiers and condition.
- Read and write a YARA rule with text and hex strings and a condition.
- Explain why broad YARA strings produce false matches, and tighten a rule against a set of benign files.
- Test a Sigma rule against positive and negative samples, and use failures to fix it.
- Explain detection-as-code and why rules belong in version control with their tests.

## Sigma and YARA

### The problem

Northstar's SOC has a detection for "Office application starts encoded PowerShell" written as a query for its current SIEM. If Northstar changes SIEMs, the detection has to be rewritten. If a partner organization wants to share it, they can't use it unless they run the same SIEM. And nobody can easily see what it's meant to catch, or prove that it still works after someone edits it.

### Sigma

A **Sigma rule** is a detection written in Sigma's open, YAML-based format, describing which log events to match in a way that tools can convert into many SIEMs' query languages. Its main parts:

- **Metadata:** `title`, a unique `id` (a UUID: a 128-bit identifier written as 32 hex digits in five groups separated by dashes; the specification asks for version 4, the random kind, and `python3 -c 'import uuid; print(uuid.uuid4())'` prints a new one), `status` (such as `experimental`, `test` or `stable`), `description`, `author`, `date` (in `YYYY-MM-DD` form in the current specification), `tags` (often ATT&CK IDs such as `attack.t1059.001`), `falsepositives` (known innocent causes), `level` (`informational`, `low`, `medium`, `high` or `critical`) and, after an edit, `modified` (the date of the last change).
- **`logsource`:** what kind of events the rule applies to, such as `category: process_creation` with `product: windows`. A conversion tool maps this to the right index, table or event ID in the target SIEM, for example Sysmon event ID 1.
- **`detection`:** named *selections*, each a set of field conditions that must all be true, and a `condition` that combines them. A list of values means any one may match. Field names can take modifiers after a `|`, such as `endswith`, `startswith` or `contains`. String values are case-insensitive unless a modifier says otherwise: the `cased` modifier makes a match case-sensitive, and regular expressions (the `re` modifier) are case-sensitive by default. In a plain value without a modifier, `*` matches any run of characters and `?` exactly one, so `'*\powershell.exe'` means the same as `endswith`. A backslash escapes a wildcard (`\*` is a literal star); before any other character it's just a backslash.

One modifier matters for this lesson's rule: `windash`, as in `CommandLine|windash|contains: ' -enc '`, also tries `/` and the dash-like characters en dash, em dash and horizontal bar in place of `-`, because Windows command-line flags can often be written with either. The community rule later in this lesson doesn't use it, and neither does Northstar's first rule.

The `sigma-cli` tool converts rules into a SIEM's language. Its documented usage is `sigma convert -t <backend> -p <pipeline> <rule or folder>`; for example, `sigma convert -t splunk -p sysmon rules/` turns rules into Splunk searches for Sysmon data, after `sigma plugin install splunk` and `sigma plugin install sysmon` install that backend and that pipeline. sigma-cli converts rules; it doesn't run them against events. It can also check them: `sigma check rules/` reads each rule and reports errors and validation issues without converting anything, the step a detection-as-code pipeline runs on every change. To run rules against events, the tests later in this lesson first use a small teaching evaluator that shows how matching works, then run the same tests through the real converter: sigma-cli's SQLite backend turns a rule into an SQL query, and a short loader runs that query over the sample events. Try it 3 runs the Splunk converter and the checker on the finished rule.

**YAML, briefly.** YAML is a text format for the same shapes JSON holds ([Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3)). A `key: value` line makes one entry of a dictionary, a line starting with `- ` is one item of a list, and indentation with spaces (never tabs) shows what belongs inside what: in the rule below, `selection_parent` belongs to `detection` because it's indented under it. Sigma's style puts string values in single quotes. Python reads YAML with the PyYAML module: `yaml.safe_load` turns a file into dictionaries and lists. Unlike `yaml.load`, it can't construct arbitrary Python objects, so it's the one to use on files you didn't write.

### YARA

A **YARA rule** is a rule in YARA's pattern-matching language that describes text or byte patterns, and a condition over them, used to identify or classify files or memory. A rule has a name, optional `meta`, a `strings` section, and a `condition`:

- Text strings in quotes, optionally with modifiers such as `nocase`; hex strings in braces, such as `{ 4D 5A }`; and regular expressions.
- A condition such as `any of them`, `all of them`, `2 of them`, `$a and $b`, `$mz at 0` (the bytes appear at offset 0), or `filesize < 200KB`.

The `yara` command runs rules against files: `yara rules.yar file` prints the name of each rule that matches. Sigma looks at events; YARA looks at content. They meet in the middle when, for example, an EDR runs YARA rules over files that a Sigma-detected process wrote.

This lesson uses yara 4.5.0 from Ubuntu's archive. VirusTotal, which maintains YARA, declared YARA-X 1.0, a rewrite in Rust, stable on June 4, 2025, and put the original YARA into maintenance mode: critical bug fixes and security patches only, no new features. YARA-X's command is `yr` (`yr scan rules.yar file`), and its rule language is the one you learn here; check its documentation for the differences before you move rules across. Module 26 covers YARA in depth.

### Detection as code

Both formats are text files, which makes **detection-as-code** possible: managing detection rules like software, kept in version control, reviewed through pull requests, tested automatically against known samples and deployed through a pipeline. It's [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7)'s git workflow and [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6)'s change control applied to detections. A rule change gets a review and a test run, and if a "small tweak" stops the rule catching anything, the tests say so before it reaches production.

### Worked example: reading a Sigma rule

Jordan Lee (`jlee`) writes Northstar's first Sigma rule for the alert you met in [SIEM, EDR, NDR and XDR](../14_Logging_SIEM_and_security_operations/14-03_siem-and-edr.md) (Lesson 14.3). The `id` is a random UUID generated for this lesson. The command after the rule loads it as YAML to confirm it parses and to show its main parts:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m15lab/rules && cd ~/m15lab/rules
# Write the Sigma rule: Word, Excel or Outlook starting PowerShell with an encoded command
cat > office-encoded-powershell.yml <<'EOF'
title: Office application starts encoded PowerShell
id: 3f6c2a9e-8b1d-4c57-9e2a-6d4f1b7c8a05
status: experimental
description: Detects Word, Excel or Outlook starting PowerShell with an encoded command, a common first step after a malicious document or email.
author: Northstar SOC
date: 2026-11-05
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
        CommandLine|contains:
            - ' -enc'
            - ' -EncodedCommand'
    condition: all of selection_*
falsepositives:
    - Office add-ins that start PowerShell legitimately
level: high
EOF
# Load the rule as YAML and print its title, level, log source, tags and detection parts (a quick syntax check)
python3 -c "
import yaml
r = yaml.safe_load(open('office-encoded-powershell.yml'))
print(r['title'], '|', r['level'], '|', r['logsource'])
print('tags:', r['tags'])
print('detection parts:', list(r['detection']))
"
```

```text
Office application starts encoded PowerShell | high | {'category': 'process_creation', 'product': 'windows'}
tags: ['attack.execution', 'attack.t1059.001']
detection parts: ['selection_parent', 'selection_child', 'condition']
```

Read the detection the way a SIEM would:

- `selection_parent` is true if `ParentImage` ends with any of the three Office programs.
- `selection_child` is true if `Image` ends with `\powershell.exe` *and* `CommandLine` contains `' -enc'` or `' -EncodedCommand'`, each with a space in front. The match ignores case, so `' -enc'` already covers `' -EncodedCommand'`; the second value only makes the intent clear. Fields within one selection are combined with AND; values in a list, with OR.
- `condition: all of selection_*` requires every selection whose name starts with `selection_` to be true.

The single quotes around values like `'\WINWORD.EXE'` matter in YAML: inside single quotes, a backslash is just a backslash.

### Check your understanding

1. What does the `logsource` section do, and why can't a SIEM use the rule without it?
2. In `selection_child`, how are the `Image` and `CommandLine` conditions combined, and how are the two `CommandLine` values combined?
3. Name two things detection-as-code gives a SOC that rules typed into a SIEM's web console don't.

## YARA and false matches

### The problem

YARA rules match bytes. They don't know what a file is for. A training document that warns staff about `AutoOpen` macros contains the same words as the macro it warns about. An administrator's script uses `powershell -enc` for good reasons. A file that starts with the two bytes `MZ` matches a "Windows executable" rule whether or not it's a program. Strings that are common in malware are often common everywhere.

### Why false matches happen

A YARA false match comes from two habits. **Strings that are too short or too common**, such as `powershell` or `-enc`, appear in benign files constantly. **Conditions that are too loose**, such as `any of them`, let one common string fire the rule. The fixes are the reverse: choose strings specific to the malicious use (a whole call, an unusual combination), require several of them together, and narrow with conditions such as file size or the bytes at a known offset.

The only way to find false matches is to run the rule over files you know are benign, ideally a large "goodware" collection from your own environment: documents, scripts and installers your organization really uses.

### Worked example: a first-draft rule

Northstar keeps a small test set: one known-bad macro (made up and harmless for this lesson: it's text, not a working document) and three known-good files. The `yara` command prints `rule file` for every rule that matches. It takes one target per run: a file, or a folder, whose files it scans in whatever order the folder lists them (add `-r` to include subfolders too). The loop below scans each sample in a fixed order instead.

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/rules
# Make folders for samples the rule should and shouldn't match
mkdir -p samples/bad samples/good
# Write a macro sample that starts encoded PowerShell (inert text, the rule should match)
cat > samples/bad/invoice-macro.txt <<'EOF'
Attribute VB_Name = "Module1"
Sub AutoOpen()
    Dim c As String
    c = "powershell -nop -w hidden -enc JABzAD0A"
    Shell c, vbHide
End Sub
EOF
# Write an admin script that uses encoded PowerShell legitimately (should not match)
cat > samples/good/admin-task.ps1 <<'EOF'
# Nightly report. Encoded so the quoting survives Task Scheduler.
powershell -enc VwByAGkAdABlAA==
Invoke-WebRequest https://intranet.lab.test/report -OutFile report.csv
EOF
# Write a training note that names the same words (should not match)
cat > samples/good/awareness-training.md <<'EOF'
Watch for documents whose macros use AutoOpen to run powershell -enc commands.
Report them to the SOC instead of enabling editing.
EOF
# Write a text file that starts with MZ like a Windows program (should not match)
printf 'MZ LAB PLACEHOLDER: two letters and some text, not a program\n' > samples/good/not-a-program.bin
# Write macro.yar: the first draft of the YARA rule
cat > macro.yar <<'EOF'
rule Macro_Encoded_PowerShell_v1
{
    meta:
        author = "Northstar SOC"
        description = "Document macro that starts encoded PowerShell (first draft)"
    strings:
        $auto = "AutoOpen" nocase
        $ps = "powershell" nocase
        $enc = "-enc" nocase
    condition:
        any of them
}

rule Windows_Executable_Header
{
    strings:
        $mz = { 4D 5A }
    condition:
        $mz at 0
}
EOF
# Scan each sample with the rule; yara prints the rule name and file for each match
for f in samples/bad/* samples/good/*; do yara macro.yar "$f"; done
```

```text
Macro_Encoded_PowerShell_v1 samples/bad/invoice-macro.txt
Macro_Encoded_PowerShell_v1 samples/good/admin-task.ps1
Macro_Encoded_PowerShell_v1 samples/good/awareness-training.md
Windows_Executable_Header samples/good/not-a-program.bin
```

The draft rule matched the macro, which is what it was for, and also both benign text files. The admin script contains `powershell -enc`; the training document contains `AutoOpen`, `powershell` and `-enc` in a sentence warning people about them. With `any of them`, one shared word was enough. Run across a real file share, this rule would bury the SOC.

The second rule shows a different false match. `{ 4D 5A }` is `MZ`, the first two bytes of a Windows executable, and `$mz at 0` matched `not-a-program.bin`, a text file that happens to start with `MZ`. A real executable check also looks at the PE header that the `MZ` header points to: in a Windows program, the number stored at offset 0x3C gives the file offset of the signature `PE` followed by two zero bytes. YARA's `pe` module (`import "pe"` at the top of the rule file, then `pe.is_pe` in a condition) does that check for you. Two bytes alone prove very little.

### Worked example: a tighter rule

The second draft uses strings specific to the macro's behavior (the `Sub AutoOpen` procedure, the `vbHide` window style, PowerShell, and ` -enc ` with spaces) and requires all of them, in a file under 200 KB:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/rules
# Write macro-v2.yar: the second version, which needs the macro parts too
cat > macro-v2.yar <<'EOF'
rule Macro_Encoded_PowerShell_v2
{
    meta:
        author = "Northstar SOC"
        description = "Document macro that starts encoded PowerShell"
    strings:
        $auto = "Sub AutoOpen" nocase
        $hide = "vbHide" nocase
        $ps = "powershell" nocase
        $enc = " -enc " nocase
    condition:
        filesize < 200KB and all of them
}
EOF
# Scan each sample with version 2
for f in samples/bad/* samples/good/*; do yara macro-v2.yar "$f"; done
```

```text
Macro_Encoded_PowerShell_v2 samples/bad/invoice-macro.txt
```

Now only the macro matches. The training document lacks `Sub AutoOpen` and `vbHide`; the admin script lacks the macro parts entirely. The cost is the other side of [Measuring a detection: precision and recall](15-03_precision-and-recall.md) (Lesson 15.3)'s trade-off: requiring four specific strings makes the rule easier to evade, as Try it 2 shows. A YARA rule always balances specific enough not to match goodware against general enough to catch variants.

### Check your understanding

4. Why did `awareness-training.md` match the first draft, and which change in the second draft stopped it?
5. A colleague's YARA rule treats `$mz at 0` alone as proof a file is a Windows program. Explain why that test is weak.

## Testing a Sigma rule against positive and negative samples

### The problem

A Sigma rule can look right and still be wrong in either direction: it can miss the attack variant you didn't think of, or fire on an add-in that does something similar. Reading the YAML won't tell you which. Running it against events you know the answer for will.

### Positive and negative samples

A **positive sample** is an example event or file that a detection must match, such as a recorded instance of the attack or a safe reproduction of it. A **negative sample** is an example of legitimate activity that a detection must not match, especially activity that looks similar to the attack. A rule's test suite is both sets. Positives measure recall on known cases; negatives guard precision. Every time a rule produces a false positive in production, the event that caused it becomes a new negative sample, and every missed attack becomes a new positive, so the suite grows from real experience.

Good negatives are the hard cases: the same parent process doing something harmless, the same command-line flag in an innocent context, an administrator doing the attack's action on purpose. Easy negatives prove nothing.

### Worked example: running the tests

Northstar's samples are made-up Sysmon process-creation events: three positives (Word, Outlook and Excel starting encoded PowerShell, one in capital letters) and four negatives, including an Excel add-in that runs `Get-Content ... -Encoding UTF8` and an administrator running encoded PowerShell from Explorer. The sample files are JSON lines (`.jsonl`): one JSON object per line, one event per object, so a script can read them a line at a time and turn each line into a dictionary with `json.loads`. Inside a JSON string a backslash is written twice, so `"C:\\Windows\\explorer.exe"` is the path `C:\Windows\explorer.exe`. A teaching evaluator, `sigmatest.py`, applies the rule's detection to each event and reports PASS when it gets the expected answer:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/rules
# Write positives.jsonl: three process events the rule must match (sample data)
cat > positives.jsonl <<'EOF'
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -nop -w hidden -enc JABzAD0A"}
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell -EncodedCommand SQBFAFgA"}
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\POWERSHELL.EXE", "CommandLine": "POWERSHELL -ENC JABjAD0A"}
EOF
# Write negatives.jsonl: four look-alike events it must not match (sample data)
cat > negatives.jsonl <<'EOF'
{"EventID": 1, "ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell -enc RwBlAHQALQBEAGEAdABlAA=="}
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "Image": "C:\\Windows\\splwow64.exe", "CommandLine": "splwow64.exe 8192"}
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -NoProfile -Command Get-Content report.csv -Encoding UTF8"}
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -File \"C:\\Program Files\\CRM\\sync.ps1\""}
EOF
# Write sigmatest.py: a small Sigma evaluator that tests a rule against the positives and negatives and prints PASS or FAIL for each
cat > sigmatest.py <<'EOF'
#!/usr/bin/env python3
"""Test a Sigma rule against positive and negative samples (teaching evaluator).
Supports field|contains, |startswith, |endswith, |all, value lists (any one matches),
and conditions with and, or, not, parentheses, 'all of NAME*', '1 of NAME*' and 'them'.
Real Sigma has more; use sigma-cli and a real backend for production rules.
Usage: sigmatest.py RULE.yml positives.jsonl negatives.jsonl"""
import fnmatch, json, ntpath, re, sys
import yaml

def value_match(actual, expected, mods):
    a, e = str(actual).lower(), str(expected).lower()   # Sigma strings are case-insensitive
    if 'contains' in mods:
        return e in a
    if 'startswith' in mods:
        return a.startswith(e)
    if 'endswith' in mods:
        return a.endswith(e)
    return a == e

def selection_match(selection, event):
    for key, expected in selection.items():
        field, *mods = key.split('|')
        if field not in event:
            return False
        values = expected if isinstance(expected, list) else [expected]
        hits = [value_match(event[field], v, mods) for v in values]
        if not (all(hits) if 'all' in mods else any(hits)):
            return False
    return True

def matches(detection, event):
    results = {name: selection_match(sel, event)
               for name, sel in detection.items() if name != 'condition'}
    def quantified(m):
        how, pattern = m.group(1), m.group(2)
        if pattern == 'them':
            names = [k for k in results if not k.startswith('_')]
        else:
            names = [k for k in results if fnmatch.fnmatch(k, pattern)]
        hits = [results[k] for k in names]
        return str(all(hits) if how == 'all' else sum(hits) >= int(how))
    expr = re.sub(r'\b(all|\d+) of ([\w*]+)', quantified, detection['condition'])
    words = re.findall(r'\(|\)|\w+', expr)
    python = ' '.join(w if w in ('and', 'or', 'not', '(', ')', 'True', 'False') else str(results[w])
                      for w in words)
    return eval(python, {'__builtins__': {}})

rule = yaml.safe_load(open(sys.argv[1]))
print('rule: %s' % rule['title'])
failed = 0
for path, want in ((sys.argv[2], True), (sys.argv[3], False)):
    for line in open(path):
        event = json.loads(line)
        got = matches(rule['detection'], event)
        ok = got == want
        failed += not ok
        print('  %s  %-8s %-12s -> %-15s %s' % ('PASS' if ok else 'FAIL', 'positive' if want else 'negative',
              ntpath.basename(event['ParentImage']), ntpath.basename(event['Image']), event['CommandLine'][:48]))
print('%d failed' % failed)
sys.exit(1 if failed else 0)
EOF
# Test the rule
python3 sigmatest.py office-encoded-powershell.yml positives.jsonl negatives.jsonl
```

```text
rule: Office application starts encoded PowerShell
  PASS  positive WINWORD.EXE  -> powershell.exe  powershell.exe -nop -w hidden -enc JABzAD0A
  PASS  positive OUTLOOK.EXE  -> powershell.exe  powershell -EncodedCommand SQBFAFgA
  PASS  positive EXCEL.EXE    -> POWERSHELL.EXE  POWERSHELL -ENC JABjAD0A
  PASS  negative explorer.exe -> powershell.exe  powershell -enc RwBlAHQALQBEAGEAdABlAA==
  PASS  negative WINWORD.EXE  -> splwow64.exe    splwow64.exe 8192
  FAIL  negative EXCEL.EXE    -> powershell.exe  powershell.exe -NoProfile -Command Get-Content r
  PASS  negative OUTLOOK.EXE  -> powershell.exe  powershell.exe -File "C:\Program Files\CRM\sync.
1 failed
```

Six passes and one failure. The rule matches all three positives, including the capital-letter one, because Sigma values are case-insensitive. But it also matches a negative: the Excel add-in's ` -Encoding UTF8`, because the value ` -enc` is contained in ` -Encoding`. That's a false positive nobody would have spotted by reading the rule. In production it would have fired every time that add-in ran.

**How the teaching evaluator works.** Read `sigmatest.py` from the bottom up. The main loop reads each sample file line by line, turns each line into a dictionary with `json.loads`, asks `matches` for True or False, and compares that with the answer the file stands for (True for positives, False for negatives). `failed += not ok` adds 1 for each wrong answer, because Python counts True as 1. Each result line uses `%`-formatting: `%-8s` pads a value with spaces to 8 characters, left-aligned, so the columns line up. `ntpath.basename` keeps the last part of a Windows path, and `[:48]` cuts the command line to 48 characters. The script exits with status 1 if any test failed, so an automated test run can stop on it.

`selection_match` handles one selection. `field, *mods = key.split('|')` splits a key such as `CommandLine|contains` at each `|`: the first piece goes into `field`, the rest into the list `mods`. A missing field means no match. Each value is checked with `value_match`, which lowercases both sides and applies `contains`, `startswith` or `endswith` (exact equality with none of them), and the selection needs any one value to hit, or all of them with `|all`.

`matches` scores every named selection, then rewrites the condition. `re.sub` with a function replaces each `all of X` or `1 of X` with `True` or `False`: `fnmatch` matches selection names against the `*` pattern, and `them` leaves out names starting with `_`, as the specification says. Each remaining selection name is swapped for its `True` or `False`, and Python's `eval` works out the answer. [Injection: when data becomes code](../08_Scripting_automation_and_version_control/08-05_injection.md) (Lesson 8.5) warned that `eval` turns data into code. Here only `True`, `False`, `and`, `or`, `not` and brackets can reach it (any other word is looked up as a selection name, and an unknown name stops the script with a `KeyError`), and `{'__builtins__': {}}` gives the expression no functions to call. It's a teaching shortcut: real tools parse the condition properly.

**Where the teaching evaluator differs from real Sigma.** Don't carry these habits over to real rules:

- In real Sigma, `*` and `?` in a plain value are wildcards. Here they're ordinary characters, so `Image: '*\powershell.exe'` never matches. Use `endswith`, `startswith` and `contains` with this tool.
- A modifier it doesn't know, such as `re`, `cased`, `windash` or `exists`, is silently ignored: `|re` becomes a plain equality test and `|cased` stays case-insensitive. pySigma, the library behind sigma-cli, stops with an error on a modifier it doesn't know.
- A pattern that matches no selection, such as a misspelled `all of selecton_*`, counts as True here, so the rule matches every event and only the negatives show the mistake. pySigma refuses such a condition.
- It accepts `2 of X`. The specification defines only `1 of` and `all of`.

### Worked example: the same tests through the real converter

A teaching evaluator is only as right as the person who wrote it. To check it, run the same samples through pySigma, the library real pipelines use. sigma-cli has no command that runs a rule against events, but its SQLite backend converts a rule into a query on a table named `logs`, and SQLite is built into Python. `sigmasql.py` loads every sample event into a table in memory, with one column per field and a `row_id` so it knows which events matched, runs the converted query, and grades each event the same way `sigmatest.py` does:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/rules
# Write sigmasql.py: loads the samples into an SQLite table named logs, runs a converted rule's query and grades each event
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
# Convert the rule to an SQLite query with sigma-cli (-t = target backend)
~/sigma-venv/bin/sigma convert -t sqlite office-encoded-powershell.yml > office-encoded-powershell.sql
# Show the query
cat office-encoded-powershell.sql
# Grade the converted query on the same samples
python3 sigmasql.py office-encoded-powershell.sql positives.jsonl negatives.jsonl
```

```text
Parsing Sigma rules
SELECT * FROM logs WHERE (ParentImage LIKE '%\\WINWORD.EXE' ESCAPE '\' OR ParentImage LIKE '%\\EXCEL.EXE' ESCAPE '\' OR ParentImage LIKE '%\\OUTLOOK.EXE' ESCAPE '\') AND (Image LIKE '%\\powershell.exe' ESCAPE '\' AND (CommandLine LIKE '% -enc%' ESCAPE '\' OR CommandLine LIKE '% -EncodedCommand%' ESCAPE '\'))
  PASS  positive WINWORD.EXE  -> powershell.exe  powershell.exe -nop -w hidden -enc JABzAD0A
  PASS  positive OUTLOOK.EXE  -> powershell.exe  powershell -EncodedCommand SQBFAFgA
  PASS  positive EXCEL.EXE    -> POWERSHELL.EXE  POWERSHELL -ENC JABjAD0A
  PASS  negative explorer.exe -> powershell.exe  powershell -enc RwBlAHQALQBEAGEAdABlAA==
  PASS  negative WINWORD.EXE  -> splwow64.exe    splwow64.exe 8192
  FAIL  negative EXCEL.EXE    -> powershell.exe  powershell.exe -NoProfile -Command Get-Content r
  PASS  negative OUTLOOK.EXE  -> powershell.exe  powershell.exe -File "C:\Program Files\CRM\sync.
1 failed
```

The picture lines the rule up with the query the converter wrote, piece by piece.

![Northstar's first Sigma rule on the left and the SQLite query sigma-cli wrote for it on the right, matched piece by piece. selection_parent, ParentImage ends with WINWORD.EXE, EXCEL.EXE or OUTLOOK.EXE, becomes three LIKE patterns with a percent sign in front, joined with OR. selection_child's Image ending with powershell.exe becomes one more LIKE with a leading percent sign, and CommandLine contains -enc or -EncodedCommand becomes LIKE patterns with a percent sign on both sides, joined with OR. The condition all of selection_* becomes AND between the two groups. LIKE ignores case for ASCII letters, so it keeps Sigma's case-insensitive default.](assets/15-04-sigma-to-sql.svg)

`Parsing Sigma rules` goes to the error stream, so it reaches your screen and not the `.sql` file. **The real converter gives the same seven answers as the teaching evaluator, including the same false positive.** `contains` became `LIKE '% -enc%'`, where `%` stands for any run of characters, so ` -Encoding` matches; `endswith` became a `%` at the front only. SQLite's `LIKE` ignores case for ASCII letters, which matches Sigma's case-insensitive default, and `ESCAPE '\'` makes `\\` in the pattern stand for one literal backslash. One limit: SQLite's `LIKE` is case-sensitive for letters outside ASCII, so a rule that must match accented or non-Latin text needs testing in the real SIEM. The two tools agree here; Try it 4 finds a case where they don't.

### Worked example: fixing the rule and re-testing

The fix is to match the flag as a whole word: ` -enc ` with a space after it, plus the other forms seen in the positives and common abbreviations. The second version records the change in `modified`:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/rules
# Write version 2 of the Sigma rule
cat > office-encoded-powershell-v2.yml <<'EOF'
title: Office application starts encoded PowerShell
id: 3f6c2a9e-8b1d-4c57-9e2a-6d4f1b7c8a05
status: experimental
description: Detects Word, Excel or Outlook starting PowerShell with an encoded command, a common first step after a malicious document or email.
author: Northstar SOC
date: 2026-11-05
modified: 2026-11-05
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
        CommandLine|contains:
            - ' -enc '
            - ' -EncodedCommand '
            - ' -e '
            - ' -ec '
    condition: all of selection_*
falsepositives:
    - Office add-ins that start PowerShell legitimately
level: high
EOF
# Test version 2
python3 sigmatest.py office-encoded-powershell-v2.yml positives.jsonl negatives.jsonl
```

```text
rule: Office application starts encoded PowerShell
  PASS  positive WINWORD.EXE  -> powershell.exe  powershell.exe -nop -w hidden -enc JABzAD0A
  PASS  positive OUTLOOK.EXE  -> powershell.exe  powershell -EncodedCommand SQBFAFgA
  PASS  positive EXCEL.EXE    -> POWERSHELL.EXE  POWERSHELL -ENC JABjAD0A
  PASS  negative explorer.exe -> powershell.exe  powershell -enc RwBlAHQALQBEAGEAdABlAA==
  PASS  negative WINWORD.EXE  -> splwow64.exe    splwow64.exe 8192
  PASS  negative EXCEL.EXE    -> powershell.exe  powershell.exe -NoProfile -Command Get-Content r
  PASS  negative OUTLOOK.EXE  -> powershell.exe  powershell.exe -File "C:\Program Files\CRM\sync.
0 failed
```

All seven pass. This is the detection-as-code loop: a failing test showed the problem, the rule changed, and the same tests prove the fix without breaking the positives. In a real repository both the rule and its samples are committed together, and the tests run on every change.

Compare that with the community. SigmaHQ's public rule "Suspicious Execution of Powershell with Base64" matches ` -e `, ` -en `, ` -enc `, ` -enco` and ` -ec `, and includes a filter that excludes command lines containing ` -Encoding `: the same false positive this test just found, fixed the other way. It also matches `\pwsh.exe`, the PowerShell 7 executable, which this rule would miss. The test suite is only as good as its samples, though. PowerShell accepts shortened forms of parameter names, and the community rule lists forms this one doesn't. Try it 1 adds one as a positive.

### Check your understanding

6. Why didn't the capital-letter positive (`POWERSHELL -ENC`) need its own value in the rule?
7. The administrator's encoded command from Explorer is a negative sample. What does it test, and what would it mean if the rule matched it?
8. The rule passes all its tests. Name one reason it could still miss real attacks, and how you'd find out.

## Common mistakes

**Testing only positives.** A rule that catches the attack has passed half its test. Without hard negatives you learn about its false positives from the SOC.

**Matching on short, common strings.** `-enc`, `powershell`, `cmd` and `MZ` appear in legitimate content everywhere. Match whole flags, combinations and context.

**Using `any of them` by default.** It lets the weakest string fire the rule. Start from `all of them` or `N of them` and loosen only with evidence.

**Forgetting case and encoding.** Sigma values are case-insensitive by default, YARA text strings are case-sensitive unless marked `nocase`, and text in Windows files is often UTF-16 (YARA's `wide` modifier). Test with the forms attackers actually use.

**Editing rules without re-running the tests.** A one-character change can turn a rule's recall to zero. Keep rules and samples together in version control and run the tests on every change.

## Try it

This exercise takes about 45 minutes. Work in `~/m15lab/rules` for every part. The parts reuse files the worked examples made there: `office-encoded-powershell-v2.yml`, `positives.jsonl`, `negatives.jsonl`, `sigmatest.py`, `macro-v2.yar` and the `samples` folder. If any is missing, or you want a clean start after running a part twice, re-run the lesson's code blocks in order, from "Worked example: reading a Sigma rule" onward: each block recreates its files. If `python3` stops with `ModuleNotFoundError: No module named 'yaml'`, use `~/sigma-venv/bin/python3` in its place (see Before you start).

**Part 1: Cover a flag variant the rule misses**

Purpose: see a positive sample expose a gap, fix the rule, and prove the fix didn't break the negatives.

Do: append one positive event with `>>` (two `>` characters add to the end of a file; one `>` would replace it), then re-run the tests on the second version of the rule:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/rules
# Append a new positive that uses -en (>> appends)
echo '{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell -nop -en JABzAD0A"}' >> positives.jsonl
# Test version 2 against it
python3 sigmatest.py office-encoded-powershell-v2.yml positives.jsonl negatives.jsonl
```

Expected: one FAIL line, for the new positive, and `1 failed`. Which value is missing from the rule?

Do: make a third version of the rule with ` -en ` added to the `CommandLine|contains` list, without hand-editing the YAML. `sed "s/old/new/" file` prints the file with `old` replaced by `new` on each line where it appears. Here `&` stands for the matched text and `\n` starts a new line, so the ` -ec ` line is kept and an ` -en ` line with the same indentation is added under it. `grep` then shows the five values (`-e` tells `grep` that the pattern, which starts with `-`, is a pattern and not an option), and the tests run again:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/rules
# Make version 3: after the " -ec " line, add a " -en " line with the same indent (& = the matched text, \n = new line)
sed "s/- ' -ec '/&\n            - ' -en '/" office-encoded-powershell-v2.yml > office-encoded-powershell-v3.yml
# Show the value lines with their line numbers (-e because the pattern starts with -)
grep -n -e "- ' -" office-encoded-powershell-v3.yml
# Test version 3
python3 sigmatest.py office-encoded-powershell-v3.yml positives.jsonl negatives.jsonl
```

```text
23:            - ' -enc '
24:            - ' -EncodedCommand '
25:            - ' -e '
26:            - ' -ec '
27:            - ' -en '
rule: Office application starts encoded PowerShell
  PASS  positive WINWORD.EXE  -> powershell.exe  powershell.exe -nop -w hidden -enc JABzAD0A
  PASS  positive OUTLOOK.EXE  -> powershell.exe  powershell -EncodedCommand SQBFAFgA
  PASS  positive EXCEL.EXE    -> POWERSHELL.EXE  POWERSHELL -ENC JABjAD0A
  PASS  positive WINWORD.EXE  -> powershell.exe  powershell -nop -en JABzAD0A
  PASS  negative explorer.exe -> powershell.exe  powershell -enc RwBlAHQALQBEAGEAdABlAA==
  PASS  negative WINWORD.EXE  -> splwow64.exe    splwow64.exe 8192
  PASS  negative EXCEL.EXE    -> powershell.exe  powershell.exe -NoProfile -Command Get-Content r
  PASS  negative OUTLOOK.EXE  -> powershell.exe  powershell.exe -File "C:\Program Files\CRM\sync.
0 failed
```

Expected: `grep` lists five values, the last one ` -en `, all at the same indentation. All eight tests PASS and the last line is `0 failed`.

If it differs: two FAIL lines for the same event mean you appended it twice: re-run the "Worked example: running the tests" block to recreate `positives.jsonl`, then this part. If `grep` shows no ` -en ` line, or one indented differently, run the `sed` line again exactly as printed (the `>` overwrites the old copy); a YAML list item must line up with the items above it. If a negative now FAILs, the new value matches an innocent command line: find the negative whose command line contains it.

**Part 2: Tighten, then loosen, a YARA rule with evidence**

Purpose: see a tight YARA rule miss a simple variant, loosen it, and check the looser rule against the goodware again.

Do: `sed 's/vbHide/0/'` writes a copy of the macro with `vbHide` replaced by `0` (both hide the window). Scan everything with the second rule:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/rules
# Make a variant of the bad macro with vbHide replaced by 0
sed 's/vbHide/0/' samples/bad/invoice-macro.txt > samples/bad/invoice-macro-2.txt
# Scan every sample with version 2
for f in samples/bad/* samples/good/*; do yara macro-v2.yar "$f"; done
```

Expected: the answers give what the real run printed. Is `invoice-macro-2.txt` in the list?

Do: write a third version that needs any three of the four strings, and scan the same files:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/rules
# Write macro-v3.yar: needs any three of the four strings
cat > macro-v3.yar <<'EOF'
rule Macro_Encoded_PowerShell_v3
{
    meta:
        author = "Northstar SOC"
        description = "Document macro that starts encoded PowerShell (three of four strings)"
    strings:
        $auto = "Sub AutoOpen" nocase
        $hide = "vbHide" nocase
        $ps = "powershell" nocase
        $enc = " -enc " nocase
    condition:
        filesize < 200KB and 3 of them
}
EOF
# Scan every sample with version 3
for f in samples/bad/* samples/good/*; do yara macro-v3.yar "$f"; done
```

```text
Macro_Encoded_PowerShell_v3 samples/bad/invoice-macro-2.txt
Macro_Encoded_PowerShell_v3 samples/bad/invoice-macro.txt
```

Expected: both files in `samples/bad` match `Macro_Encoded_PowerShell_v3`, and no file in `samples/good` does.

If it differs: if a good file matches, run `yara -s macro-v3.yar` on that file to see which three strings it contains, and pick a more specific string. `yara: command not found` means yara isn't installed: install it (Before you start) or read the captured results in the answers.

**Part 3: Run the real tools**

Purpose: confirm real YARA agrees with the worked example and see where each string sits, see what the Sigma converter does with the rule, and validate the rules the way a detection-as-code pipeline would.

Do: `yara -s` also prints each matched string and its offset. `sigma convert` turns the Sigma rule into a Splunk search for Sysmon data, and `sigma check` reads rules and reports errors and validation issues without converting them:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/rules
# Scan the bad macro and show which strings matched and where (-s)
yara -s macro-v2.yar samples/bad/invoice-macro.txt
# Convert version 2 to a Splunk search, with the Sysmon field mapping (-p = pipeline)
~/sigma-venv/bin/sigma convert -t splunk -p sysmon office-encoded-powershell-v2.yml
# Check both rule versions for errors and style issues
~/sigma-venv/bin/sigma check office-encoded-powershell-v2.yml office-encoded-powershell-v3.yml
```

The `sigma check` output:

```text
Parsing Sigma rules
Parsing Sigma rules
Checking Sigma rules
=== Issues ===
issue=IdentifierCollisionIssue severity=high description=Rule identifier used by multiple rules rule=/home/analyst/m15lab/rules/office-encoded-powershell-v2.yml, /home/analyst/m15lab/rules/office-encoded-powershell-v3.yml identifier=3f6c2a9e-8b1d-4c57-9e2a-6d4f1b7c8a05
issue=DuplicateTitleIssue severity=high description=Rule title used by multiple rules rule=/home/analyst/m15lab/rules/office-encoded-powershell-v2.yml, /home/analyst/m15lab/rules/office-encoded-powershell-v3.yml title=Office application starts encoded PowerShell

=== Summary ===
Found 0 errors, 0 condition errors and 2 issues.
No rule errors found.
No condition errors found.

Validation issue summary:
+-------+--------------------------+----------+----------------------------------------+
| Count | Issue                    | Severity | Description                            |
+-------+--------------------------+----------+----------------------------------------+
| 1     | IdentifierCollisionIssue | HIGH     | Rule identifier used by multiple rules |
| 1     | DuplicateTitleIssue      | HIGH     | Rule title used by multiple rules      |
+-------+--------------------------+----------+----------------------------------------+
```

Expected: `yara -s` prints the rule name and file, then one line per string in the form `offset:$name: matched text`. Offsets are hex: `0x1e` is 30, so that string starts 30 bytes into the file. The answers give what the real run printed for the first two commands. At which offsets did YARA find the four strings? In the Splunk search, what became of `logsource`, and how are the two selections combined? Did `sigma check` report any issue?

If it differs: `No such file or directory` for `~/sigma-venv/bin/sigma` means sigma-cli isn't installed; install it (Before you start, needs internet) or read the captured results in the answers. `The pipeline 'sysmon' was not found` means the Sysmon plugin is missing: run `~/sigma-venv/bin/sigma plugin install sysmon`. A sigma-cli or pySigma newer than 4.0.1 and 2.1.0 may word its messages differently.

**Part 4: Decide which gap to close first**

Purpose: practice the detection engineer's decision: two gaps, time to close one before this week's rule release, and a note to the SOC lead.

Do: two new positives from threat reports: Word starting PowerShell 7 (`pwsh.exe`), and Excel starting PowerShell with the flag written `/enc`. Save them in their own file and test the third version of the rule:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/rules
# Write new-positives.jsonl: two more positives, pwsh.exe and /enc (sample data)
cat > new-positives.jsonl <<'EOF'
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "Image": "C:\\Program Files\\PowerShell\\7\\pwsh.exe", "CommandLine": "pwsh -nop -enc JABzAD0A"}
{"EventID": 1, "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell -nop /enc JABjAD0A"}
EOF
# Test version 3 against them
python3 sigmatest.py office-encoded-powershell-v3.yml new-positives.jsonl negatives.jsonl
```

```text
rule: Office application starts encoded PowerShell
  FAIL  positive WINWORD.EXE  -> pwsh.exe        pwsh -nop -enc JABzAD0A
  FAIL  positive EXCEL.EXE    -> powershell.exe  powershell -nop /enc JABjAD0A
  PASS  negative explorer.exe -> powershell.exe  powershell -enc RwBlAHQALQBEAGEAdABlAA==
  PASS  negative WINWORD.EXE  -> splwow64.exe    splwow64.exe 8192
  PASS  negative EXCEL.EXE    -> powershell.exe  powershell.exe -NoProfile -Command Get-Content r
  PASS  negative OUTLOOK.EXE  -> powershell.exe  powershell.exe -File "C:\Program Files\CRM\sync.
2 failed
```

Expected: both new positives FAIL and the four negatives PASS. Now decide: which gap would you close first, what exact change would you make to the rule, how would you prove it works, and what would you tell the SOC lead, in two or three sentences, about what the rule does and doesn't catch this week? Remember what the teaching evaluator does with modifiers it doesn't know.

Do: once you've written your note, test both fixes. The fourth version adds `\pwsh.exe` to the `Image` list and the `windash` modifier to `CommandLine`. Run it through the teaching evaluator, then convert it and run the real query; `grep -o` prints only the part of a line that matches, one match per line, and `wc -l` counts them: here, every form of the `enc` flag the converter wrote:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/rules
# Write version 4 of the Sigma rule
cat > office-encoded-powershell-v4.yml <<'EOF'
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
# Join both positive files into one
cat positives.jsonl new-positives.jsonl > all-positives.jsonl
# Test version 4 and show only the summary line
python3 sigmatest.py office-encoded-powershell-v4.yml all-positives.jsonl negatives.jsonl | tail -1
# Convert version 4 to an SQLite query
~/sigma-venv/bin/sigma convert -t sqlite office-encoded-powershell-v4.yml > office-encoded-powershell-v4.sql
# Count the LIKE patterns for "enc" in the query (-o prints each match on its own line)
grep -o "LIKE '% [^ ]*enc %'" office-encoded-powershell-v4.sql | wc -l
# Grade the converted query and show only the summary line
python3 sigmasql.py office-encoded-powershell-v4.sql all-positives.jsonl negatives.jsonl | tail -1
```

```text
1 failed
Parsing Sigma rules
5
0 failed
```

Expected: the teaching evaluator still reports `1 failed`, and the real query `0 failed`. Which positive does the teaching evaluator still fail, and why? Open `office-encoded-powershell-v4.sql` and find the five forms of ` -enc `: what comes before `enc` in each?

If it differs: if `office-encoded-powershell-v3.yml` is missing, do Part 1 first, or test `office-encoded-powershell-v2.yml` instead: neither new event contains ` -en `, so both versions give the same result for them.

## Summary

- Sigma is an open YAML format for log detections: metadata, a log source, named selections with field modifiers, and a condition. Tools such as sigma-cli convert it to SIEM queries.
- YARA describes text and byte patterns plus a condition, for files and memory.
- YARA false matches come from short, common strings and loose conditions. Tighten with specific strings, combinations and size or offset conditions, and test against benign files.
- Test every rule against positive samples (must match) and negative samples (must not), especially hard negatives.
- Detection-as-code keeps rules and their samples in version control, reviewed and tested on every change.

### Key terms

- **Sigma rule:** A detection written in Sigma's open, YAML-based format, describing which log events to match in a way tools can convert into many SIEMs' query languages.
- **YARA rule:** A rule in YARA's pattern-matching language that describes text or byte patterns, and a condition over them, used to identify or classify files or memory.
- **Detection-as-code:** Managing detection rules like software: in version control, reviewed, tested automatically against known samples and deployed through a pipeline.
- **Positive sample:** An example event or file that a detection must match.
- **Negative sample:** An example of legitimate activity that a detection must not match.

## Check your answers

1. **It says what kind of events the rule applies to** (here, Windows process creation). A converter uses it to map the rule to the right index, table or event ID and field names in the target SIEM. Without it, the SIEM wouldn't know which events to search.
2. **`Image` and `CommandLine` are combined with AND** (fields in one selection must all match). **The two `CommandLine` values are combined with OR** (any value in a list may match).
3. Any two of: **a history of every change and who made it; review before a rule goes live; automatic tests that prove it still catches its samples; the same rule deployable to several tools; easy sharing.**
4. **It contained `AutoOpen`, `powershell` and `-enc` in a warning sentence,** and `any of them` needed only one. The second draft requires all four strings, including `Sub AutoOpen` and `vbHide`, which only appear in actual macro code.
5. **Because it checks only two bytes.** Any file can start with `MZ`, like the text file here. A real executable has a PE header at an offset given in the `MZ` header, and a better rule checks for that too.
6. **Because Sigma string values are case-insensitive by default,** so `' -enc '` matches `-ENC`.
7. **It tests that the rule depends on the Office parent,** not just on encoded PowerShell. Encoded PowerShell from Explorer is ordinary administration at Northstar. If the rule matched it, `selection_parent` would be broken (or missing from the condition), and the rule would fire on every administrator.
8. For example: **attackers use a flag variant or parent process not in the samples,** or launch `pwsh.exe` or a renamed copy of `powershell.exe`, or the field names differ in the real logs. You find out by adding new positive samples from threat reports and adversary emulation ([Testing detections with adversary emulation](15-05_adversary-emulation.md) (Lesson 15.5)), and from investigations of misses.

**Try it answers.**

1. The real run printed `FAIL  positive WINWORD.EXE  -> powershell.exe  powershell -nop -en JABzAD0A` and `1 failed`: the list has ` -e `, ` -enc ` and ` -ec ` but not ` -en `. The third version adds ` -en `, and your second run in Part 1 shows all eight tests passing, because none of the four negatives contains ` -en ` as a separate word.
2. The real run printed only `Macro_Encoded_PowerShell_v2 samples/bad/invoice-macro.txt`: **the variant is missed,** because `vbHide` is required. `3 of them` still needs three specific strings: the variant has `Sub AutoOpen`, `powershell` and ` -enc `, so the third version matches it, while the training document and the admin script each contain only `powershell` and ` -enc `, so they stay unmatched; your Part 2 output shows it. Don't replace `vbHide` with `"Shell" nocase`: it's found inside every `powershell`, so it adds nothing. The cost of `3 of them` is that any three strings now fire the rule, so keep adding goodware and re-running.
3. The real run printed `Macro_Encoded_PowerShell_v2 samples/bad/invoice-macro.txt`, then one line per string: `$auto` at `0x1e` (byte 30), `$ps` at `0x4a`, `$enc` at `0x63` and `$hide` at `0x80`.

    **Real YARA agrees with the worked example,** and `-s` adds where each string sits, which is what you'd quote in a report.

    The converter printed `Parsing Sigma rules` on its error stream and one search, which starts `EventID=1 (ParentImage IN (` and contains `Image="*\\powershell.exe"`. **The Sysmon pipeline turned `logsource` into `EventID=1`,** Sysmon's process-creation event. `endswith` became a leading `*`, `contains` a `*` on both sides, each list became `IN (...)`, and `all of selection_*` became groups side by side, which Splunk combines with AND. Converting the third version the same way adds ` -en ` to the `CommandLine` list.

    `sigma check` converts nothing: any issue it lists is something to fix before the rule is merged, which is why a detection-as-code pipeline runs it on every pull request. The real run reported no errors and two HIGH issues, `IdentifierCollisionIssue` and `DuplicateTitleIssue`, because the two files share one `id` and one `title`: version 3 is a revision of version 2.

    In a repository the revision replaces the old file and git keeps the history, so only one file with that `id` exists.
4. **Close the `pwsh.exe` gap first.** The change is small (make `Image|endswith` a list with `'\powershell.exe'` and `'\pwsh.exe'`, as the community rule does), the teaching evaluator can prove it with the new positive, and the existing negatives still guard precision. The `/enc` gap needs `CommandLine|windash|contains`, which `sigmatest.py` silently ignores, so its test still fails there even with the right fix. The last step of Part 4 proves it for real: `sigmatest.py` still fails the `/enc` positive (`1 failed`), while the converted query writes each flag five ways, with a hyphen, a slash, an en dash, an em dash and a horizontal bar, as the specification defines `windash`, and passes every test (`0 failed`). Before you ship a fix that uses a modifier your quick tool doesn't support, run the real tests. To the SOC lead, something like: "The Office-to-encoded-PowerShell rule catches `powershell.exe` with `-e`, `-en`, `-enc`, `-ec` and `-EncodedCommand`. This week's change adds PowerShell 7 (`pwsh.exe`). It doesn't yet catch flags written with `/`, so a quiet rule doesn't mean no `/enc` attack happened; that fix follows once it's tested."

## Sources and further reading

Sources and facts checked as of November 5, 2026; tool versions and converter output checked November 8, 2026; specification, SigmaHQ rule, package versions and YARA status rechecked November 13, 2026; the SQLite backend runs, the `windash` modifier and SQLite's `LIKE` rules checked November 14, 2026.

- SigmaHQ, [Sigma rules specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md) (version 2.1.0, released 2025-08-02): `YYYY-MM-DD` dates; status values; `level` values; version 4 UUIDs as `id`; "All values are treated as case-insensitive strings"; `*` and `?` wildcards and backslash escaping; `all of` and `1 of` conditions, with `them` leaving out names that start with `_`.
- SigmaHQ, [Sigma modifiers](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-modifiers.md) (version 2.1.0): `cased`, `windash` and `re`; `windash` creates every permutation of the hyphen, slash, en dash, em dash and horizontal bar characters, because "Windows command line flags can often be indicated by both characters" (checked November 14, 2026).
- SigmaHQ, [pySigma-backend-sqlite](https://github.com/SigmaHQ/pySigma-backend-sqlite): converts Sigma rules into SQLite queries; `contains`, `startswith` and `endswith` become `LIKE`. Version 2.1.1 requires pySigma 2.0.1 or newer (its README and pyproject.toml, checked November 19, 2026); version 2.1.1 installed with `sigma plugin install sqlite` and ran with pySigma 2.1.0 and sigma-cli 4.0.1 on November 14, 2026, writing queries on a table named `logs`.
- SQLite, [SQL Language Expressions: the LIKE operator](https://www.sqlite.org/lang_expr.html#like): case-insensitive for ASCII letters only by default, and the `ESCAPE` clause.
- SigmaHQ, [sigma-cli](https://github.com/SigmaHQ/sigma-cli): `sigma convert -t <backend> -p <pipeline>`, `sigma plugin install splunk`, and the Sysmon example. With sigma-cli 4.0.0 the `sysmon` pipeline is a separate plugin (`sigma plugin install sysmon`); without it `-p sysmon` fails with `The pipeline 'sysmon' was not found` (run November 8, 2026). sigma-cli 4.0.1 has a `check` command whose help text reads "Check Sigma rules for validity and best practices (not yet implemented)", although it ran and reported the issues shown in Try it 3 (run November 19, 2026).
- SigmaHQ, [pySigma](https://github.com/SigmaHQ/pySigma): the library behind sigma-cli; version 2.1.0 rejects unknown modifiers and selectors such as `all of X` that match no detection, and accepts only `1`, `any` and `all` as quantifiers.
- PyPI, [sigma-cli](https://pypi.org/project/sigma-cli/) and [pySigma](https://pypi.org/project/pySigma/): latest releases 4.0.1 and 2.1.0 on November 13, 2026; pySigma requires PyYAML.
- PyYAML, [PyYAML Documentation](https://pyyaml.org/wiki/PyYAMLDocumentation): `safe_load` "cannot construct an arbitrary Python object".
- Ubuntu, [yara package for 24.04](https://packages.ubuntu.com/noble/yara): yara 4.5.0 in the noble archive.
- SigmaHQ, [Sigma rule repository](https://github.com/SigmaHQ/sigma): the public community rules, including [Suspicious Execution of Powershell with Base64](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_encode.yml) (its `\powershell.exe` and `\pwsh.exe` images, ` -e `, ` -en `, ` -enc `, ` -enco`, ` -ec ` values, ` -Encoding ` filter and a second filter for an Azure guest-configuration parent, checked in the repository on November 13, 2026; mirror: [detection.fyi](https://detection.fyi/sigmahq/sigma/windows/process_creation/proc_creation_win_powershell_encode/)).
- VirusTotal, [YARA documentation: Writing YARA rules](https://yara.readthedocs.io/en/stable/writingrules.html): text and hex strings, `nocase`, `wide`, `at`, `filesize`, and `of them` conditions.
- VirusTotal, [Running YARA from the command-line](https://yara.readthedocs.io/en/stable/commandline.html): one target, a file or a folder; `-r` to recurse into subfolders; `-s` to print matching strings.
- VirusTotal, [PE module](https://yara.readthedocs.io/en/stable/modules/pe.html): `import "pe"` and `pe.is_pe`.
- Microsoft Learn, [PE Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format): "At location 0x3c, the stub has the file offset to the PE signature", which is "PE\0\0".
- VirusTotal, [YARA-X is stable](https://virustotal.github.io/yara-x/blog/yara-x-is-stable) (June 4, 2025): YARA-X 1.0 stable; the original YARA enters maintenance mode with only critical bug fixes and security patches. [Commands](https://virustotal.github.io/yara-x/docs/cli/commands/): the `yr` command and `yr scan`.

---

Previous: [Measuring a detection: precision and recall](15-03_precision-and-recall.md) (Lesson 15.3)

[Module 15 overview](00_Module_overview.md)

Next: [Testing detections with adversary emulation](15-05_adversary-emulation.md) (Lesson 15.5)

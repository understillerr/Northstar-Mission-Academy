# Lesson 15.5: Testing detections with adversary emulation

Module 15: Detection engineering · about 100 minutes · status: published · facts checked 2026-11-05

## Why this matters

In 2022, at the request of a large critical infrastructure organization, CISA's red team spent three months attacking its network the way real intruders would: spearphishing, lateral movement, persistence, command and control. CISA's advisory on the assessment, published in February 2023, reports the uncomfortable result: "Despite having a mature cyber posture, the organization did not detect the red team's activity," even when the team deliberately tried to trigger a response. The organization had security tools. It had never found out whether they caught anything.

CISA's main recommendation was to exercise, test and validate the security program: check each security technology against specific ATT&CK techniques, tune based on the results, and keep testing. That's what this lesson teaches, at the scale of a two-person SOC. You'll look at Atomic Red Team, a free library of small, safe tests for individual techniques, and how to run it without endangering anything real. Then you'll map Northstar's detections onto ATT&CK to see what's covered, what's been proven, and where the gaps are, using the real ATT&CK data from Module 12.

## Before you start

This lesson builds on these:

- ATT&CK tactics, techniques and sub-techniques, and the v20.0 data file (pinned so outputs reproduce; v20.1 was current in November 2026), from [Attack frameworks: kill chain and ATT&CK](../12_Threats_attacks_and_threat_modeling/12-07_attack-frameworks.md) (Lesson 12.7).
- Precision, recall and labeled test data, from [Measuring a detection: precision and recall](15-03_precision-and-recall.md) (Lesson 15.3).
- Positive samples and detection-as-code, from [Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4).
- Scheduled tasks and how attackers use them for persistence, from [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4).
- Lab isolation and snapshots, from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7).

## What you'll be able to do

- Explain adversary emulation, atomic tests and purple teaming, and how they differ from a penetration test.
- Read an Atomic Red Team test definition and plan a safe run in an isolated lab, including prerequisites and cleanup.
- Map detections to ATT&CK techniques and measure coverage per tactic.
- Tell coverage apart from validated detection, and choose gaps to work on.

## Atomic Red Team in an isolated lab

### The problem

Northstar now has nine detections. Every one was written from a description of an attack and tested, at best, against a few hand-made samples. Will the "new scheduled task" rule fire when someone actually creates a scheduled task on a real Windows machine, with real Sysmon logs flowing through the real pipeline into the SIEM? The only honest way to find out is to do the thing and watch.

### Emulation, atomics and purple teaming

**Adversary emulation** is deliberately carrying out an attacker's techniques, safely and with permission, to test whether defenses prevent, detect and respond to them. A full red team assessment like CISA's emulates a whole campaign. Detection engineers usually work at a smaller scale, one technique at a time:

- An **atomic test** is a small, self-contained test that performs one ATT&CK technique (or one way of doing it) on a test system, with commands to set it up and to clean up afterwards. **Atomic Red Team** is an open-source library of these tests, maintained by Red Canary (part of Zscaler since August 2025), with tests for Windows, Linux, macOS and cloud platforms. Its companion PowerShell framework, Invoke-AtomicRedTeam, lists, runs and cleans up tests. The other common free tool is **MITRE Caldera**, which MITRE describes as an open-source platform for automated adversary emulation: it runs an "adversary", an ordered list of techniques, through agents on lab machines instead of one test at a time. This lesson uses Atomic Red Team because one technique at a time is easier to read, check and clean up.
- **Purple teaming** is attackers' and defenders' skills working together on the same exercise: someone runs a technique, the defenders check what their tools saw, and both tune until the detection works. A red team tries to stay hidden; a purple team wants to be seen.

The output of an atomic test isn't "the system was compromised". It's a question answered: when this technique happened, which events were logged, which rule fired, and how long did it take? Every run that doesn't fire is a gap found in a lab instead of during an incident.

### Running tests safely

Atomic tests perform real attacker actions. Some create persistence, change security settings or download files. The project's own documentation warns that running tests may leave a system in an undesirable state, that you must understand a test before running it, and that you need permission. Treat them like any other offensive tool:

- **Only in a separate Windows lab VM,** never on your own PC, in WSL, on a work machine or on anything connected to a network you don't own. The tests are Windows actions, so this needs a Windows guest (the Windows 11 Enterprise evaluation is the usual free source); most learners will read this section rather than run it.
- **Connect, snapshot, disconnect, revert.** Install the framework and download the tests while the VM is on NAT, take a snapshot, then switch the VM to host-only or disconnect it before running anything. If `-CheckPrereqs` reports something missing, `-GetPrereqs` fetches it, so do that before the snapshot too. Run the test, run its cleanup, then revert to the snapshot even if cleanup ran.
- **Read every test before running it:** its commands, whether it needs administrator rights, what it downloads (its prerequisites), and its cleanup commands.
- **Have the detection stack running,** the same logging, Sysmon, EDR or forwarding you want to test. A test run with logging off proves nothing. The SIEM or log collector has to sit on the same isolated network as the test VM, or the events have nowhere to go.
- **Expect antivirus to react.** The library contains content that security products flag. The installation instructions suggest allowlisting the install folder in the test machine; do that only inside the lab VM. When this lesson was prepared, simply downloading the PowerShell technique's test file (`T1059.001.yaml`, a text file of test definitions) onto a Windows 11 PC caused Microsoft Defender to flag it as `Trojan:Script/Wacatac.H!ml` and act on it. The file wasn't malware; the detection was a heuristic reacting to the attack commands written inside it. That's both a warning and a useful reminder of Lesson 15.3: machine-learning detections have false positives too.

### Worked example: reading an atomic test

The test definitions are YAML files, one per technique. Download the scheduled task technique's file (and, if you don't still have it from Module 12, the ATT&CK data):

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m15lab/emulation && cd ~/m15lab/emulation
# Download Atomic Red Team's tests for T1053.005, pinned to one commit (-sSL quiet but show errors, follow redirects; -o names the file)
curl -sSL -o T1053.005.yaml https://raw.githubusercontent.com/redcanaryco/atomic-red-team/7107ec4e200d5a337487dbaee5a379586206586d/atomics/T1053.005/T1053.005.yaml
# Download the ATT&CK Enterprise data, version 20.0, as STIX JSON
curl -sSL -o enterprise-attack.json https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.0.json
```

These two downloads were run with `curl` in WSL2 Ubuntu 24.04 on November 13, 2026. `-sSL` keeps curl quiet except for errors and follows redirects; `-o` names the file to write. The Atomic Red Team URL names one commit (`7107ec4`, October 27, 2026) instead of the `master` branch, because the project keeps adding and changing tests: a pinned commit gives you the same file as this lesson. If you swap the commit for `master` to get the newest tests, the list and the test numbers below may differ. If your lab guest has no internet access, download the two files on another machine and copy them into `~/m15lab/emulation`. Now list the tests in the file without running any of them:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/emulation
# Run the Python below: list the technique's tests with executor, whether each needs admin and has a cleanup
python3 - <<'EOF'
import yaml
d = yaml.safe_load(open('T1053.005.yaml'))
print(d['attack_technique'], d['display_name'], '-', len(d['atomic_tests']), 'tests')
for n, t in enumerate(d['atomic_tests'], 1):
    ex = t['executor']
    print('%2d  %-52s %-14s admin=%-5s cleanup=%s' % (n, t['name'][:52], ex['name'],
          ex.get('elevation_required', False), 'cleanup_command' in ex))
EOF
```

```text
T1053.005 Scheduled Task/Job: Scheduled Task - 14 tests
 1  Scheduled Task Startup Script                        command_prompt admin=True  cleanup=True
 2  Scheduled task Local                                 command_prompt admin=False cleanup=True
 3  Scheduled task Remote                                command_prompt admin=True  cleanup=True
 4  Powershell Cmdlet Scheduled Task                     powershell     admin=False cleanup=True
 5  Task Scheduler via VBA                               powershell     admin=False cleanup=True
 6  WMI Invoke-CimMethod Scheduled Task                  powershell     admin=True  cleanup=True
 7  Scheduled Task Executing Base64 Encoded Commands Fro command_prompt admin=False cleanup=True
 8  Import XML Schedule Task with Hidden Attribute       powershell     admin=True  cleanup=True
 9  PowerShell Modify A Scheduled Task                   powershell     admin=False cleanup=True
10  Scheduled Task ("Ghost Task") via Registry Key Manip command_prompt admin=True  cleanup=True
11  Scheduled Task Persistence via CompMgmt.msc          command_prompt admin=True  cleanup=True
12  Scheduled Task Persistence via Eventviewer.msc       command_prompt admin=True  cleanup=True
13  Turla Topinambour Dropper and Scheduled Task Persist powershell     admin=False cleanup=True
14  Turla KopiLuwak Scheduled Task for JavaScript Stager command_prompt admin=True  cleanup=True
```

Fourteen ways to create or abuse a scheduled task, from the plain `schtasks` command to the PowerShell cmdlets, WMI, registry manipulation, and procedures attributed to the Turla group. Eight need administrator rights; all fourteen have cleanup commands. That variety is the point: an attacker can create a scheduled task in many ways, and a detection that catches one way may miss the others.

How the listing works: `yaml.safe_load` turns the YAML file into Python dictionaries and lists. The top level holds `attack_technique` (the ATT&CK ID), `display_name` and `atomic_tests`, a list with one dictionary per test. Each test has a `name`, an `auto_generated_guid` (a fixed ID you can give Invoke-AtomicRedTeam with `-TestGuids` instead of a number) and an `executor`: its `name` says which shell runs the commands (`command_prompt` is cmd.exe), `command` and `cleanup_command` hold the commands, and `elevation_required: true` means administrator rights. Some tests leave `elevation_required` out (tests 5 and 7 do), so `ex.get('elevation_required', False)` returns False when the key is missing instead of failing, and `'cleanup_command' in ex` is True only when the key exists. `enumerate(..., 1)` numbers the tests from 1, the same numbers `-TestNumbers` uses. In the format string, `%2d` pads a number to 2 characters and `%-52s` pads a string to 52, left-aligned; `[:52]` cuts longer names, which is why some end mid-word.

Look at test 2 in detail, with its default input arguments filled in. Python lists count from 0, so `['atomic_tests'][1]` is the second test. A test's commands can contain placeholders such as `#{task_command}`; its `input_arguments` give each placeholder a type and a `default`. The dictionary comprehension builds `{name: default}`, `.get('input_arguments', {})` gives an empty dictionary for a test with no arguments, and `fill` replaces each `#{name}` with its default, which is what Invoke-AtomicRedTeam does when you don't supply your own values:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/emulation
# Run the Python below: show test 2's command with its default arguments filled in, without running it
python3 - <<'EOF'
import yaml
t = yaml.safe_load(open('T1053.005.yaml'))['atomic_tests'][1]
args = {k: v['default'] for k, v in t.get('input_arguments', {}).items()}
def fill(s):
    for k, v in args.items():
        s = s.replace('#{%s}' % k, str(v))
    return s.strip()
print('test:   ', t['name'], '(' + t['auto_generated_guid'] + ')')
print('runs:   ', fill(t['executor']['command']))
print('cleanup:', fill(t['executor']['cleanup_command']))
EOF
```

```text
test:    Scheduled task Local (42f53695-ad4a-4546-abb6-7d837f644a71)
runs:    SCHTASKS /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe /ST 20:10
cleanup: SCHTASKS /Delete /TN spawn /F >nul 2>&1
```

The test creates a task named `spawn` that runs `cmd.exe` once at 20:10, and the cleanup deletes it. Nothing is downloaded and no administrator rights are needed: a good first test. In the lab VM, Invoke-AtomicRedTeam's documented commands install the framework from the PowerShell Gallery and the test files with the project's script, then show the tests, check prerequisites, run the test and clean up. The script is saved to a file here so you can read it before running it:

**Windows PowerShell**

```powershell
# Let scripts and modules run in this window only (Process scope ends when the window closes; no admin needed)
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force
# Install the Invoke-AtomicRedTeam and powershell-yaml modules for your account only
Install-Module -Name invoke-atomicredteam,powershell-yaml -Scope CurrentUser
# Download the script that installs the atomics folder
IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicsfolder.ps1' -UseBasicParsing -OutFile install-atomicsfolder.ps1
# Run that script (IEX = Invoke-Expression; read it first), then install the atomics folder
IEX (Get-Content -Raw .\install-atomicsfolder.ps1); Install-AtomicsFolder
# List the technique's tests, one line each
Invoke-AtomicTest T1053.005 -ShowDetailsBrief
# Check the test's prerequisites without running it
Invoke-AtomicTest T1053.005 -TestNames "Scheduled task Local" -CheckPrereqs
# Run test 2: create the scheduled task
Invoke-AtomicTest T1053.005 -TestNumbers 2
# Run the test's cleanup: remove the task
Invoke-AtomicTest T1053.005 -TestNames "Scheduled task Local" -Cleanup
```

They were run on November 22, 2026 in an isolated Windows 11 lab VM, as an ordinary domain user in Windows PowerShell 5.1. `Install-Module` asked twice before installing: once to install the NuGet provider (answer Y) and once whether to trust the PSGallery repository (answer A for these two modules). It installed Invoke-AtomicRedTeam 2.3.0 and powershell-yaml 0.4.12. The first line matters: without it, `Invoke-AtomicTest` failed because the module could not be loaded. Every scope's policy was Undefined, and Microsoft's about_Execution_Policies says the effective policy is then Restricted on Windows clients, which blocks script modules. `-ShowDetailsBrief` listed 14 tests and `-CheckPrereqs` printed "Prerequisites met". Test 2 printed `SUCCESS: The scheduled task "spawn" has successfully been created.` and exit code 0, and after the cleanup `schtasks /query /tn spawn` reported that the task could not be found. Microsoft Defender also reacted to the downloaded atomics folder, as the project warns. These commands download code from the internet, so run them only in an isolated, snapshotted Windows guest. Read `install-atomicsfolder.ps1` before the line that runs it; the project's all-in-one alternative (`install-atomicredteam.ps1` piped into `IEX`) runs a remote script without that pause. After the run, check the SIEM: did "New scheduled task created with schtasks.exe" fire, how long after, and with which fields? Then repeat with test 4, which uses the `Register-ScheduledTask` PowerShell cmdlet instead of `schtasks.exe`. A rule that watches only for `schtasks.exe` process creation will miss test 4 entirely, which is why Northstar's detection is marked only partly validated in the next section.

### Check your understanding

1. How does purple teaming differ from a red team assessment like CISA's, in what each side is trying to achieve?
2. Name three things to check in an atomic test's definition before running it.
3. Why is running a test with the logging or EDR turned off pointless for detection engineering?

## Mapping detection coverage to ATT&CK

### The problem

Testing one technique at a time tells you whether one rule works. A SOC lead needs the bigger picture: which parts of an attack would Northstar see at all, which has it proven, and where is it blind? Without a map, teams write detections for whatever they read about last, and whole tactics go uncovered.

### Detection coverage

**Detection coverage** is the set of attacker techniques an organization has at least one detection for, usually mapped to ATT&CK and summarized per tactic. Lesson 14.1's coverage matrix asked which log sources could show a behavior; detection coverage asks which behaviors have a rule watching for them. The usual way to show it is a heat map of the ATT&CK matrix; MITRE's free ATT&CK Navigator draws one from a layer file, a JSON file that gives each technique ID a score or a color. The teaching tool below prints a table instead.

ATT&CK itself now says what to look for. Since v18 (October 2025), each technique links to a **detection strategy** made of one or more analytics, which replaced the old free-text detection notes and name the data components and log events to watch. For Scheduled Task (T1053.005) it's DET0441, "Detection of Suspicious Scheduled Task Creation and Execution on Windows": its Windows analytic, AN1221, lists Security events 4698 (task created) and 4702 (task updated), and Sysmon events 1 (process creation), 11 (file creation), 13 and 14 (registry changes). Read a technique's detection strategy before you write a rule for it, and record which of those events your rule uses.

Coverage maps are useful and easily misleading:

- **A covered technique isn't a caught technique.** ATT&CK techniques are broad. "Scheduled Task" covers all fourteen tests above; one rule for `schtasks.exe` covers some of them. Coverage says "something watches here", not "every way through is watched".
- **Untested coverage is a guess.** Only emulation shows that a rule fires on the real thing. Track whether each mapping has been validated.
- **100% isn't the goal.** Some techniques can't be detected well with the data you have; some don't matter to your threats. Prioritize techniques that the groups targeting your sector actually use, and where you have the data (Module 19 builds on this).

### Worked example: Northstar's coverage

Northstar's nine detections, each mapped to the most specific ATT&CK technique it watches for, with its validation status from purple-team runs in the lab. The detections are this module's and Module 14's rules; the validation statuses are made up for this lesson. A teaching tool counts, per tactic in matrix order, how many techniques exist in ATT&CK v20.0, how many have at least one detection, and how many have a validated one:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/emulation
# Write detections.json: Northstar's detections, each with its ATT&CK technique and whether it's validated (sample data)
cat > detections.json <<'EOF'
[
 {"rule": "Office app starts encoded PowerShell", "technique": "T1059.001", "validated": "yes"},
 {"rule": "Failures then success from one source", "technique": "T1110.001", "validated": "yes"},
 {"rule": "Password spray from one source", "technique": "T1110.003", "validated": "yes"},
 {"rule": "New MFA device, then sign-in from a new address", "technique": "T1098.005", "validated": "no"},
 {"rule": "New scheduled task created with schtasks.exe", "technique": "T1053.005", "validated": "partial"},
 {"rule": "Admin group membership changed", "technique": "T1098", "validated": "yes"},
 {"rule": "New application reading a mailbox", "technique": "T1114.002", "validated": "no"},
 {"rule": "Regular connections to one outside address", "technique": "T1071.001", "validated": "no"},
 {"rule": "Shadow copy deletion", "technique": "T1490", "validated": "yes"}
]
EOF
# Write coverage.py: counts, per ATT&CK tactic, the techniques covered and validated, or lists one tactic's techniques with their detections
cat > coverage.py <<'EOF'
#!/usr/bin/env python3
"""Map detections to ATT&CK and count coverage per tactic (teaching tool).
Usage: coverage.py enterprise-attack.json detections.json [TACTIC]
A technique counts as covered if a detection maps to it or to one of its sub-techniques.
With TACTIC (a short name such as lateral-movement), list that tactic's techniques."""
import json, sys

bundle = json.load(open(sys.argv[1]))['objects']
live = [o for o in bundle if not o.get('revoked') and not o.get('x_mitre_deprecated')]
def ext_id(o):
    return next(r['external_id'] for r in o['external_references'] if r.get('source_name') == 'mitre-attack')
matrix = next(o for o in live if o['type'] == 'x-mitre-matrix')
by_ref = {o['id']: o for o in live}
tactics = [by_ref[r]['x_mitre_shortname'] for r in matrix['tactic_refs']]
techniques = {ext_id(o): o for o in live if o['type'] == 'attack-pattern'}
detections = json.load(open(sys.argv[2]))

covered = {}                     # (tactic, parent technique) -> list of (rule, validated)
for d in detections:
    t = techniques[d['technique']]
    parent = d['technique'].split('.')[0]
    for phase in t['kill_chain_phases']:
        covered.setdefault((phase['phase_name'], parent), []).append((d['rule'], d['validated']))

if len(sys.argv) > 3:
    tactic = sys.argv[3]
    for tid in sorted(t for t in techniques if '.' not in t):
        if tactic in [p['phase_name'] for p in techniques[tid]['kill_chain_phases']]:
            rules = covered.get((tactic, tid), [])
            print('%-6s %-45s %s' % (tid, techniques[tid]['name'][:45],
                  '; '.join('%s [%s]' % r for r in rules) or '-'))
    sys.exit()

print('%-21s %10s %8s %10s' % ('tactic', 'techniques', 'covered', 'validated'))
for tactic in tactics:
    parents = [t for t in techniques if '.' not in t and tactic in
               [p['phase_name'] for p in techniques[t]['kill_chain_phases']]]
    cov = [t for t in parents if (tactic, t) in covered]
    val = [t for t in cov if any(v == 'yes' for _, v in covered[(tactic, t)])]
    print('%-21s %10d %8d %10d' % (tactic, len(parents), len(cov), len(val)))
EOF
# Count coverage per tactic
python3 coverage.py enterprise-attack.json detections.json
```

```text
tactic                techniques  covered  validated
reconnaissance                12        0          0
resource-development           9        0          0
initial-access                11        0          0
execution                     22        2          1
persistence                   22        2          1
privilege-escalation          13        2          1
stealth                       31        0          0
defense-impairment            18        0          0
credential-access             18        1          1
discovery                     34        0          0
lateral-movement               9        0          0
collection                    17        1          0
command-and-control           18        1          0
exfiltration                  10        0          0
impact                        15        1          1
```

The picture draws the same table to scale: each tactic's techniques in grey, with the covered and validated ones laid over them.

![Northstar's detection coverage per ATT&CK v20.0 tactic, drawn to scale. Each grey bar is the tactic's number of techniques, from 9 to 34; laid over it, the covered techniques and, darker, the validated ones. Execution, persistence and privilege escalation have 2 covered and 1 validated each; credential access and impact 1 covered and validated; collection and command and control 1 covered, none validated. The other eight tactics, including discovery with 34 techniques, have none. In all, 10 covered cells and 5 validated.](assets/15-05-coverage-bars.svg)

Nine detections cover ten technique-and-tactic cells, because some techniques serve several tactics (a scheduled task is execution, persistence and privilege escalation), while some rules share a cell: both password rules land on T1110 Brute Force, and both account rules on T1098 Account Manipulation. And most of the matrix is empty: no coverage at all for initial access, stealth, defense impairment, discovery, lateral movement or exfiltration. Discovery has 34 techniques and Northstar watches none of them. Only five of the ten covered cells are validated.

How the tool reads ATT&CK: the data file is a STIX bundle. STIX is the JSON format MITRE publishes ATT&CK in, and a bundle is one JSON object whose `objects` list holds everything, each object with a `type`. Techniques and sub-techniques are `attack-pattern` objects; the T-number sits in `external_references`, in the entry whose `source_name` is `mitre-attack` (that's what `ext_id` finds), and the tactics are the `phase_name` values in `kill_chain_phases`. The single `x-mitre-matrix` object lists the tactics in matrix order. `live` drops objects that ATT&CK has `revoked` (replaced by another technique) or marked `x_mitre_deprecated` (retired). `next(...)` returns the first item a generator expression produces. `covered.setdefault(key, [])` returns the list stored under `key`, creating an empty one first if there isn't one, so `.append` always works. A sub-technique's rule is filed under its parent (`'T1110.003'.split('.')` gives `['T1110', '003']`, and the tool keeps the first part), and the table counts parent techniques only. With a tactic name as the third argument, the tool lists that tactic's techniques and stops at `sys.exit()`.

Two shortcuts matter. First, rolling rules up to the parent flatters you: two rules for password guessing and spraying mark all of T1110 Brute Force covered, including password cracking and credential stuffing, which they don't watch. Real coverage tracking scores each sub-technique. Second, a detection mapped to an ID that isn't live in this ATT&CK version stops the tool with a `KeyError` traceback. That isn't only a typo risk: ATT&CK retires and moves techniques. ATT&CK v19 (April 2026) split the old Defense Evasion tactic into **Stealth** (hiding, looking like normal activity) and **Defense Impairment** (breaking security tools, logging and pipelines), which is why the table has those two rows and no defense-evasion row, and some techniques got new IDs: Disable or Modify Tools moved from T1562.001 to T1685. Older reports and rule sets still use the old names and IDs. Every ATT&CK upgrade means checking each rule's mapping; Try it part 4 shows what that looks like.

Now look inside one tactic, listing only the techniques that have a detection, then counting those that don't. The tool ends a line with ` -` when no rule maps to that technique. `grep -v ' -$'` keeps only lines that don't end in a space and a dash (`-v` inverts the match, `$` anchors it to the end of the line), and `grep -c` prints how many lines match instead of the lines themselves:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/emulation
# List persistence techniques that have a detection (grep -v drops lines ending in " -")
python3 coverage.py enterprise-attack.json detections.json persistence | grep -v ' -$'
# Count persistence techniques with no detection (lines ending in " -")
python3 coverage.py enterprise-attack.json detections.json persistence | grep -c ' -$'
```

```text
T1053  Scheduled Task/Job                            New scheduled task created with schtasks.exe [partial]
T1098  Account Manipulation                          New MFA device, then sign-in from a new address [no]; Admin group membership changed [yes]
20
```

Two of 22 persistence techniques are covered, and the detail shows how thin even that is. Scheduled Task/Job is only partly validated, as the atomic tests showed. Account Manipulation has one proven rule (admin group changes) and one never tested (new MFA device). Twenty persistence techniques have nothing. A reasonable next step isn't to write twenty rules; it's to pick the two or three persistence techniques that the threats Northstar worries about actually use, check that the logs can show them (Lesson 14.1), write the rules, and prove them with atomic tests.

### Check your understanding

4. Northstar's map shows Scheduled Task/Job as covered. Give two reasons that doesn't mean a scheduled-task persistence would be caught.
5. Why can nine detections cover more than nine cells of the tactic table?
6. The SOC lead wants to reach 50% coverage in every tactic this year. What's wrong with that goal, and what would you propose instead?

## Common mistakes

**Running atomic tests outside an isolated lab.** They perform real attacker actions. Use a snapshotted VM you own, with permission, and revert it afterwards.

**Skipping the cleanup and the revert.** A forgotten test task or registry change becomes a mystery for the next person, or a real weakness.

**Counting a mapping as protection.** A technique ID on a rule is a claim. Only an emulation run that fires the rule turns it into evidence.

**Testing one procedure and calling the technique covered.** Attackers have many ways to perform each technique. Test several variants, as the 14 scheduled-task tests show.

**Chasing a full heat map.** Coverage percentages reward easy, noisy rules. Prioritize by your threats and your data, and measure precision and recall for what you build.

## Try it

This exercise takes about 40 minutes. Every part runs as your ordinary user in `~/m15lab/emulation` and reuses four files from the worked examples: `T1053.005.yaml`, `enterprise-attack.json`, `detections.json` and `coverage.py`. If any is missing (`ls ~/m15lab/emulation` shows what's there), run the worked-example blocks above again, in order. No part runs an atomic test, and none changes the original `detections.json`: changed versions go into new files.

**Part 1: Read one tactic's coverage**

Purpose: see a tactic with no coverage at all and choose where to start.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/emulation
# List the lateral-movement techniques and their detections
python3 coverage.py enterprise-attack.json detections.json lateral-movement
# Count lateral-movement techniques with no detection
python3 coverage.py enterprise-attack.json detections.json lateral-movement | grep -c ' -$'
```

```text
T1021  Remote Services                               -
T1072  Software Deployment Tools                     -
T1080  Taint Shared Content                          -
T1091  Replication Through Removable Media           -
T1210  Exploitation of Remote Services               -
T1534  Internal Spearphishing                        -
T1550  Use Alternate Authentication Material         -
T1563  Remote Service Session Hijacking              -
T1570  Lateral Tool Transfer                         -
9
```

Expected: one line per lateral movement technique, every one ending in `-`, then a count that matches the lateral-movement row of the coverage table (9 techniques, 0 covered). How many are covered? Which one would you start with, given Northstar's jump host and admin tools (Modules 11 and 13)?

If it differs: no output at all means the tactic name is wrong. The tool prints only techniques whose `phase_name` matches exactly and doesn't warn you; use the short names from the coverage table (`defense-evasion` doesn't exist in v20.0). A different number of techniques means a different ATT&CK file: check that your download named `enterprise-attack-20.0.json`.

**Part 2: Read test 4 and plan its run**

Purpose: read a test definition the way you would before a lab run, and find the events a detection for it needs.

Do: this is the "test 2 in detail" block with the index changed to `[3]` (the fourth test) and three more fields printed:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/emulation
# Run the Python below: show test 4's details and command with defaults filled in, without running it
python3 - <<'EOF'
import yaml
t = yaml.safe_load(open('T1053.005.yaml'))['atomic_tests'][3]
args = {k: v['default'] for k, v in t.get('input_arguments', {}).items()}
def fill(s):
    for k, v in args.items():
        s = s.replace('#{%s}' % k, str(v))
    return s.strip()
print('test:     ', t['name'], '(' + t['auto_generated_guid'] + ')')
print('platforms:', ', '.join(t['supported_platforms']))
print('admin:    ', t['executor'].get('elevation_required', False))
print('prereqs:  ', len(t.get('dependencies', [])))
print('runs:     ', fill(t['executor']['command']))
print('cleanup:  ', fill(t['executor']['cleanup_command']))
EOF
```

```text
test:      Powershell Cmdlet Scheduled Task (af9fd58f-c4ac-4bf2-a9ba-224b71ff25fd)
platforms: windows
admin:     False
prereqs:   0
runs:      $Action = New-ScheduledTaskAction -Execute "calc.exe"
$Trigger = New-ScheduledTaskTrigger -AtLogon
$User = New-ScheduledTaskPrincipal -GroupId "BUILTIN\Administrators" -RunLevel Highest
$Set = New-ScheduledTaskSettingsSet
$object = New-ScheduledTask -Action $Action -Principal $User -Trigger $Trigger -Settings $Set
Register-ScheduledTask AtomicTask -InputObject $object
cleanup:   Unregister-ScheduledTask -TaskName "AtomicTask" -confirm:$false >$null 2>&1
```

`dependencies` is the list of prerequisites that `-CheckPrereqs` checks and `-GetPrereqs` fetches; `len` counts them. Then open ATT&CK's detection strategy for this sub-technique, [DET0441](https://attack.mitre.org/detectionstrategies/DET0441), and write a short run plan in three lines: what the lab VM needs before the run, which events you expect the SIEM to receive, and how you'll clean up.

Expected: test 4, "Powershell Cmdlet Scheduled Task", for Windows, with no administrator flag, no prerequisites, PowerShell commands that build and register a task named `AtomicTask`, and an `Unregister-ScheduledTask` cleanup. Which commands does it run, and which log source and event would a detection for it need?

If it differs: `ModuleNotFoundError: No module named 'yaml'` means PyYAML is missing. The next command changes the system; run it only in WSL2 or the lab guest:

```
sudo apt install python3-yaml
```

If you can't install it, work from the expected result above. A different test name means your file isn't the pinned commit: download it again with the worked example's URL. A `KeyError` naming a field means the test you picked doesn't have it; in a real plan, a test without `cleanup_command` is a warning sign in itself.

**Part 3: Record a proven fix**

Purpose: see what changes in the coverage table when a fix is proven, and what doesn't.

Suppose the purple team fixes the scheduled-task rule so that it also catches `Register-ScheduledTask`, and test 4 now fires. `detections.json` has only one `partial` value, so one `sed` substitution changes it, writing a copy:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/emulation
# Copy the detections with the partial one marked validated
sed 's/"validated": "partial"/"validated": "yes"/' detections.json > detections-fixed.json
# Count lines with "partial" in each file
grep -c '"partial"' detections.json detections-fixed.json
# Count coverage per tactic with the fixed file
python3 coverage.py enterprise-attack.json detections-fixed.json
```

```text
detections.json:1
detections-fixed.json:0
tactic                techniques  covered  validated
reconnaissance                12        0          0
resource-development           9        0          0
initial-access                11        0          0
execution                     22        2          2
persistence                   22        2          2
privilege-escalation          13        2          2
stealth                       31        0          0
defense-impairment            18        0          0
credential-access             18        1          1
discovery                     34        0          0
lateral-movement               9        0          0
collection                    17        1          0
command-and-control           18        1          0
exfiltration                  10        0          0
impact                        15        1          1
```

Expected: `grep -c` with two files prints one `file:count` line each, `detections.json:1` and `detections-fixed.json:0`, then the coverage table. Compare it with the worked example's table. Which rows change, and in which column?

If it differs: `detections-fixed.json:1` means the `sed` pattern didn't match, usually because the spacing in `detections.json` isn't exactly as in the worked example. Recreate `detections.json` with the worked example's block and run this part again.

**Part 4: Remap a rule after an ATT&CK change**

Purpose: see what happens when a rule is mapped with an ID from an older ATT&CK version, and fix the mapping.

A colleague hands you a rule written in 2025, mapped to T1562.001 Disable or Modify Tools, which was then under Defense Evasion:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/emulation
# Write detections-old.json: one older detection mapped to T1562.001
cat > detections-old.json <<'EOF'
[
 {"rule": "Defender real-time protection turned off", "technique": "T1562.001", "validated": "no"}
]
EOF
# Run coverage on it and show only the last line of the output, errors included (2>&1)
python3 coverage.py enterprise-attack.json detections-old.json 2>&1 | tail -n 1
# Copy it with the technique ID changed to T1685
sed 's/T1562.001/T1685/' detections-old.json > detections-remapped.json
# List defense-impairment techniques that now have a detection
python3 coverage.py enterprise-attack.json detections-remapped.json defense-impairment | grep -v ' -$'
```

```text
KeyError: 'T1562.001'
T1685  Disable or Modify Tools                       Defender real-time protection turned off [no]
```

A traceback goes to standard error; `2>&1` sends it into the pipe with standard output, and `tail -n 1` keeps its last line, the error itself.

Expected: the first run ends in a `KeyError` naming `T1562.001`; after the remap, one line for T1685 Disable or Modify Tools with the rule and `[no]`. Why did the first run fail, and what does it mean for Northstar's nine mappings every time ATT&CK releases a new version?

If it differs: if the first run prints a table with no error, your `enterprise-attack.json` is from a version before v19, where T1562.001 was still live: download the v20.0 file again.

**Part 5: Decide what to build next**

Purpose: make the detection engineer's decision: which gaps to close with limited time, and how to explain it.

The SOC lead has time for two new pieces of detection work this quarter. The purple team's notes (made up for this exercise) list four candidates:

| Candidate | ATT&CK | Logs already in the SIEM? | Expected noise |
|---|---|---|---|
| RDP logon to a server that doesn't come from the jump host | T1021.001 | Yes, Windows Security logons | Low |
| Domain account discovery, such as listing Domain Admins | T1087.002 | Yes, process creation | High: IT scripts and admins do it daily |
| Microsoft Defender protection turned off | T1685 | No, the Defender log isn't forwarded yet | Low |
| Prove the "New MFA device" rule with an emulation run | T1098.005 | Yes | Already deployed, never tested |

See what the first two candidates would do to the table if you shipped them untested:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/emulation
# Run the Python below: add two planned detections and save the list as detections-plan.json
python3 - <<'EOF'
import json
d = json.load(open('detections.json'))
d.append({"rule": "RDP logon not from the jump host", "technique": "T1021.001", "validated": "no"})
d.append({"rule": "Domain admin group listed", "technique": "T1087.002", "validated": "no"})
json.dump(d, open('detections-plan.json', 'w'), indent=1)
EOF
# Count coverage per tactic with the plan
python3 coverage.py enterprise-attack.json detections-plan.json
```

```text
tactic                techniques  covered  validated
reconnaissance                12        0          0
resource-development           9        0          0
initial-access                11        0          0
execution                     22        2          1
persistence                   22        2          1
privilege-escalation          13        2          1
stealth                       31        0          0
defense-impairment            18        0          0
credential-access             18        1          1
discovery                     34        1          0
lateral-movement               9        1          0
collection                    17        1          0
command-and-control           18        1          0
exfiltration                  10        0          0
impact                        15        1          1
```

Expected: lateral-movement and discovery each go from 0 to 1 in `covered`, and `validated` doesn't move. Now choose your two, and write three sentences to the SOC lead: what you'll ship, why, and what you're deferring and why.

If it differs: a `KeyError` means a technique ID in the plan was mistyped; compare it with the table above.

## Summary

- Adversary emulation carries out attacker techniques safely and with permission, to test whether defenses detect them.
- Atomic Red Team provides small atomic tests, one technique or procedure each, with setup and cleanup; Invoke-AtomicRedTeam runs them.
- Run tests only in an isolated, snapshotted lab with the real detection stack on; read each test and its cleanup first; expect antivirus to react.
- Purple teaming pairs running techniques with tuning detections until they fire.
- Detection coverage maps detections to ATT&CK techniques per tactic. Coverage isn't proof: track validation, test several procedures per technique, and prioritize by threat and data rather than chasing percentages.

### Key terms

- **Adversary emulation:** Deliberately carrying out an attacker's techniques, safely and with permission, to test whether defenses prevent, detect and respond to them.
- **Atomic test:** A small, self-contained test that performs one ATT&CK technique or procedure on a test system, with setup and cleanup commands.
- **Purple teaming:** Attackers' and defenders' skills working together on the same exercise, running techniques and tuning detections until they work.
- **Detection coverage:** The set of attacker techniques an organization has at least one detection for, usually mapped to ATT&CK per tactic.

## Check your answers

1. **A red team tries to achieve its goal without being noticed,** testing whether defenders detect and respond on their own. **A purple team wants to be seen:** attackers and defenders work together, run a technique, check what the tools logged and tune until the detection fires.
2. Any three of: **the commands it runs; whether it needs administrator rights; its prerequisites (what it downloads or installs); its cleanup commands; which platforms it supports; its input arguments and their defaults.**
3. **Because the question is whether the detection stack sees the technique.** With logging or EDR off, a rule can't fire, so a run tells you nothing about the configuration you actually use.
4. For example: **the rule only watches `schtasks.exe`, so tasks created with PowerShell cmdlets, WMI or the registry (tests 4, 6 and 10 above) may be missed; and it's only partly validated, so nobody has proven it fires on every variant in the real pipeline.** Logging gaps on some hosts would also leave it blind there.
5. **Because many techniques belong to several tactics.** Scheduled Task counts under execution, persistence and privilege escalation, and Account Manipulation under persistence and privilege escalation, so one rule can fill a cell in each.
6. **A percentage target rewards easy, noisy or untested rules, and treats every technique as equally important.** A better goal: identify the techniques used by the threats relevant to Northstar, confirm the log sources exist, write detections for the top few in each important tactic, and validate each with emulation, measuring precision and recall.

**Try it answers.**

1. Part 1: the real run listed nine lateral movement techniques (T1021 Remote Services, T1072, T1080, T1091, T1210, T1534, T1550, T1563, T1570), **none covered**, and `grep -c` printed 9. T1021 Remote Services is a sensible start: Northstar's administrators use RDP and SSH through the jump host, so remote logons that don't come from the jump host are a high-value, low-noise signal (Lesson 13.2).
2. Part 2: the real run printed test 4, "Powershell Cmdlet Scheduled Task", which builds a task with `New-ScheduledTaskAction`, `New-ScheduledTaskTrigger` and related cmdlets, registers it with `Register-ScheduledTask AtomicTask`, and cleans up with `Unregister-ScheduledTask`. No `schtasks.exe` runs, so a process-creation rule for `schtasks.exe` can't see it. The detection needs the task-creation event itself: Windows Security event 4698, "A scheduled task was created", which requires the "Audit Other Object Access Events" policy, or event 106 ("task registered") in the Task Scheduler operational log, which Lesson 14.1's inventory found disabled on a default Windows 11 PC. DET0441 also lists Sysmon file-creation and registry events, because registering a task writes a task file and registry entries. A run plan: the snapshotted, isolated Windows VM with Sysmon, auditing and forwarding on, no prerequisites to fetch; expect 4698 (or 106) for `AtomicTask` and a `powershell.exe` process; run the cleanup, confirm the task is gone, then revert. The admin flag is false, but the task's principal is the Administrators group at the highest run level, and a standard user may not be allowed to register a task for that group, so plan to run it from an elevated session and confirm in the lab. Read the commands, not only the flag.
3. Part 3: `grep -c` printed `detections.json:1` and `detections-fixed.json:0`, and the real run changed three rows in the `validated` column: **execution, persistence and privilege-escalation each went from 1 to 2.** Every tactic that Scheduled Task belongs to gains a validated technique. The `covered` column doesn't change, because the technique was already covered; only the evidence improved.
4. Part 4: **T1562.001 is revoked in v20.0** (replaced by T1685 when v19 split Defense Evasion), so `live` drops it and `techniques['T1562.001']` raises a `KeyError`. After the remap, T1685 appears under defense-impairment with the rule marked `[no]`. Every ATT&CK upgrade, each mapping has to be checked against the new data; in a detection-as-code pipeline ([Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4)) a test that fails when a rule names a technique that isn't live catches this before it reaches a report.
5. Part 5: there's no single right answer, but a defensible choice is **the RDP rule and the MFA-device emulation run**. The RDP rule fills an empty tactic with low noise from logs Northstar already has, and CISA's red team moved laterally for months unseen. Proving the MFA rule turns an existing claim into evidence, which a new rule can't do. Defer domain account discovery until there's an allowlist of the scripts and admins that run it, or it will flood the queue, and defer the Defender rule until its log is forwarded (log source first, Lesson 14.1). Tell the SOC lead that shipping both new rules untested would raise `covered` without raising `validated`, as Part 5's table showed, so each new rule ships with an emulation run and a precision check.

## Sources and further reading

Sources and facts checked as of November 5, 2026.

- CISA, [CISA Red Team Shares Key Findings to Improve Monitoring and Hardening of Networks (AA23-059A)](https://www.cisa.gov/sites/default/files/2023-03/aa23-059a-cisa_red_team_shares_key_findings_to_improve_monitoring_and_hardening_of_networks_1.pdf) (February 28, 2023): three-month assessment in 2022; "Despite having a mature cyber posture, the organization did not detect the red team's activity"; recommendations to exercise, test and validate the security program against ATT&CK techniques.
- Red Canary, [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team): test definitions, including [T1053.005 at commit 7107ec4](https://github.com/redcanaryco/atomic-red-team/blob/7107ec4e200d5a337487dbaee5a379586206586d/atomics/T1053.005/T1053.005.yaml) (October 27, 2026; 14 tests, eight with `elevation_required: true`, checked November 13, 2026; the file on `master` changes over time).
- Red Canary, [Invoke-AtomicRedTeam wiki](https://github.com/redcanaryco/invoke-atomicredteam/wiki): safety warnings; [Installing Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam/wiki/Installing-Invoke-AtomicRedTeam) (checked November 8, 2026: the Gallery `Install-Module` line, the separate `install-atomicsfolder.ps1` and `Install-AtomicsFolder` for the test definitions, the installer-script alternative, and the warning that the atomics folder holds files likely to trigger antivirus alerts); [List Atomic Tests](https://github.com/redcanaryco/invoke-atomicredteam/wiki/List-Atomic-Tests); [Check or Get Prerequisites](https://github.com/redcanaryco/invoke-atomicredteam/wiki/Check-or-Get-Prerequisites-for-Atomic-Tests); [Execute Atomic Tests (Local)](https://github.com/redcanaryco/invoke-atomicredteam/wiki/Execute-Atomic-Tests-%28Local%29); [Cleanup After Executing Atomic Tests](https://github.com/redcanaryco/invoke-atomicredteam/wiki/Cleanup-After-Executing-Atomic-Tests).
- Microsoft, [about_Execution_Policies](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies) (checked November 22, 2026: when every scope is Undefined the effective policy is Restricted on Windows clients; a Process-scope policy lasts until the session closes).
- MITRE, [Caldera](https://caldera.mitre.org/) (checked November 13, 2026): "an open-source cybersecurity platform for automated adversary emulation"; [Caldera documentation: Basic Usage](https://caldera.readthedocs.io/en/latest/Basic-Usage.html): adversaries are lists of abilities.
- Zscaler, [Zscaler Completes Acquisition of Red Canary to Accelerate Innovations in Agentic AI-driven Security Operations](https://www.zscaler.com/press/zscaler-completes-acquisition-red-canary-accelerate-innovations-agentic-ai-driven-security) (August 1, 2025).
- MITRE ATT&CK, [Versions of ATT&CK](https://attack.mitre.org/resources/versions/) (checked November 8, 2026): v20.1, October 13, 2026, is current; this lesson pins v20.0 so its outputs reproduce.
- MITRE ATT&CK, Enterprise ATT&CK v20.0 data from [attack-stix-data](https://github.com/mitre-attack/attack-stix-data) (`enterprise-attack-20.0.json`, the same file as Module 12); technique counts per tactic come from it, counting techniques that aren't revoked or deprecated. [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) draws coverage heat maps.
- MITRE ATT&CK, [Updates - October 2025](https://attack.mitre.org/resources/updates/updates-october-2025) (v18): detections in techniques replaced with detection strategies and analytics, data sources deprecated; [DET0441: Detection of Suspicious Scheduled Task Creation and Execution on Windows](https://attack.mitre.org/detectionstrategies/DET0441) (checked November 13, 2026): analytic AN1221 and its log sources.
- MITRE ATT&CK, [Updates - April 2026](https://attack.mitre.org/resources/updates/updates-april-2026) (v19): the split of Defense Evasion into Stealth and Defense Impairment; [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) (Defense Impairment; the old T1562.001 page redirects here).
- Microsoft Learn, [4698(S): A scheduled task was created](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698): generated by the "Audit Other Object Access Events" subcategory.
- Microsoft Learn, [Event ID 106 - General Task Registration](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc774938%28v=ws.10%29) (archived Windows Server 2008 R2 page): "The user ... registered the Task Scheduler task ...".
- The Microsoft Defender detection of `T1059.001.yaml` was observed on a Windows 11 PC on November 5, 2026 (`Get-MpThreatDetection`), with the user name removed from the path.

---

Previous: [Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4)

[Module 15 overview](00_Module_overview.md)

Next: [Mission 15](99_Mission.md)

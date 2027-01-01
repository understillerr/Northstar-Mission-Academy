# Lesson 15.5: Testing detections with adversary emulation

Module 15: Detection engineering · about 125 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

In 2022, at the request of a large critical infrastructure organization, CISA's red team spent three months attacking its network the way real intruders would: spearphishing, lateral movement, persistence, command and control. CISA's advisory on the assessment, published in February 2023, reports the uncomfortable result: "Despite having a mature cyber posture, the organization did not detect the red team's activity," even when the team deliberately tried to trigger a response. The organization had security tools. It had never found out whether they caught anything.

CISA's main recommendation was to exercise, test and validate the security program: check each security technology against specific ATT&CK techniques, tune based on the results, and keep testing. That's what this lesson teaches, at the scale of a two-person SOC. You'll look at Atomic Red Team, a free library of small, safe tests for individual techniques, and how to run it without endangering anything real. Then you'll map Northstar's detections onto ATT&CK to see what's covered, what's been proven, and where the gaps are, using the real ATT&CK data from Module 12.

## Before you start

This lesson builds on these:

- ATT&CK tactics, techniques and sub-techniques, and the v20.0 data file (pinned so outputs reproduce; v20.1 followed on November 5 and v20.2 on December 23, 2026), from [Attack frameworks: kill chain and ATT&CK](../12_Threats_attacks_and_threat_modeling/12-07_attack-frameworks.md) (Lesson 12.7).
- Precision, recall and labeled test data, from [Measuring a detection: precision and recall](15-03_precision-and-recall.md) (Lesson 15.3).
- Positive samples and detection-as-code, from [Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4).
- Scheduled tasks and how attackers use them for persistence, from [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4).
- Lab isolation and snapshots, from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7).

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain adversary emulation, atomic tests and purple teaming, and how they differ from a penetration test.
- Read an Atomic Red Team test definition and plan a safe run in an isolated lab, including prerequisites and cleanup.
- Map detections to ATT&CK techniques and measure coverage per tactic.
- Tell coverage apart from validated detection, and choose gaps to work on.
- Plan a scenario-based purple team exercise, track its results per test case, and compare two rounds of ATT&CK Navigator layers to find improvements and regressions.

## Atomic Red Team in an isolated lab

### The problem

Northstar now has nine detections. Every one was written from a description of an attack and tested, at best, against a few hand-made samples. Will the "new scheduled task" rule fire when someone actually creates a scheduled task on a real Windows machine, with real Sysmon logs flowing through the real pipeline into the SIEM? The only honest way to find out is to do the thing and watch.

### Emulation, atomics and purple teaming

**Adversary emulation** is deliberately carrying out an attacker's techniques, safely and with permission, to test whether defenses prevent, detect and respond to them. A full red team assessment like CISA's emulates a whole campaign. Detection engineers usually work at a smaller scale, one technique at a time:

- An **atomic test** is a small, self-contained test that performs one ATT&CK technique (or one way of doing it) on a test system, with commands to set it up and to clean up afterward. **Atomic Red Team** is an open-source library of these tests, maintained by Red Canary (part of Zscaler since August 2025), with tests for Windows, Linux, macOS and cloud platforms. Its companion PowerShell framework, Invoke-AtomicRedTeam, lists, runs and cleans up tests. The other common free tool is **MITRE Caldera**, which MITRE describes as an open-source platform for automated adversary emulation: it runs an "adversary", an ordered list of techniques, through agents on lab machines instead of one test at a time. This lesson uses Atomic Red Team because one technique at a time is easier to read, check and clean up.
- **Purple teaming** is attackers' and defenders' skills working together on the same exercise: someone runs a technique, the defenders check what their tools saw, and both tune until the detection works. A red team tries to stay hidden; a purple team wants to be seen.

The output of an atomic test isn't "the system was compromised". It's a question answered: when this technique happened, which events were logged, which rule fired, and how long did it take? Every run that doesn't fire is a gap found in a lab instead of during an incident.

### Running tests safely

Atomic tests perform real attacker actions. Some create persistence, change security settings or download files. The project's own documentation warns that running tests may leave a system in an undesirable state, that you must understand a test before running it, and that you need permission. Treat them like any other offensive tool:

- **Only in a separate Windows lab VM,** never on your own PC, in WSL, on a work machine or on anything connected to a network you don't own. The tests are Windows actions, so this needs a Windows guest (the PC & lab setup page "Windows 11 lab VM" builds one from Microsoft's free evaluation and proves its isolation); most learners will read this section rather than run it. If its evaluation has run out, see [When the 90 days are over](../../Reference_Library/Lab_Setup/70_windows11.md#when-the-90-days-are-over).
- **Connect, snapshot, disconnect, revert.** Install the framework and download the tests while the VM is on NAT, take a snapshot, then switch the VM to host-only or disconnect it before running anything. If `-CheckPrereqs` reports something missing, `-GetPrereqs` fetches it, so do that before the snapshot too. Run the test, run its cleanup, then revert to the snapshot even if cleanup ran.
- **Read every test before running it:** its commands, whether it needs administrator rights, what it downloads (its prerequisites), and its cleanup commands.
- **Have the detection stack running,** the same logging, Sysmon, EDR or forwarding you want to test. A test run with logging off proves nothing. The SIEM or log collector has to sit on the same isolated network as the test VM, or the events have nowhere to go.
- **Expect antivirus to react.** The library contains content that security products flag. The installation instructions suggest allowlisting the install folder in the test machine; do that only inside the lab VM. In testing, simply downloading the PowerShell technique's test file (`T1059.001.yaml`, a text file of test definitions) onto a Windows 11 PC made Microsoft Defender flag it as `Trojan:Script/Wacatac.H!ml` and act on it. The file wasn't malware; the detection was a heuristic reacting to the attack commands written inside it. That's both a warning and a useful reminder of [Measuring a detection: precision and recall](15-03_precision-and-recall.md) (Lesson 15.3): machine-learning detections have false positives too.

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

The Atomic Red Team URL names one commit (`7107ec4`, October 27, 2026) instead of the `master` branch, because the project keeps adding and changing tests: a pinned commit gives you the same file as this lesson. If you swap the commit for `master` to get the newest tests, the list and the test numbers below may differ. If your lab guest has no internet access, download the two files on another machine and copy them into `~/m15lab/emulation`. Now list the tests in the file without running any of them:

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

They were run on November 22, 2026 in an isolated Windows 11 lab VM, as an ordinary domain user in Windows PowerShell 5.1. `Install-Module` asked twice before installing: once to install the NuGet provider (answer Y) and once whether to trust the PSGallery repository (answer A for these two modules). It installed Invoke-AtomicRedTeam 2.3.0 and powershell-yaml 0.4.12.

The first line matters: without it, `Invoke-AtomicTest` failed because the module could not be loaded. Every scope's policy was Undefined, and Microsoft's about_Execution_Policies says the effective policy is then Restricted on Windows clients, which blocks script modules. `-ShowDetailsBrief` listed 14 tests and `-CheckPrereqs` printed "Prerequisites met".

Test 2 printed `SUCCESS: The scheduled task "spawn" has successfully been created.` and exit code 0, and after the cleanup `schtasks /query /tn spawn` reported that the task could not be found. Microsoft Defender also reacted to the downloaded atomics folder, as the project warns.

These commands download code from the internet, so run them only in an isolated, snapshotted Windows guest. Read `install-atomicsfolder.ps1` before the line that runs it; the project's all-in-one alternative (`install-atomicredteam.ps1` piped into `IEX`) runs a remote script without that pause.

After the run, check the SIEM: did "New scheduled task created with schtasks.exe" fire, how long after, and with which fields? Then repeat with test 4, which uses the `Register-ScheduledTask` PowerShell cmdlet instead of `schtasks.exe`. A rule that watches only for `schtasks.exe` process creation will miss test 4 entirely, which is why Northstar's detection is marked only partly validated in the next section.

### Purple teaming by scenario

One atomic test answers one question about one rule. Real intruders chain many techniques, and a SOC also needs to know whether its people and processes work, not only its rules. A scenario-based purple team exercise tests the chain. The method below follows SCYTHE's open Purple Team Exercise Framework (PTEF, version 4), a common starting point:

1. **Pick the adversary.** Cyber threat intelligence (CTI) picks a group, or a kind of attack, that actually targets organizations like yours, and pulls its behavior out of reports at the procedure level: not just "scheduled task" but which command, run how.
2. **Write the emulation plan.** An **emulation plan** is the ordered list of procedures to run, each mapped to ATT&CK, with its setup, exact commands and cleanup. MITRE's Center for Threat-Informed Defense publishes free ones: full plans that follow one group from initial access to exfiltration (FIN6 and APT29 among them), and micro plans for one compound behavior, such as a web shell. Atomic tests are the building blocks of many plans.
3. **Prepare.** The defenders record a baseline for each technique in the plan: no telemetry, telemetry only, a rule, or a validated rule. They check that the logs the plan needs actually arrive.
4. **Run it in the open, one procedure at a time.** For each procedure, CTI explains why the adversary does it, and everyone says what they expect to see (a short tabletop discussion of the expected controls). The red side runs it while sharing its screen and announces the host, the account and the exact time. The blue side follows its normal process to find it while the coordinator times them. If a quick fix is possible, detection engineering makes it and the red side runs the procedure again.
5. **Record and follow up.** Each procedure gets an outcome and, if it was missed, a gap type, then a fix with an owner and a date.

PTEF grades each procedure from 0 to 5 instead of pass or fail: 0 no visibility, 1 telemetry available, 2 a hunt can find it, 3 an alert fires, 4 the alert is triaged correctly and escalated in time, 5 the full response happens. A miss is classified by its cause: a visibility gap (the data isn't collected), a detection logic gap (the data is there but no rule uses it), an alert suppression gap (a rule exists but was tuned out or disabled), a process gap (the alert fired and nobody acted) or a timeliness gap (found, but too late). The cause decides who fixes it: a visibility gap goes to whoever onboards log sources and a process gap to the SOC lead, not to the detection engineer.

### Caldera, read from its documentation

MITRE's Caldera, introduced above as the other free emulation tool, automates step 4. This lesson describes Caldera but doesn't install or run it. Its documentation describes these parts:

- **Agents** are programs on the lab machines that connect back to the Caldera server at intervals to get instructions. Each one checks in on a sleep timer, runs what the server sends and returns the results. The default agent, Sandcat, can talk to the server over HTTP, DNS tunneling or a GitHub gist.
- **Abilities** each implement one ATT&CK technique as a YAML entry: the tactic, the technique ID and, for each platform, an executor (`sh`, `psh` for PowerShell or `cmd`) with its command and an optional cleanup. A parser can turn an ability's output into facts, pieces of information about a host such as a user name, which later abilities fill into their own commands. Stockpile, the plugin that holds Caldera's built-in abilities, includes "Domain Account Discovery": it runs `net user /domain` through cmd and maps to T1087.002.
- **Adversaries** are ordered lists of abilities: the profile Caldera emulates.
- **Operations** run an adversary against a group of agents. A planner sets the order; the default, atomic, sends one ability at a time in the adversary's order. An operation can run by itself or in manual mode, where the operator approves each command, and it waits a random 2 to 8 seconds between abilities by default. Its results download as a JSON report, which becomes the red side's record in the tracking table.

Put an ability next to an atomic test and you'll see the same idea: a technique ID, an executor, a command and a cleanup. The difference is delivery. An agent that checks in on a timer and runs whatever commands a server sends is a command-and-control (C2) agent, and Caldera is a C2 framework built for testing. That's why this course reads it instead of running it, and why Module 22's red team lesson teaches the beacon timing, network fingerprints and named pipes that give such agents away. If you use Caldera at work, run it only in an isolated lab or under a written test plan, and tell the SOC which hosts carry agents, or their check-ins will look exactly like the intrusion they imitate. A purple team that wants to know whether domain discovery from a workstation is seen would build an operation from abilities like Domain Account Discovery; in Northstar's terms, that's the discovery candidate in Try it Part 5.

### Check your understanding

1. How does purple teaming differ from a red team assessment like CISA's, in what each side is trying to achieve?
2. A colleague is about to run an atomic test straight from the library. Explain three things they should check in its definition first.
3. A colleague turned off logging and EDR so the emulation would run cleanly. Explain why that makes the test pointless for detection engineering.

## Mapping detection coverage to ATT&CK

### The problem

Testing one technique at a time tells you whether one rule works. A SOC lead needs the bigger picture: which parts of an attack would Northstar see at all, which has it proven, and where is it blind? Without a map, teams write detections for whatever they read about last, and whole tactics go uncovered.

### Detection coverage

**Detection coverage** is the set of attacker techniques an organization has at least one detection for, usually mapped to ATT&CK and summarized per tactic. [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1)'s coverage matrix asked which log sources could show a behavior; detection coverage asks which behaviors have a rule watching for them. The usual way to show it is a heat map of the ATT&CK matrix; MITRE's free ATT&CK Navigator draws one from a layer file, a JSON file that gives each technique ID a score or a color. The teaching tool below prints a table instead.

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

The picture draws the same table to scale: each tactic's techniques in gray, with the covered and validated ones laid over them.

![Northstar's detection coverage per ATT&CK v20.0 tactic, drawn to scale. Each gray bar is the tactic's number of techniques, from 9 to 34; laid over it, the covered techniques and, darker, the validated ones. Execution, persistence and privilege escalation have 2 covered and 1 validated each; credential access and impact 1 covered and validated; collection and command and control 1 covered, none validated. The other eight tactics, including discovery with 34 techniques, have none. In all, 10 covered cells and 5 validated.](assets/15-05-coverage-bars.svg)

Nine detections cover ten technique-and-tactic cells, because some techniques serve several tactics (a scheduled task is execution, persistence and privilege escalation), while some rules share a cell: both password rules land on T1110 Brute Force, and both account rules on T1098 Account Manipulation. And most of the matrix is empty: no coverage at all for initial access, stealth, defense impairment, discovery, lateral movement or exfiltration. Discovery has 34 techniques and Northstar watches none of them. Only five of the ten covered cells are validated.

How the tool reads ATT&CK: the data file is a STIX bundle. STIX is the JSON format MITRE publishes ATT&CK in, and a bundle is one JSON object whose `objects` list holds everything, each object with a `type`. Techniques and sub-techniques are `attack-pattern` objects; the T-number sits in `external_references`, in the entry whose `source_name` is `mitre-attack` (that's what `ext_id` finds), and the tactics are the `phase_name` values in `kill_chain_phases`. The single `x-mitre-matrix` object lists the tactics in matrix order. `live` drops objects that ATT&CK has `revoked` (replaced by another technique) or marked `x_mitre_deprecated` (retired). `next(...)` returns the first item a generator expression produces. `covered.setdefault(key, [])` returns the list stored under `key`, creating an empty one first if there isn't one, so `.append` always works. A sub-technique's rule is filed under its parent (`'T1110.003'.split('.')` gives `['T1110', '003']`, and the tool keeps the first part), and the table counts parent techniques only. With a tactic name as the third argument, the tool lists that tactic's techniques and stops at `sys.exit()`.

Two shortcuts matter. First, rolling rules up to the parent flatters you: two rules for password guessing and spraying mark all of T1110 Brute Force covered, including password cracking and credential stuffing, which they don't watch. Real coverage tracking scores each sub-technique. Second, a detection mapped to an ID that isn't live in this ATT&CK version stops the tool with a `KeyError` traceback. That isn't only a typo risk: ATT&CK retires and moves techniques. ATT&CK v19 (April 2026) split the old Defense Evasion tactic into **Stealth** (hiding, looking like normal activity) and **Defense Impairment** (breaking security tools, logging and pipelines), which is why the table has those two rows and no defense-evasion row, and some techniques got new IDs: Disable or Modify Tools moved from T1562.001 to T1685. Older reports and rule sets still use the old names and IDs. Every ATT&CK upgrade means checking each rule's mapping; Try it Part 4 shows what that looks like.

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

Two of 22 persistence techniques are covered, and the detail shows how thin even that is. Scheduled Task/Job is only partly validated, as the atomic tests showed. Account Manipulation has one proven rule (admin group changes) and one never tested (new MFA device). Twenty persistence techniques have nothing. A reasonable next step isn't to write twenty rules; it's to pick the two or three persistence techniques that the threats Northstar worries about actually use, check that the logs can show them ([What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1)), write the rules, and prove them with atomic tests.

### Tracking results over time

A coverage table is a snapshot. A purple team program needs history: which procedures ran, when, what each defensive tool did, and whether a rule that once fired still does. Teams start with a spreadsheet and often move to a tracker such as VECTR, a free purple team tracking platform from Security Risk Advisors. VECTR groups test cases (one procedure, run once) into campaigns, and records an outcome for each defensive tool on each test case. Its outcome values, in priority order, are Blocked, Alerted, Logged, None, N/A and TBD (to be determined: not run yet). A test case's overall outcome is the highest-priority outcome any tool achieved, so if the EDR only logged the action but the SIEM alerted, the test case counts as Alerted.

For the picture, teams export each round as an ATT&CK Navigator layer. A **Navigator layer** is a JSON file in MITRE's published layer format (version 4.5) that gives techniques scores, colors and comments; the Navigator draws it as a colored matrix. A layer needs a `name`, a `domain` (`enterprise-attack`) and a `versions` object, and lists `techniques`, each with a `techniqueID` and, optionally, a `score` and a `comment`; a `gradient` turns scores into colors. PTEF suggests keeping four kinds of layer: the baseline before an exercise, the adversary's techniques from CTI, the exercise results, and the coverage after the fixes. The Navigator can also build a new layer from loaded ones with a score expression, so `b-a` shows what changed between two rounds. Keep the layers in version control next to the detection rules.

Comparing rounds catches the most important event in a purple team program: a **detection regression**, a technique that was detected in an earlier round and isn't anymore. Rules break quietly. A log source stops forwarding, a field is renamed, an exception grows too wide, a product update changes an event. Only re-running proven tests finds the break before an intruder does.

### Worked example: two rounds and a diff

Northstar ran two purple team rounds, in September and December. Each row of the tracking file is one test case in one round, with the outcome from each of two tools, the EDR and the SIEM. The data is made up for this lesson from this lesson's atomic tests and Northstar's detections; the outputs were captured in WSL2 Ubuntu 24.04 (Python 3.12.3) in December 2026. This block writes `rounds.csv` and `track.py`, which prints one round, works out each test case's overall outcome and writes that round's layer, then tracks round 1:

**Linux**

```bash
# Make the lab folder if it isn't there yet, and move into it
mkdir -p ~/m15lab/emulation && cd ~/m15lab/emulation
# Write rounds.csv: two purple team rounds, one row per test case, with each defense tool's outcome (made-up data)
cat > rounds.csv <<'CSV'
round,date,case,technique,procedure,edr,siem
1,2026-09-15,TC1,T1053.005,Atomic T1053.005 test 2 (schtasks),Logged,Alerted
1,2026-09-15,TC2,T1053.005,Atomic T1053.005 test 4 (cmdlet),Logged,None
1,2026-09-15,TC3,T1059.001,Office app starts encoded PowerShell,Logged,Alerted
1,2026-09-15,TC4,T1087.002,net user /domain on a workstation,Logged,None
1,2026-09-15,TC5,T1490,Shadow copy deletion,Blocked,Alerted
1,2026-09-15,TC6,T1021.001,RDP logon not from the jump host,TBD,TBD
2,2026-12-01,TC1,T1053.005,Atomic T1053.005 test 2 (schtasks),Logged,Alerted
2,2026-12-01,TC2,T1053.005,Atomic T1053.005 test 4 (cmdlet),Logged,Alerted
2,2026-12-01,TC3,T1059.001,Office app starts encoded PowerShell,Logged,None
2,2026-12-01,TC4,T1087.002,net user /domain on a workstation,Logged,None
2,2026-12-01,TC5,T1490,Shadow copy deletion,Blocked,Alerted
2,2026-12-01,TC6,T1021.001,RDP logon not from the jump host,None,Alerted
CSV
# Write track.py: prints one round's test cases with their overall outcome and writes that round's Navigator layer
cat > track.py <<'PY'
#!/usr/bin/env python3
"""Track a purple team round in the style of VECTR and write an ATT&CK Navigator layer (teaching tool).
Usage: python3 track.py rounds.csv ROUND"""
import csv, json, sys

ORDER = ['Blocked', 'Alerted', 'Logged', 'None', 'TBD']   # VECTR's priority: the best tool outcome wins
SCORE = {'Blocked': 3, 'Alerted': 2, 'Logged': 1, 'None': 0}  # teaching scale for the layer; TBD stays unscored

rnd = sys.argv[2]
rows = [r for r in csv.DictReader(open(sys.argv[1])) if r['round'] == rnd]
print('%-4s %-10s %-36s %-8s %-8s %s' % ('case', 'technique', 'procedure', 'edr', 'siem', 'outcome'))
worst, cases, tally = {}, {}, {}
for r in rows:
    outcome = min((r['edr'], r['siem']), key=ORDER.index)
    tally[outcome] = tally.get(outcome, 0) + 1
    print('%-4s %-10s %-36s %-8s %-8s %s' % (r['case'], r['technique'], r['procedure'][:36], r['edr'], r['siem'], outcome))
    if outcome in SCORE:                       # a technique scores its WEAKEST tested procedure
        t = r['technique']
        worst[t] = min(worst.get(t, 3), SCORE[outcome])
        cases.setdefault(t, []).append(r['case'] + ' ' + outcome)
print('round %s: %d test cases;' % (rnd, len(rows)), ', '.join('%s %d' % (o, tally[o]) for o in ORDER if o in tally))
layer = {'name': 'Northstar purple team round ' + rnd,
         'versions': {'attack': '20', 'navigator': '5.3.2', 'layer': '4.5'},
         'domain': 'enterprise-attack',
         'description': 'Score = weakest outcome among the technique\'s test cases (made-up data)',
         'techniques': [{'techniqueID': t, 'score': s, 'comment': '; '.join(cases[t])} for t, s in sorted(worst.items())],
         'gradient': {'colors': ['#ff6666', '#ffe766', '#8ec843'], 'minValue': 0, 'maxValue': 3}}
json.dump(layer, open('layer-r%s.json' % rnd, 'w'), indent=1)
print('wrote layer-r%s.json with %d techniques' % (rnd, len(worst)))
PY
# Track round 1
python3 track.py rounds.csv 1
```

```text
case technique  procedure                            edr      siem     outcome
TC1  T1053.005  Atomic T1053.005 test 2 (schtasks)   Logged   Alerted  Alerted
TC2  T1053.005  Atomic T1053.005 test 4 (cmdlet)     Logged   None     Logged
TC3  T1059.001  Office app starts encoded PowerShell Logged   Alerted  Alerted
TC4  T1087.002  net user /domain on a workstation    Logged   None     Logged
TC5  T1490      Shadow copy deletion                 Blocked  Alerted  Blocked
TC6  T1021.001  RDP logon not from the jump host     TBD      TBD      TBD
round 1: 6 test cases; Blocked 1, Alerted 2, Logged 2, TBD 1
wrote layer-r1.json with 4 techniques
```

How it works:

- `min((r['edr'], r['siem']), key=ORDER.index)` picks whichever tool outcome comes first in `ORDER`, VECTR's priority: Blocked beats Alerted, which beats Logged. TC5 was blocked by the EDR and alerted in the SIEM, so it counts as Blocked.
- `SCORE` turns outcomes into numbers from 0 to 3 for the layer. That scale is this lesson's teaching choice, not a standard; PTEF's 0 to 5 grade says more, but needs a person's judgment of the triage and response. TBD isn't in `SCORE`, so a test case not yet run leaves its technique unscored instead of scoring it 0. That's why round 1 has six test cases but only four techniques in its layer.
- Each technique gets the score of its weakest test case (`worst[t] = min(...)`). T1053.005 has two test cases in round 1, Alerted and Logged, so it scores 1. Scoring the best case instead would hide the cmdlet path, the mistake the coverage section warned about.
- `json.dump(layer, ..., indent=1)` writes the layer file. Its `versions` object names the ATT&CK version, the Navigator version and the layer format it was written for. In the ATT&CK Navigator website, open a new tab, choose "Open Existing Layer" and then "Upload from local" to see it as a colored matrix.

Track round 2:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/emulation
# Track round 2
python3 track.py rounds.csv 2
```

```text
case technique  procedure                            edr      siem     outcome
TC1  T1053.005  Atomic T1053.005 test 2 (schtasks)   Logged   Alerted  Alerted
TC2  T1053.005  Atomic T1053.005 test 4 (cmdlet)     Logged   Alerted  Alerted
TC3  T1059.001  Office app starts encoded PowerShell Logged   None     Logged
TC4  T1087.002  net user /domain on a workstation    Logged   None     Logged
TC5  T1490      Shadow copy deletion                 Blocked  Alerted  Blocked
TC6  T1021.001  RDP logon not from the jump host     None     Alerted  Alerted
round 2: 6 test cases; Blocked 1, Alerted 3, Logged 2
wrote layer-r2.json with 5 techniques
```

Round 2 has more alerts than round 1 and nothing left untested. A short report would stop there. Now compare the two layers technique by technique; `layerdiff.py` prints each technique's old score, its new one and what changed:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/emulation
# Write layerdiff.py: compares the scores in two Navigator layers, technique by technique
cat > layerdiff.py <<'PY'
#!/usr/bin/env python3
"""Compare two ATT&CK Navigator layers technique by technique (teaching tool).
Usage: python3 layerdiff.py OLD.json NEW.json"""
import json, sys

def scores(path):
    return {t['techniqueID']: t.get('score') for t in json.load(open(path))['techniques']}

old, new = scores(sys.argv[1]), scores(sys.argv[2])
for tid in sorted(set(old) | set(new)):
    a, b = old.get(tid), new.get(tid)
    if a is None:
        change = 'new'
    elif b is None:
        change = 'dropped'
    else:
        change = 'improved' if b > a else 'REGRESSED' if b < a else 'same'
    print('%-10s %2s -> %-2s %s' % (tid, '-' if a is None else a, '-' if b is None else b, change))
PY
# Compare round 1 with round 2
python3 layerdiff.py layer-r1.json layer-r2.json
```

```text
T1021.001   - -> 2  new
T1053.005   1 -> 2  improved
T1059.001   2 -> 1  REGRESSED
T1087.002   1 -> 1  same
T1490       3 -> 3  same
```

Read the diff:

- **T1053.005 improved** from 1 to 2: the cmdlet test (TC2) now alerts, the fix from Try it Part 3.
- **T1059.001 regressed** from 2 to 1: the encoded PowerShell rule alerted in September and didn't in December, although the EDR still logged the action. Something changed in between. In a real program that's a ticket for the detection engineer, with the dates to search between.
- **T1021.001 is new:** the RDP rule, a candidate in Try it Part 5, was built after round 1 and alerted in its first test.
- **T1087.002 stayed at 1:** `net user /domain` is logged and nothing alerts, a known gap waiting for an allowlist of the admins and scripts that run it.
- **T1490 stayed at 3,** blocked both times.

The round 2 summary line hides the regression; the diff shows it.

### Building a purple team function

PTEF describes three stages. Most organizations start with single purple team exercises, planned and run as events. Next comes an operationalized purple team: a virtual team of CTI, red and blue people who act whenever new intelligence arrives, run the new procedure in a small exercise and record it. Some organizations go on to hire dedicated purple team staff to coordinate exercises or run breach and attack simulation tools.

The roles exist even when one person holds several: a sponsor who backs the work and receives the results; an exercise coordinator who plans, times and takes notes; CTI, who choose and describe the adversary; the red side, who run the procedures; and the blue side, the SOC, hunt and incident response people, who find and respond. At Northstar's two-person scale, one analyst might write the plan from a CTI report and run the atomic tests while the other watches the SIEM as on any shift.

A workable rhythm, adapted from PTEF's suggested cadence: re-run every proven test case on a schedule (PTEF suggests weekly, scripted or automated), so regressions surface within days; run a small exercise of five to ten new or changed procedures each month; and run a full scenario exercise each quarter, reported to the sponsor with the before and after layers. Report the detection rate (test cases alerted or blocked, out of those run), the average grade, the time from execution to detection, the gaps by type, the regressions found and what was fixed since last time. The trend across rounds matters more than any one number.

### Check your understanding

4. Northstar's map shows Scheduled Task/Job as covered. Give two reasons that doesn't mean a scheduled-task persistence would be caught.
5. A manager doubts that nine detections can cover more than nine cells of the tactic table. Explain how they can.
6. The SOC lead wants to reach 50% coverage in every tactic this year. What's wrong with that goal, and what would you propose instead?

## Common mistakes

**Running atomic tests outside an isolated lab.** They perform real attacker actions. Use a snapshotted VM you own, with permission, and revert it afterward.

**Skipping the cleanup and the revert.** A forgotten test task or registry change becomes a mystery for the next person, or a real weakness.

**Counting a mapping as protection.** A technique ID on a rule is a claim. Only an emulation run that fires the rule turns it into evidence. Evidence ages, too: re-run proven tests on a schedule to catch regressions.

**Testing one procedure and calling the technique covered.** Attackers have many ways to perform each technique. Test several variants, as the 14 scheduled-task tests show.

**Chasing a full heat map.** Coverage percentages reward easy, noisy rules. Prioritize by your threats and your data, and measure precision and recall for what you build.

## Try it

This exercise takes about 55 minutes. Every part runs as your ordinary user in `~/m15lab/emulation`. Parts 1 to 5 reuse four files from the worked examples, `T1053.005.yaml`, `enterprise-attack.json`, `detections.json` and `coverage.py`, and Part 6 reuses `rounds.csv`, `track.py`, `layerdiff.py` and `layer-r2.json` from the tracking worked example. If any is missing (`ls ~/m15lab/emulation` shows what's there), run the worked-example blocks above again, in order. No part runs an atomic test, and none changes the original `detections.json`: changed versions go into new files.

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

**Linux**
```
# Install PyYAML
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

The SOC lead has time for two new pieces of detection work this quarter. (In the tracking example's timeline, this decision comes between rounds 1 and 2.) The purple team's notes (made up for this exercise) list four candidates:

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

**Part 6: Record a third round**

Purpose: add a round, find what changed, and see what a layer leaves out.

Round 3 came two weeks after round 2. Northstar re-ran only the two test cases it had fixed since then, TC3 and TC4 (whose rule now has the allowlist it was waiting for), and tested the "New MFA device" rule for the first time as TC7. The block writes the round into a copy of the tracking file, tracks it and compares it with round 2:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/emulation
# Copy rounds.csv to rounds3.csv
cp rounds.csv rounds3.csv
# Add round 3: TC3 and TC4 after their fixes, and a new test case TC7 (made-up data)
printf '3,2026-12-15,TC3,T1059.001,Office app starts encoded PowerShell,Logged,Alerted\n3,2026-12-15,TC4,T1087.002,net user /domain on a workstation,Logged,Alerted\n3,2026-12-15,TC7,T1098.005,New MFA device then a new address,None,Alerted\n' >> rounds3.csv
# Track round 3 from the new file
python3 track.py rounds3.csv 3
# Compare round 2 with round 3
python3 layerdiff.py layer-r2.json layer-r3.json
```

```text
case technique  procedure                            edr      siem     outcome
TC3  T1059.001  Office app starts encoded PowerShell Logged   Alerted  Alerted
TC4  T1087.002  net user /domain on a workstation    Logged   Alerted  Alerted
TC7  T1098.005  New MFA device then a new address    None     Alerted  Alerted
round 3: 3 test cases; Alerted 3
wrote layer-r3.json with 3 techniques
T1021.001   2 -> -  dropped
T1053.005   2 -> -  dropped
T1059.001   1 -> 2  improved
T1087.002   1 -> 2  improved
T1098.005   - -> 2  new
T1490       3 -> -  dropped
```

Expected: three test cases, all Alerted, then six diff lines: two `improved`, one `new` and three `dropped`. Which rules got better, and why do T1021.001, T1053.005 and T1490 say `dropped`? What should a program do about it?

If it differs: `No such file or directory` means `track.py`, `layerdiff.py` or `layer-r2.json` is missing: run the three blocks of the tracking worked example again, in order. A `ValueError` that names an outcome means it's misspelled; outcomes must be written exactly as in `ORDER`.

## Summary

- Adversary emulation carries out attacker techniques safely and with permission, to test whether defenses detect them.
- Atomic Red Team provides small atomic tests, one technique or procedure each, with setup and cleanup; Invoke-AtomicRedTeam runs them.
- Run tests only in an isolated, snapshotted lab with the real detection stack on; read each test and its cleanup first; expect antivirus to react.
- Purple teaming pairs running techniques with tuning detections until they fire.
- Scenario-based purple teaming runs an emulation plan one procedure at a time in the open, grades each result and classifies each miss by its cause.
- Track each test case per tool and per round, export each round as a Navigator layer and compare rounds to catch detection regressions. Caldera automates emulation, but it is itself a C2 framework.
- Detection coverage maps detections to ATT&CK techniques per tactic. Coverage isn't proof: track validation, test several procedures per technique, and prioritize by threat and data rather than chasing percentages.

### Key terms

- **Adversary emulation:** Deliberately carrying out an attacker's techniques, safely and with permission, to test whether defenses prevent, detect and respond to them.
- **Atomic test:** A small, self-contained test that performs one ATT&CK technique or procedure on a test system, with setup and cleanup commands.
- **Purple teaming:** Attackers' and defenders' skills working together on the same exercise, running techniques and tuning detections until they work.
- **Detection coverage:** The set of attacker techniques an organization has at least one detection for, usually mapped to ATT&CK per tactic.
- **Emulation plan:** The ordered list of procedures a purple team will run to emulate an adversary, each mapped to ATT&CK, with its setup, commands and cleanup.
- **Navigator layer:** A JSON file in MITRE's layer format that gives ATT&CK techniques scores, colors and comments, drawn by the ATT&CK Navigator as a colored matrix.
- **Detection regression:** A technique that an earlier test round detected and a later one no longer does.

## Check your answers

1. **A red team tries to achieve its goal without being noticed,** testing whether defenders detect and respond on their own. **A purple team wants to be seen:** attackers and defenders work together, run a technique, check what the tools logged and tune until the detection fires.
2. Any three of: **the commands it runs; whether it needs administrator rights; its prerequisites (what it downloads or installs); its cleanup commands; which platforms it supports; its input arguments and their defaults.**
3. **Because the question is whether the detection stack sees the technique.** With logging or EDR off, a rule can't fire, so a run tells you nothing about the configuration you actually use.
4. For example: **the rule only watches `schtasks.exe`, so tasks created with PowerShell cmdlets, WMI or the registry (tests 4, 6 and 10 above) may be missed; and it's only partly validated, so nobody has proven it fires on every variant in the real pipeline.** Logging gaps on some hosts would also leave it blind there.
5. **Because many techniques belong to several tactics.** Scheduled Task counts under execution, persistence and privilege escalation, and Account Manipulation under persistence and privilege escalation, so one rule can fill a cell in each.
6. **A percentage target rewards easy, noisy or untested rules, and treats every technique as equally important.** A better goal: identify the techniques used by the threats relevant to Northstar, confirm the log sources exist, write detections for the top few in each important tactic, and validate each with emulation, measuring precision and recall.

**Try it answers.**

1. Part 1: the real run listed nine lateral movement techniques (T1021 Remote Services, T1072, T1080, T1091, T1210, T1534, T1550, T1563, T1570), **none covered**, and `grep -c` printed 9. T1021 Remote Services is a sensible start: Northstar's administrators use RDP and SSH through the jump host, so remote logons that don't come from the jump host are a high-value, low-noise signal ([Trust zones and management paths](../13_Security_architecture_and_resilience/13-02_trust-zones.md) (Lesson 13.2)).
2. Part 2: the real run printed test 4, "Powershell Cmdlet Scheduled Task", which builds a task with `New-ScheduledTaskAction`, `New-ScheduledTaskTrigger` and related cmdlets, registers it with `Register-ScheduledTask AtomicTask`, and cleans up with `Unregister-ScheduledTask`. No `schtasks.exe` runs, so a process-creation rule for `schtasks.exe` can't see it.

    The detection needs the task-creation event itself: Windows Security event 4698, "A scheduled task was created", which requires the "Audit Other Object Access Events" policy, or event 106 ("task registered") in the Task Scheduler operational log, which [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1)'s inventory found disabled on a default Windows 11 PC. DET0441 also lists Sysmon file-creation and registry events, because registering a task writes a task file and registry entries.

    A run plan: the snapshotted, isolated Windows VM with Sysmon, auditing and forwarding on, no prerequisites to fetch; expect 4698 (or 106) for `AtomicTask` and a `powershell.exe` process; run the cleanup, confirm the task is gone, then revert.

    The admin flag is false, but the task's principal is the Administrators group at the highest run level, and a standard user may not be allowed to register a task for that group, so plan to run it from an elevated session and confirm in the lab. Read the commands, not only the flag.
3. Part 3: `grep -c` printed `detections.json:1` and `detections-fixed.json:0`, and the real run changed three rows in the `validated` column: **execution, persistence and privilege-escalation each went from 1 to 2.** Every tactic that Scheduled Task belongs to gains a validated technique. The `covered` column doesn't change, because the technique was already covered; only the evidence improved.
4. Part 4: **T1562.001 is revoked in v20.0** (replaced by T1685 when v19 split Defense Evasion), so `live` drops it and `techniques['T1562.001']` raises a `KeyError`. After the remap, T1685 appears under defense-impairment with the rule marked `[no]`. Every ATT&CK upgrade, each mapping has to be checked against the new data; in a detection-as-code pipeline ([Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4)) a test that fails when a rule names a technique that isn't live catches this before it reaches a report.
5. Part 5: there's no single right answer, but a defensible choice is **the RDP rule and the MFA-device emulation run**. The RDP rule fills an empty tactic with low noise from logs Northstar already has, and CISA's red team moved laterally for months unseen. Proving the MFA rule turns an existing claim into evidence, which a new rule can't do. Defer domain account discovery until there's an allowlist of the scripts and admins that run it, or it will flood the queue, and defer the Defender rule until its log is forwarded (log source first, [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1)). Tell the SOC lead that shipping both new rules untested would raise `covered` without raising `validated`, as Part 5's table showed, so each new rule ships with an emulation run and a precision check.
6. Part 6: the real run printed three Alerted test cases. **T1059.001 and T1087.002 improved from 1 to 2:** the encoded PowerShell rule fires again and the domain account rule now alerts. **T1098.005 is new at 2,** the MFA rule's first proof. The three `dropped` lines aren't losses: round 3 didn't run those test cases, and a layer shows only what its round tested. A program either carries each technique's last result forward with its date, or re-runs every proven test case every round. Otherwise a layer can make coverage look worse than it is, or, if nobody compares rounds, hide a real regression. That's why proven tests belong in a scheduled regression run.

## Sources and further reading

Sources and facts checked as of November 5, 2026. The sources of the purple teaming sections were checked on December 8, 2026.

- CISA, [CISA Red Team Shares Key Findings to Improve Monitoring and Hardening of Networks (AA23-059A)](https://www.cisa.gov/sites/default/files/2023-03/aa23-059a-cisa_red_team_shares_key_findings_to_improve_monitoring_and_hardening_of_networks_1.pdf) (February 28, 2023): three-month assessment in 2022; "Despite having a mature cyber posture, the organization did not detect the red team's activity"; recommendations to exercise, test and validate the security program against ATT&CK techniques.
- Red Canary, [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team): test definitions, including [T1053.005 at commit 7107ec4](https://github.com/redcanaryco/atomic-red-team/blob/7107ec4e200d5a337487dbaee5a379586206586d/atomics/T1053.005/T1053.005.yaml) (October 27, 2026; 14 tests, eight with `elevation_required: true`, checked November 13, 2026; the file on `master` changes over time).
- Red Canary, [Invoke-AtomicRedTeam wiki](https://github.com/redcanaryco/invoke-atomicredteam/wiki): safety warnings; [Installing Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam/wiki/Installing-Invoke-AtomicRedTeam) (checked November 8, 2026: the Gallery `Install-Module` line, the separate `install-atomicsfolder.ps1` and `Install-AtomicsFolder` for the test definitions, the installer-script alternative, and the warning that the atomics folder holds files likely to trigger antivirus alerts); [List Atomic Tests](https://github.com/redcanaryco/invoke-atomicredteam/wiki/List-Atomic-Tests); [Check or Get Prerequisites](https://github.com/redcanaryco/invoke-atomicredteam/wiki/Check-or-Get-Prerequisites-for-Atomic-Tests); [Execute Atomic Tests (Local)](https://github.com/redcanaryco/invoke-atomicredteam/wiki/Execute-Atomic-Tests-%28Local%29); [Cleanup After Executing Atomic Tests](https://github.com/redcanaryco/invoke-atomicredteam/wiki/Cleanup-After-Executing-Atomic-Tests).
- Microsoft, [about_Execution_Policies](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies) (checked November 22, 2026: when every scope is Undefined the effective policy is Restricted on Windows clients; a Process-scope policy lasts until the session closes).
- MITRE, [Caldera](https://caldera.mitre.org/) (checked November 13, 2026): "an open-source cybersecurity platform for automated adversary emulation"; [Caldera documentation: Basic Usage](https://caldera.readthedocs.io/en/latest/Basic-Usage.html): adversaries are lists of abilities.
- Zscaler, [Zscaler Completes Acquisition of Red Canary to Accelerate Innovations in Agentic AI-driven Security Operations](https://www.zscaler.com/press/zscaler-completes-acquisition-red-canary-accelerate-innovations-agentic-ai-driven-security) (August 1, 2025).
- MITRE ATT&CK, [Versions of ATT&CK](https://attack.mitre.org/resources/versions/) (checked November 8, 2026), and the [index of attack-stix-data](https://github.com/mitre-attack/attack-stix-data/blob/master/index.json) (read January 1, 2027): v20.0 is dated October 13, v20.1 November 5 and v20.2 December 23, 2026; this lesson pins v20.0 so its outputs reproduce.
- MITRE ATT&CK, Enterprise ATT&CK v20.0 data from [attack-stix-data](https://github.com/mitre-attack/attack-stix-data) (`enterprise-attack-20.0.json`, the same file as Module 12); technique counts per tactic come from it, counting techniques that aren't revoked or deprecated. [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) draws coverage heat maps.
- MITRE ATT&CK, [Updates - October 2025](https://attack.mitre.org/resources/updates/updates-october-2025) (v18): detections in techniques replaced with detection strategies and analytics, data sources deprecated; [DET0441: Detection of Suspicious Scheduled Task Creation and Execution on Windows](https://attack.mitre.org/detectionstrategies/DET0441) (checked November 13, 2026): analytic AN1221 and its log sources.
- MITRE ATT&CK, [Updates - April 2026](https://attack.mitre.org/resources/updates/updates-april-2026) (v19): the split of Defense Evasion into Stealth and Defense Impairment; [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) (Defense Impairment; the old T1562.001 page redirects here).
- Microsoft Learn, [4698(S): A scheduled task was created](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698): generated by the "Audit Other Object Access Events" subcategory.
- Microsoft Learn, [Event ID 106 - General Task Registration](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc774938%28v=ws.10%29) (archived Windows Server 2008 R2 page): "The user ... registered the Task Scheduler task ...".
- Course test on a Windows 11 PC, November 5, 2026: Microsoft Defender's detection name for `T1059.001.yaml`, read with `Get-MpThreatDetection`.
- SCYTHE, [Purple Team Exercise Framework](https://github.com/scythe-io/purple-team-exercise-framework), version 4 ([PTEFv4.md at commit bebd834](https://github.com/scythe-io/purple-team-exercise-framework/blob/bebd834e381f2028c36dcfa8961a32d5a479aa25/PTEFv4.md), read December 8, 2026): the exercise flow, graded outcome scoring from 0 to 5, the gap categories, the four layer types, the testing cadence, and exercises, operationalized and dedicated purple teams.
- MITRE Center for Threat-Informed Defense, [Adversary Emulation Library](https://github.com/center-for-threat-informed-defense/adversary_emulation_library) (README read December 8, 2026): full and micro emulation plans.
- MITRE, [Caldera documentation: Learning the terminology](https://caldera.readthedocs.io/en/latest/Learning-the-terminology.html) and [Basic Usage](https://caldera.readthedocs.io/en/latest/Basic-Usage.html) (checked December 8, 2026): agents that connect back at intervals for instructions and Sandcat's channels; abilities, adversaries, operations, facts and planners; the atomic planner, manual mode, the default 2 to 8 second jitter and the JSON report.
- MITRE, [stockpile ability "Domain Account Discovery"](https://github.com/mitre/stockpile/blob/996ec41cd1c5d1c7cc09e620fc55dabe5aefd9cc/data/abilities/discovery/c7ec57cd-933e-42b6-99a4-e852a9e57a33.yml) (commit 996ec41, April 30, 2026): `net user /domain` through cmd, T1087.002.
- Security Risk Advisors, [VECTR documentation](https://docs.vectr.io/) and [Recording Outcomes](https://docs.vectr.io/user/recording-outcomes/) (checked December 8, 2026): assessment groups, campaigns and test cases; the outcome priority Blocked, Alerted, Logged, None, N/A, TBD.
- MITRE, [ATT&CK Navigator layer format 4.5](https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md) and [Navigator usage guide](https://github.com/mitre-attack/attack-navigator/blob/master/USAGE.md) (read December 8, 2026; Navigator 5.3.2 per its nav-app/package.json): the required fields and gradient, creating a layer from other layers with a score expression, and "Open Existing Layer".

---

Previous: [Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4)

[Module 15 overview](00_Module_overview.md)

Next: [Detection as code](15-06_detection-as-code.md) (Lesson 15.6)

# Lesson 14.1: What to log and why

Module 14: Logging, SIEM and security operations · about 195 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

In mid-June 2023, a U.S. federal civilian agency noticed something odd in its Microsoft 365 audit logs: `MailItemsAccessed` events, which record a mailbox being read, from an application ID that never normally read mailboxes there. It reported the activity to Microsoft and CISA.

Microsoft found that a China-based espionage actor had accessed and exfiltrated unclassified email from a small number of accounts. CISA and the FBI's joint advisory, AA23-193A, was blunt about how it was caught: they weren't aware of any other audit logs or events that would have detected the activity.

At the time, that event was only recorded for customers with Microsoft's premium audit licensing. That changed because of this case: on July 19, 2023, working with CISA, Microsoft announced that customers on its standard audit tier would get detailed email-access logs and more than 30 other log types that had been premium-only, rolling out from September 2023, and that standard audit retention would rise from 90 to 180 days. Microsoft's documentation now lists `MailItemsAccessed` as part of Audit (Standard).

The lesson for you hasn't changed: check which events your own license and settings actually record, before you need them.

The agency caught a nation-state intruder because it had chosen, and paid for, the right log source, and somebody was looking at it. Organizations without it had no record that their mail had been read at all.

You've already read logs in [Linux logging and auditing](../03_Linux_fundamentals/03-05_linux-logging.md) (Lesson 3.5) and [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5). This module is about operating them as a security function: deciding what to collect, getting it to one place, turning it into alerts, and working those alerts. It starts with the decision everything else depends on. You can't detect, investigate or prove anything that was never logged, or that was logged and then overwritten before anyone looked.

## Before you start

This lesson builds on these:

- Linux logs, the systemd journal, log rotation and the audit system, from [Linux logging and auditing](../03_Linux_fundamentals/03-05_linux-logging.md) (Lesson 3.5).
- Windows event logs, channels, event IDs, retention, audit policy and Sysmon, from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5).
- Requirement B5 (auditors can show who exported what over the past year), from [Architecture from requirements](../13_Security_architecture_and_resilience/13-01_security-architecture.md) (Lesson 13.1).
- The central log store, its separate administrators and the hash chain, from [Third-party integrations](../13_Security_architecture_and_resilience/13-03_third-party-integrations.md) (Lesson 13.3), and offline and immutable copies, from [Backups, RTO and RPO](../13_Security_architecture_and_resilience/13-05_backups.md) (Lesson 13.5).
- HMAC, from [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1).
- A terminal: your WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. Run the blocks in order in one terminal: the first Linux block creates and enters `~/m14lab/log-sources`, and every file a later block reads comes from an earlier block. Nothing in the labs needs `sudo`; only the jq install below does. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3, jq 1.7.1) in November 2026.
- `python3`, `jq` and `unzip`. `python3` is already there. If `jq --version` fails, install jq before the labs (it's a small package, the same tool as in [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3)). On Ubuntu 24.04, `jq --version` prints `jq-1.7` even though the package is 1.7.1. `unzip`, which unpacks the recorded attack telemetry in the process-tree example, isn't in the course's WSL2 image; `unzip -v` prints its version if you have it. This command installs both and changes the system: run it only in WSL2 or the lab guest.

**Linux**
```
# Install jq and unzip
sudo apt install jq unzip
```

## What you'll be able to do

- Start from the questions an investigation must answer and map each one to the log sources that answer it.
- Measure how much history a log really holds, and find sources that are missing, disabled or unreadable.
- Build a coverage matrix and name its gaps.
- Estimate log storage from event volume and choose hot and cold retention periods from requirements.
- Pseudonymize and redact log data so it stays useful for investigation while exposing less personal data.

## Event-source coverage

### The problem

Most organizations log whatever their systems log by default and hope it's enough. Defaults are designed for troubleshooting, not investigation. A Windows workstation, out of the box, doesn't record which programs ran with their command lines, keeps its PowerShell history for days, and may not let an ordinary account read its own Security log. When an incident happens, the questions are specific, and the logs either answer them or they don't.

### Start from the questions

A **log source** is any system, device or application that produces records of events for security use: a domain controller's Security log, the identity provider's sign-in log, a firewall, a web proxy, Sysmon on a workstation, the portal's own export log. Choosing log sources is easier if you start from the questions every investigation asks, and work backward:

| Question | Typical sources |
| --- | --- |
| Who signed in, from where, and how? | Identity provider sign-ins, domain controller logon and Kerberos events, VPN and jump host logs |
| What programs and scripts ran? | Sysmon process creation, PowerShell script block logging (event 4104), EDR |
| What accounts, groups and settings changed? | Domain controller account and group events, cloud audit logs, configuration management |
| What did each host connect to? | Firewall, DNS query logs, proxy, Sysmon network events |
| What data left, and who took it? | Application audit logs (portal exports), proxy uploads, cloud storage access logs |

EDR in the table is endpoint detection and response: software on each computer that records what runs there and can react to it. [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3) covers it.

A **coverage matrix** is a table that maps the questions or attack behaviors you need to detect and investigate against the log sources that would show them, so gaps are visible before an incident. The matrix also shows redundancy: if two sources answer the same question, losing one isn't fatal. [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5) builds a more detailed version against MITRE ATT&CK techniques; here the point is the habit of asking "which source would show this?" before you need the answer.

Three practical points decide whether a source is really covered. It must be *enabled* (several Windows channels are off by default). It must be *readable* by whatever collects it (the Windows Security log needs administrator rights or the Event Log Readers group). And it must *keep enough history*, which depends on how many events it writes and how big its file is allowed to grow, not on the calendar.

### Worked example: how much history does a Windows PC really keep?

This read-only PowerShell script lists nine Windows event logs, with each one's state, size limit, record count and the date of its oldest event. It changes nothing. It was run as an ordinary (non-administrator) user on a real Windows 11 PC on November 5, 2026, and the output below is unedited.

**Windows PowerShell**

```powershell
# Read-only: list Windows event logs, their size limits, record counts and oldest event.
$logs = 'Security', 'System', 'Application', 'Windows PowerShell',
        'Microsoft-Windows-PowerShell/Operational',
        'Microsoft-Windows-Sysmon/Operational',
        'Microsoft-Windows-TaskScheduler/Operational',
        'Microsoft-Windows-Windows Defender/Operational',
        'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'
# For each log name in the list ...
foreach ($l in $logs) {
    # ... try to read it; if anything fails, the catch at the end reports it instead of stopping
    try {
        # Read the log's settings and counts (-ListLog); stop into the catch on any error
        $i = Get-WinEvent -ListLog $l -ErrorAction Stop
        # Try to read the oldest event's date
        try {
            # Read the single oldest event (-MaxEvents 1 -Oldest) and keep its date as yyyy-MM-dd
            $o = (Get-WinEvent -LogName $l -MaxEvents 1 -Oldest -ErrorAction Stop).TimeCreated.ToString('yyyy-MM-dd')
        # If the log has no events, use "none"
        } catch { $o = 'none' }
        # Print one line: name, enabled, mode, size limit in MB, record count, oldest date, separated by | (-f fills the {n} slots)
        '{0}|{1}|{2}|{3}|{4}|{5}' -f $i.LogName, $i.IsEnabled, $i.LogMode,
            [math]::Round($i.MaximumSizeInBytes / 1MB, 1), $i.RecordCount, $o
    # If reading the log failed (not allowed, or not installed), print its name and the error message
    } catch {
        # Print the log's name and the error message
        '{0}|ERROR {1}' -f $l, $_.Exception.Message
    }
}
```

```text
Security|ERROR Could not retrieve information about the Security log. Error: Attempted to perform an unauthorized operation..
System|True|Circular|20|38005|2026-07-17
Application|True|Circular|20|28471|2026-07-15
Windows PowerShell|True|Circular|15|11240|2026-11-05
Microsoft-Windows-PowerShell/Operational|True|Circular|15|21867|2026-11-02
Microsoft-Windows-Sysmon/Operational|ERROR There is not an event log on the localhost computer that matches "Microsoft-Windows-Sysmon/Operational".
Microsoft-Windows-TaskScheduler/Operational|False|Circular|10||none
Microsoft-Windows-Windows Defender/Operational|True|Circular|16|17448|2025-12-20
Microsoft-Windows-TerminalServices-LocalSessionManager/Operational|True|Circular|1|1885|2026-03-30
```

Each line is name, enabled, mode, size limit in MB, record count and oldest event. Windows PowerShell runs on the Windows side of your PC, not in the Linux terminal, so the next block puts those nine lines into `inventory.txt` in your Linux terminal and lets a short loop turn the dates into days of history. To check your own PC later, replace the lines between `cat` and `EOF` with your own output:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m14lab/log-sources && cd ~/m14lab/log-sources
# Write inventory.txt: the inventory captured on the test VM (sample data)
cat > inventory.txt <<'EOF'
Security|ERROR Could not retrieve information about the Security log. Error: Attempted to perform an unauthorized operation..
System|True|Circular|20|38005|2026-07-17
Application|True|Circular|20|28471|2026-07-15
Windows PowerShell|True|Circular|15|11240|2026-11-05
Microsoft-Windows-PowerShell/Operational|True|Circular|15|21867|2026-11-02
Microsoft-Windows-Sysmon/Operational|ERROR There is not an event log on the localhost computer that matches "Microsoft-Windows-Sysmon/Operational".
Microsoft-Windows-TaskScheduler/Operational|False|Circular|10||none
Microsoft-Windows-Windows Defender/Operational|True|Circular|16|17448|2025-12-20
Microsoft-Windows-TerminalServices-LocalSessionManager/Operational|True|Circular|1|1885|2026-03-30
EOF
# Save the capture date, 2026-11-05, as seconds since 1970 (+%s)
captured=$(date -d 2026-11-05 +%s)
# Read the inventory one line at a time, splitting each line at | into six fields ...
while IFS='|' read -r name enabled mode mb records oldest; do
  # ... and sort each log by its "enabled" field:
  case $enabled in
    # an access error means the log needs administrator to read
    ERROR*unauthorized*) echo "$name: NOT READ (needs administrator)" ;;
    # any other error means the log isn't installed
    ERROR*)              echo "$name: MISSING (not installed)" ;;
    # False means the log is turned off
    False)               echo "$name: DISABLED" ;;
    # otherwise work out the days between its oldest event and the capture ...
    *) days=$(( (captured - $(date -d "$oldest" +%s)) / 86400 ))
       # ... and print them with the size limit, adding SHORT if under 30 days
       echo "$name: $days days of history in $mb MB$([ $days -lt 30 ] && echo '  SHORT')" ;;
  esac
done < inventory.txt
```

```text
Security: NOT READ (needs administrator)
System: 111 days of history in 20 MB
Application: 113 days of history in 20 MB
Windows PowerShell: 0 days of history in 15 MB  SHORT
Microsoft-Windows-PowerShell/Operational: 3 days of history in 15 MB  SHORT
Microsoft-Windows-Sysmon/Operational: MISSING (not installed)
Microsoft-Windows-TaskScheduler/Operational: DISABLED
Microsoft-Windows-Windows Defender/Operational: 320 days of history in 16 MB
Microsoft-Windows-TerminalServices-LocalSessionManager/Operational: 220 days of history in 1 MB
```

How the loop works: `IFS='|' read -r name enabled mode mb records oldest` splits each line at the `|` characters into six variables (`-r` stops backslashes from being treated specially). `case` compares the second field with patterns, where `*` matches any text, to catch the error and disabled lines. For the rest, `date -d DATE +%s` turns a date into Unix time (seconds since January 1, 1970), so subtracting the oldest event from the capture date and dividing by 86,400, the seconds in a day, gives whole days; `$(( ))` does that whole-number arithmetic. `$([ $days -lt 30 ] && echo '  SHORT')` adds SHORT when there are fewer than 30 days. `date` reads both dates in your computer's time zone, so if your clocks went forward between the two dates (where daylight saving time starts in that period), a count can come out one day low. Adding `-u` to both `date` commands, which makes them use UTC, avoids that; Try it part 2 does.

The picture draws the days-of-history column to scale, with the three logs that have no history at all listed underneath.

![Days of history in each Windows log on the test PC, drawn to scale. System holds 111 days in 20 MB and Application 113 days in 20 MB. Windows PowerShell holds 0 days in 15 MB and PowerShell Operational 3 days in 15 MB. Defender holds 320 days in 16 MB and the Terminal Services session log 220 days in 1 MB. Security could not be read, Sysmon is not installed and Task Scheduler's log is off. History follows how fast a log writes, not how big its file is.](assets/14-01-history-days.svg)

Read it as an investigator would:

- **Security** couldn't even be read by a normal user. A collector must run with the right rights, or this log, which holds logons and privilege use, is invisible.
- **System** and **Application** hold about 110 days in 20 MB, because they write slowly.
- **The two PowerShell logs** are the same size class but hold *0 and 3 days*. This PC runs a lot of PowerShell automation, so every new event pushes an old one out. "Circular" mode means the oldest events are overwritten when the file is full. If an attacker ran a script on Monday and you looked on Friday, the record would be gone.
- **Sysmon** isn't installed, so "what ran, with what command line" has no answer here, and **Task Scheduler's operational log** is off by default, so new scheduled tasks (a classic persistence method from Module 7) leave less trace.
- **Defender** keeps 320 days in 16 MB, because detections are rare.

The lesson: days of history depend on volume, not size. The only reliable fix is to forward events off the machine quickly, to a central store sized for your retention requirement, which is *The collection pipeline*'s job.

### Worked example: a coverage matrix for Northstar

Northstar listed its log sources, which questions each one answers, and whether it's actually collected today. The list is made up for this lesson. A `jq` command turns it into a coverage report:

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-sources
# Write sources.json: each log source, whether it's collected, and which investigation questions it answers (sample data)
cat > sources.json <<'EOF'
{"sources": {
  "entra-signins":   {"collected": true,  "answers": ["who-signed-in"]},
  "dc-security":     {"collected": true,  "answers": ["who-signed-in", "what-changed"]},
  "sysmon":          {"collected": false, "answers": ["what-ran", "what-connected"]},
  "powershell-4104": {"collected": false, "answers": ["what-ran"]},
  "firewall":        {"collected": true,  "answers": ["what-connected"]},
  "dns-queries":     {"collected": false, "answers": ["what-connected"]},
  "portal-exports":  {"collected": true,  "answers": ["what-left"]},
  "proxy-access":    {"collected": true,  "answers": ["what-left", "what-connected"]},
  "backup-jobs":     {"collected": true,  "answers": ["what-changed"]}
 },
 "questions": {
  "who-signed-in":  "Who signed in, from where, and how?",
  "what-ran":       "What programs and scripts ran on endpoints?",
  "what-changed":   "What accounts, groups and settings changed?",
  "what-connected": "What did each host connect to?",
  "what-left":      "What data left, and who took it?"
 }}
EOF
# For each question, list the collected sources that answer it, or NONE, and the ones not collected
jq -r '.sources as $s | .questions | to_entries[] | .key as $q
  | [$s | to_entries[] | select(.value.answers | index($q))] as $all
  | ([$all[] | select(.value.collected) | .key]) as $have
  | ([$all[] | select(.value.collected | not) | .key]) as $miss
  | "\($q): collected \($have | join(",") | if . == "" then "NONE" else . end)\(if $miss != [] then "; not collected \($miss | join(","))" else "" end)"' sources.json
```

```text
who-signed-in: collected entra-signins,dc-security
what-ran: collected NONE; not collected sysmon,powershell-4104
what-changed: collected dc-security,backup-jobs
what-connected: collected firewall,proxy-access; not collected sysmon,dns-queries
what-left: collected portal-exports,proxy-access
```

How the filter works, piece by piece. `-r` prints plain text instead of quoted JSON strings. `.sources as $s` saves the sources object in a variable, `$s`, so it can be used later. `.questions | to_entries[]` turns each question into a `{"key": ..., "value": ...}` pair and handles them one at a time, and `.key as $q` saves the question's name. `[$s | to_entries[] | select(.value.answers | index($q))]` builds a list of the sources whose `answers` list contains `$q`: `index` returns the position of the match, and in jq every value except `false` and `null` counts as true, so position 0 still counts; no match gives `null`. The next two lines keep the names (`.key`) of the sources where `collected` is true, and where it isn't (`| not`). The last line builds the output text: `\( ... )` inserts a value into a string, `join(",")` joins names with commas, and `if . == "" then "NONE" else . end` prints NONE when nothing is collected.

For each question, the filter finds every source that could answer it and splits them into collected and not collected. Four questions have at least one working source, and each of those four has two, so losing one source wouldn't leave it unanswered. **"What ran?" has none**: Northstar couldn't say which programs ran on a compromised workstation, which is the first thing an investigator asks after ransomware. That's the gap to close first, with Sysmon and PowerShell script block logging, both from Module 7. DNS query logs are a second, smaller gap: connections are covered by the firewall and proxy, but DNS would show lookups that never turned into a connection.

### Closing the "what ran?" gap: a published configuration and the process tree

[Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5) installed Sysmon with a two-rule include-only configuration. That proves you can read and test rules; it is not what a team deploys. Real deployments start from a published configuration: a long, commented rule file that someone maintains in public, which records process creation except for a list of known-noisy Windows programs. The best-known one is SwiftOnSecurity's `sysmon-config`, a single file named `sysmonconfig-export.xml`. Treat any published configuration as a template to test and tune, and look at its age first: the file used here says `Source version: 74 | Date: 2021-07-08` in its header, and its repository's last commit was on October 16, 2021.

Recording every process is only half of answering "what ran?". The other half is order and parentage. A **process tree** is the set of processes on a host arranged by which process started which, so that each process hangs under its parent. Sysmon's Event ID 1 carries what you need to build one: every event has the new process's `ProcessGuid` and its parent's `ParentProcessGuid`. Match a child's `ParentProcessGuid` to another event's `ProcessGuid` and you have one link. Do that for every event and you have the tree. Use the GUIDs, not the process IDs: Windows reuses IDs, as [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5) showed.

### Worked example: a published Sysmon configuration on the test VM

These commands were run on the course's Windows 11 Pro test VM (version 26H2, Sysmon 15.22) on November 14, 2026, in an Administrator PowerShell window, after the download and signature check from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5). If Sysmon is still installed from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5) with the include-only file, uninstall it first as that lesson shows. Download the configuration, record its hash so you can say later exactly which file you deployed, and install:

**Windows PowerShell**

```powershell
# Work in the lab folder
Set-Location C:\NorthstarLab
# Download SwiftOnSecurity's published Sysmon configuration (-OutFile = save as)
Invoke-WebRequest https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml -OutFile sysmonconfig-export.xml -UseBasicParsing
# Record its SHA-256 so you can say later exactly which version you installed
Get-FileHash sysmonconfig-export.xml -Algorithm SHA256 | Format-List Algorithm, Hash
# Work in the Sysmon folder
Set-Location C:\NorthstarLab\Sysmon
# Install Sysmon with that configuration (-i), accepting the license (-accepteula)
.\Sysmon64.exe -accepteula -i C:\NorthstarLab\sysmonconfig-export.xml
```

```text
Algorithm : SHA256
Hash      : 055FEBC600E6D7448CDF3812307275912927A62B1F94D0D933B64B294BC87162

Loading configuration file with schema version 4.50
Sysmon schema version: 4.91
Configuration file validated.
Sysmon64 installed.
SysmonDrv installed.
Starting SysmonDrv.
SysmonDrv started.
Starting Sysmon64..
Sysmon64 started.
```

(trimmed of the banner) If your hash differs, the file has changed since this capture: read its header and the repository's history before you trust it. Now make a small chain of processes on purpose, then count what Sysmon recorded. The first line starts `cmd.exe`, which starts PowerShell, which starts `ping.exe` and `whoami.exe`:

**Windows PowerShell**

```powershell
# Make a chain of processes on purpose: cmd starts PowerShell, which runs ping and whoami
cmd /c "powershell -NoProfile -Command ""ping -n 1 127.0.0.1 | Out-Null; whoami | Out-Null"""
# Count the Sysmon events by event ID, most common first
Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational | Group-Object Id | Sort-Object Count -Descending | Select-Object Name, Count
```

```text
Name Count
---- -----
1       16
11       4
22       3
4        1
16       1
12       1
13       1
```

Within about ten seconds of the install, the log already held 16 process creations (ID 1), 4 file creations (ID 11), 3 DNS queries (ID 22) and 2 registry events (IDs 12 and 13), plus Sysmon's own start (ID 4) and configuration change (ID 16). The include-only file from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5) would have recorded 2 process creations. There is no ID 10 (process access) in the list: in this run the published file recorded none.

Counting isn't reading. This script reads every Event ID 1, indexes the events by `ProcessGuid`, finds the newest `ping.exe`, and walks upward one parent at a time. Save it as `C:\NorthstarLab\walkup.ps1`:

**Windows PowerShell**

```powershell
# Read every Sysmon Event ID 1 (process creation), oldest first
$events = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} -Oldest
# Start an empty table of processes, keyed by ProcessGuid
$procs = @{}
# For each event ...
foreach ($e in $events) {
    # ... start an empty table for its fields
    $d = @{}
    # Copy each named EventData field of the event's XML into the table
    foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    # Store the event under its ProcessGuid
    $procs[$d.ProcessGuid] = [pscustomobject]$d
}
# Report how many processes were read
"Event ID 1 records read: $($procs.Count)"
# Start from the newest PING.EXE process
$p = $procs.Values | Where-Object { $_.Image -like '*\PING.EXE' } | Sort-Object UtcTime | Select-Object -Last 1
# Start at depth 0 (no indent)
$depth = 0
# Walk up the tree while there is a process ...
while ($p) {
    # ... print it, indented two spaces per level, with time, PID and command line
    '{0}{1}  pid {2}  {3}' -f ('  ' * $depth), $p.UtcTime, $p.ProcessId, $p.CommandLine
    # Look up its parent by ParentProcessGuid
    $parent = $procs[$p.ParentProcessGuid]
    # If the parent started before the log began, print what the child's record says about it
    if (-not $parent) { '{0}(parent not recorded)  pid {1}  {2}' -f ('  ' * ($depth + 1)), $p.ParentProcessId, $p.ParentImage }
    # Move up to the parent
    $p = $parent
    # Indent one level deeper
    $depth++
}
```

How it works. `[xml]$e.ToXml()` turns one event into XML, and its `Event.EventData.Data` nodes are the named fields; the inner loop copies each field's name and text into a hashtable, `$d`. `[pscustomobject]$d` turns that hashtable into an object with real properties, which matters: `Sort-Object UtcTime` silently fails to sort plain hashtables. `$procs` maps each `ProcessGuid` to its event. The `while` loop prints one process, looks its `ParentProcessGuid` up in `$procs`, and repeats with the parent, indenting two more spaces each time. When the lookup finds nothing, the parent started before Sysmon was recording, so the script prints what the child's own event says about it (`ParentProcessId`, `ParentImage`) and stops.

A new PowerShell process won't run a script file under Windows 11's default execution policy (on the test VM, `Get-ExecutionPolicy -List` showed every scope `Undefined`, which means Restricted on a Windows client). `-ExecutionPolicy Bypass` lifts that for this one process only:

**Windows PowerShell**

```powershell
# Run walkup.ps1 in a new PowerShell (-ExecutionPolicy Bypass lifts the script block for this one process only)
powershell -NoProfile -ExecutionPolicy Bypass -File C:\NorthstarLab\walkup.ps1
```

```text
Event ID 1 records read: 65
2026-11-15 04:13:28.334  pid 4624  "C:\Windows\system32\PING.EXE" -n 1 127.0.0.1
  2026-11-15 04:13:27.728  pid 5200  powershell  -NoProfile -Command "ping -n 1 127.0.0.1 | Out-Null; whoami | Out-Null"
    2026-11-15 04:13:27.682  pid 1412  "C:\Windows\system32\cmd.exe" /c "powershell -NoProfile -Command "ping -n 1 127.0.0.1 | Out-Null; whoami | Out-Null""
      2026-11-15 04:13:23.970  pid 8468  powershell  -NoProfile -ExecutionPolicy Bypass -File C:\nsvm\capture-g2c.ps1
        2026-11-15 04:13:22.405  pid 4428  "C:\Windows\System32\cmd.exe" /C "C:\nsvm\run-g2c.cmd" 
          (parent not recorded)  pid 4228  C:\Windows\explorer.exe
```

Read it from the bottom up: that is the order things happened. `explorer.exe` was already running, so it has no Event ID 1; it started a `cmd.exe`, which started PowerShell, which started the `cmd.exe` and PowerShell from the chain command, which started `ping.exe`. On the test VM the commands were launched by the course's capture script from `C:\nsvm`, which is why two extra levels sit between Explorer and the chain; in your own window the chain will hang under your PowerShell window instead. The point is the same: one event names its parent, and the tree names every ancestor that was recorded.

One gap to close before you rely on this file. Its process-access section is an include list with no rules, and the file's own comment says what that means:

```text
<ProcessAccess onmatch="include">
<!--NOTE: Using "include" with no rules means nothing in this section will be logged-->
</ProcessAccess>
```

So Sysmon records no Event ID 10 at all on this VM. Microsoft's Sysmon page warns that Event ID 10 can generate a lot of logging and should only be enabled with filters, and there is one target worth the cost: `lsass.exe`, the process that holds sign-in credentials (*SIEM, EDR, NDR and XDR* and *Credential dumping from LSASS* depend on it). Add one include rule to a copy of the file and load the copy, in an Administrator window with the published configuration still installed. The course ran this step separately, on November 26, 2026:

**Windows PowerShell**

```powershell
# Read the current Sysmon configuration file as one string
$x = Get-Content C:\NorthstarLab\sysmonconfig-export.xml -Raw
# Put one include rule inside the empty ProcessAccess section: target image ends with \lsass.exe
$new = $x -replace '<ProcessAccess onmatch="include">', '<ProcessAccess onmatch="include"><TargetImage condition="end with">\lsass.exe</TargetImage>'
# Save the copy next to the original
$new | Out-File C:\NorthstarLab\sysmon-lsass.xml -Encoding utf8
# Load the copy as the installed Sysmon's configuration (-c), with the copy of Sysmon64.exe the install above put in C:\Windows; -accepteula accepts the license for this account
C:\Windows\Sysmon64.exe -accepteula -c C:\NorthstarLab\sysmon-lsass.xml
```

```text
Loading configuration file with schema version 4.50
Sysmon schema version: 4.91
Configuration file validated.
Configuration updated.
```

(trimmed of the banner) From now on, every handle opened to LSASS is an Event ID 10. Expect a steady trickle from Windows' own programs, such as Defender and `svchost.exe`; *Credential dumping from LSASS* shows what an attacker's access looks like next to them.

### Worked example: rebuilding a process tree from recorded attack telemetry

Your own VM only shows you harmless activity. To practice on an intrusion without running one, use recorded telemetry: logs that someone else captured in their own lab while they carried out a technique, published so defenders can study the traces. The Open Threat Research Forge's Security Datasets project publishes such recordings under the MIT license. This one, dataset `SDWIN-220708104215`, was recorded in August 2022. Its description says that after getting a shell with elevated privileges, the authors changed the EventLog service's startup type to Disabled, so that after a restart Windows would stop writing event logs. Nothing in this example runs an attack: you download a zip of JSON text and read it.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m14lab/process-tree && cd ~/m14lab/process-tree
# Save the dataset folder's address in B, to keep the next lines short
B=https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/defense_evasion/host
# Download the recorded dataset (-s quiet, -S show errors, -L follow redirects, -O keep the remote file name)
curl -sSLO $B/cmd_disable_eventlog_service_startuptype_modification_via_registry.zip
# Record its SHA-256
sha256sum cmd_disable_eventlog_service_startuptype_modification_via_registry.zip
# Unpack it, overwriting quietly (-o, -q), skipping Mac metadata (-x '__MACOSX/*')
unzip -o -q cmd_disable_eventlog_service_startuptype_modification_via_registry.zip -x '__MACOSX/*'
# Give the JSON file a short name
mv cmd_disable_eventlog_service_startuptype_modification_via_registry.json evt-cmd.json
# Count its lines, one event per line
wc -l evt-cmd.json
```

```text
4312946d5bb0883e691da3b1130d4179b951a413278b450a75c05d56a2858a1a  cmd_disable_eventlog_service_startuptype_modification_via_registry.zip
7491 evt-cmd.json
```

`curl -sSLO` downloads quietly, follows redirects and keeps the remote file name; `-x '__MACOSX/*'` skips a folder of Mac metadata inside the zip. The file holds 7,491 events, one JSON object per line, from several Windows logs. Count the Sysmon ones by event ID:

**Linux**

```bash
# Count the Sysmon events by event ID and show the six most common
jq -r 'select(.Channel == "Microsoft-Windows-Sysmon/Operational") | .EventID' evt-cmd.json | sort -n | uniq -c | sort -rn | head -6
```

```text
   5757 10
    688 12
    552 7
    186 13
     31 9
     21 18
```

Of 7,277 Sysmon events, 5,757 are ID 10, process access: 79 percent of the recording is one event type. The lab that made this recording logged everything; that is why published configurations filter ID 10 hard, and why "collect everything" from the Common mistakes below costs real storage. Process creation, the event that answers "what ran?", isn't even in the top six. There are 8 of them. This script arranges them into a tree:

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/process-tree
# Write tree.py: rebuilds the process tree from Sysmon Event ID 1 records and maps what it sees to ATT&CK
cat > tree.py <<'EOF'
#!/usr/bin/env python3
"""Rebuild a process tree from Sysmon Event ID 1 records."""
import json
import sys
from collections import defaultdict

SYSMON = "Microsoft-Windows-Sysmon/Operational"


def load(path):
    """Read one JSON object per line. utf-8-sig also accepts files that start with a byte order mark."""
    events = []
    with open(path, encoding="utf-8-sig") as f:
        for line in f:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: tree.py FILE.json")
    sysmon = [e for e in load(sys.argv[1]) if e.get("Channel") == SYSMON]

    procs = {}                      # ProcessGuid -> its Event ID 1
    children = defaultdict(list)    # ParentProcessGuid -> list of child ProcessGuids
    for e in sysmon:
        if e["EventID"] == 1:
            procs[e["ProcessGuid"]] = e
            children[e["ParentProcessGuid"]].append(e["ProcessGuid"])

    def show(guid, depth):
        e = procs[guid]
        print(f"{'  ' * depth}{e['UtcTime'][11:19]}  pid {e['ProcessId']:<5} {e['CommandLine']}"
              f"  [{e['User']}, {e['IntegrityLevel']}]")
        for child in sorted(children[guid], key=lambda g: procs[g]["UtcTime"]):
            show(child, depth + 1)

    print(f"Sysmon events: {len(sysmon)}   Event ID 1: {len(procs)}")
    print()
    # A root is a parent that has no Event ID 1 of its own in this file.
    roots = [g for g in children if g not in procs]
    for root in sorted(roots, key=lambda g: min(procs[c]["UtcTime"] for c in children[g])):
        first = procs[children[root][0]]
        print(f"(started before the capture)  pid {first['ParentProcessId']:<5} {first['ParentCommandLine']}")
        for child in sorted(children[root], key=lambda g: procs[g]["UtcTime"]):
            show(child, 1)
        print()


if __name__ == "__main__":
    main()
EOF
# Build the tree for the recorded attack
python3 tree.py evt-cmd.json
```

```text
Sysmon events: 7277   Event ID 1: 8

(started before the capture)  pid 796   C:\Windows\system32\svchost.exe -k DcomLaunch -p
  15:20:10  pid 4392  C:\Windows\System32\smartscreen.exe -Embedding  [PEDRO01\IT01-Pedro, Medium]
  15:20:12  pid 6692  "C:\Windows\SystemApps\Microsoft.Windows.AppRep.ChxApp_cw5n1h2txyewy\CHXSmartScreen.exe" -ServerName:App.AppXk7vvv12h4qrkhkbvf6j86ja45mzj5km9.mca  [PEDRO01\IT01-Pedro, AppContainer]
  15:20:24  pid 7612  C:\Windows\system32\DllHost.exe /Processid:{3EB3C877-1F16-487C-9050-104DBCD66683}  [PEDRO01\pedro, High]

(started before the capture)  pid 6864  C:\Windows\system32\svchost.exe -k netsvcs -p -s Appinfo
  15:20:16  pid 992   consent.exe 6864 372 000001723AC37950  [NT AUTHORITY\SYSTEM, System]

(started before the capture)  pid 4072  C:\Windows\Explorer.EXE
  15:20:23  pid 3488  "C:\Users\IT01-Pedro\Downloads\payload.exe"   [PEDRO01\pedro, High]
    15:20:54  pid 7728  C:\Windows\system32\cmd.exe  [PEDRO01\pedro, High]
      15:20:54  pid 6020  \??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1  [PEDRO01\pedro, High]
      15:21:07  pid 2652  REG  ADD HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\EventLog /t REG_DWORD /v Start /d 4  [PEDRO01\pedro, High]
```

How the script works. `load` reads the file a line at a time and turns each line into a Python dictionary with `json.loads`, as in [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3). `main` keeps the Sysmon events, then makes two lookups from the Event ID 1 records: `procs` maps a `ProcessGuid` to its event, and `children` maps a `ParentProcessGuid` to the list of processes that parent started. `defaultdict(list)` is a dictionary that makes an empty list the first time a key is used, so `.append` always works. `show` prints one process and then calls itself for each child, one level deeper; a function that calls itself like this is recursive, and it fits a tree because every branch is a smaller tree. A root is a parent GUID that appears in `children` but not in `procs`: something started before the recording began, known only from what its children say about it. The script prints the parent's command line from the first child's `ParentCommandLine` field.

Reading the tree. There are three roots, and the third is the story: Explorer started `payload.exe` from a Downloads folder at 15:20:23, `payload.exe` started `cmd.exe` 31 seconds later, and that `cmd.exe` ran `REG ADD` to set the EventLog service's `Start` value to 4, which means Disabled. A program in Downloads that opens a command shell, which then turns off logging, is a chain no single event shows. The integrity level in brackets says `payload.exe` ran High, which is elevated.

Now look at what the tree does not connect. Print each process with the description stored in its own event:

**Linux**

```bash
# Print time, program name and description of every Sysmon Event ID 1, tab-separated (@tsv)
jq -r 'select(.Channel == "Microsoft-Windows-Sysmon/Operational" and .EventID == 1) | [.UtcTime[11:19], (.Image | split("\\") | last), .Description] | @tsv' evt-cmd.json
```

```text
15:20:10	smartscreen.exe	Windows Defender SmartScreen
15:20:12	CHXSmartScreen.exe	CHXSmartScreen.exe
15:20:16	consent.exe	Consent UI for administrative applications
15:20:23	payload.exe	-
15:20:24	dllhost.exe	COM Surrogate
15:20:54	cmd.exe	Windows Command Processor
15:20:54	conhost.exe	Console Window Host
15:21:07	reg.exe	Registry Console Tool
```

In time order the other two roots join the story. SmartScreen started 13 seconds before `payload.exe`, and `consent.exe`, the program that shows the User Account Control prompt, started 7 seconds before it. Then `payload.exe` appears with High integrity. The likely reading is that Windows checked a downloaded file, asked for elevation, and someone approved it. The tree put those three processes under different parents because different services started them. A tree shows parentage; a timeline shows sequence. You need both, and neither one proves who clicked. Note also that `payload.exe` has no description at all (`-`), while every Windows program around it has one.

The last step is naming what you found in a shared vocabulary, MITRE ATT&CK technique IDs from [Attack frameworks](../12_Threats_attacks_and_threat_modeling/12-07_attack-frameworks.md) (Lesson 12.7). The dataset's own metadata maps it to `T1562.002`. Look that ID up today and the ATT&CK site sends you to `T1685.001`, Disable or Modify Windows Event Log, a technique created on April 14, 2026. Technique IDs get revoked and replaced. When you write a mapping down, write the ATT&CK version beside it (v20.1 in December 2026), and check an old ID before you reuse it. Try it Part 11 has you add the mapping to `tree.py`.

### Check your understanding

1. The PowerShell Operational log on the PC above held 3 days of history. Give two different ways to make sure a malicious script run on a Monday can still be investigated the next week.
2. A colleague wants to build the coverage matrix by listing every device Northstar owns. Explain why it starts from questions instead.
3. Northstar's firewall and proxy both answer "what did each host connect to?" Why is that redundancy useful, and why doesn't it remove the need for DNS query logs?

## Retention, integrity and privacy

### The problem

Once logs are collected, three decisions remain, and each pulls a different way. Investigators want everything kept forever. Finance wants storage costs down. Privacy law and staff trust want as little personal data kept as possible, for as short a time as possible. And all of it has to be stored so that an intruder can't quietly edit it. Good logging architecture makes each decision on purpose.

### Retention: hot and cold

Retention periods come from requirements: investigation needs (breaches are often found months after they start), legal and contractual obligations, and business requirements like Northstar's B5 (365 days of export history). Storage is usually split into two tiers:

- **Hot storage** is log storage that is indexed and immediately searchable, used for day-to-day detection and recent investigations. It's fast and expensive.
- **Cold storage** is cheaper, slower log storage, usually compressed archives, that must be restored or rehydrated (loaded back into the searchable store) before it can be searched, used for older events and long investigations.

U.S. federal practice shows how these numbers are set and how they change. OMB memorandum M-21-31 (August 27, 2021) required agencies to keep most log types for 12 months in active (hot) storage plus 18 months in cold storage. On May 22, 2026, OMB memorandum M-26-14 rescinded M-21-31. It tells agencies to take a risk-based, prioritized approach to what they log, and its baseline keeps logs searchable for at least 6 months after creation and retrievable for a year, with timestamps synchronized by NTP or an equivalent. Whichever rule applies to you, the method is the same: estimate volume, choose periods per source from requirements, and check the cost.

A **legal hold** is an instruction to preserve specific records, including logs, beyond their normal retention because they may be needed for litigation, an investigation or a regulator. A legal hold overrides deletion schedules for the data it covers, so your log store must be able to exempt data from expiry. *Handling evidence you can defend* covers evidence handling in depth.

### Integrity

Logs are evidence, so they need the protections from [Third-party integrations](../13_Security_architecture_and_resilience/13-03_third-party-integrations.md) (Lesson 13.3) and [Backups, RTO and RPO](../13_Security_architecture_and_resilience/13-05_backups.md) (Lesson 13.5): copied off the host quickly, stored where the systems that produced them can't change them, with separate administrators, write-once or immutable storage where possible, a hash chain or similar integrity check, and an access log of who searched what. Integrity also covers completeness: a source that silently stops sending is as damaging as one that's edited, and *The collection pipeline* shows how to notice.

### Privacy

Security logs are full of personal data: names, IP addresses, the sites people visit, when they work. Keeping it is justified by security needs, but the same principles that limit any personal data apply, as *The data lifecycle* covers for data generally: collect what you need, keep it as long as you need, and protect it.

Two techniques let you keep logs useful while exposing less:

- **Redaction** removes data you should never have stored: passwords, session tokens and API keys that leak into URLs, full card numbers.
- **Pseudonymization** is replacing identifying values in data, such as user names, with consistent stand-in values, so the data can't be linked to a person without separately held additional information. The GDPR's definition, in Article 4(5), describes the result rather than the method: data that "can no longer be attributed to a specific data subject without the use of additional information", provided that information is kept separately and protected. Recital 26 adds that pseudonymised data is still personal data, so the GDPR's other rules (purpose, retention, security) still apply to it. A keyed hash (HMAC) does this well: the same user always gets the same pseudonym, so an analyst can still see that one account did three suspicious things, but only someone holding the key can confirm who it was.

  Why not a plain hash, such as SHA-256 of the user name? User names are few and easy to guess. Anyone who can read the logs could hash every name in the staff directory and look for matches, which is the dictionary attack from [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3). An HMAC's output also depends on the secret key, so without the key there's nothing to compare against. Even the key holder doesn't decrypt a pseudonym: they compute the HMAC of candidate user names and see which one matches.

Pseudonymized logs are still sensitive: whoever has the key can reverse them, and patterns can identify people. Pseudonymization reduces exposure; it doesn't remove the need for access control.

### Worked example: sizing hot storage

Northstar estimated the daily event count and average event size for each source it collects or plans to collect (including Sysmon, the gap from the coverage matrix). The figures are made up for this lesson, but the method is the one used in real sizing. Calculate 180 days of hot storage:

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-sources
# Write volumes.csv: events per day and average event size per source (sample figures)
cat > volumes.csv <<'EOF'
source,events_per_day,avg_bytes
entra-signins,4200,1800
dc-security,310000,1100
sysmon,950000,900
firewall,1200000,250
proxy-access,640000,420
portal-exports,900,600
EOF
# For each source, events x bytes x 180 days in GB, then the total, and the total at 10:1 compression (-F, = split at commas, NR > 1 skips the header)
awk -F, 'NR > 1 { gb = $2 * $3 * 180 / 1e9; tot += gb
  printf "%-15s %9d events/day  %6.1f GB for 180 days hot\n", $1, $2, gb }
  END { printf "total hot (180 days): %.1f GB; at 10:1 compression %.1f GB\n", tot, tot / 10 }' volumes.csv
```

```text
entra-signins        4200 events/day     1.4 GB for 180 days hot
dc-security        310000 events/day    61.4 GB for 180 days hot
sysmon             950000 events/day   153.9 GB for 180 days hot
firewall          1200000 events/day    54.0 GB for 180 days hot
proxy-access       640000 events/day    48.4 GB for 180 days hot
portal-exports        900 events/day     0.1 GB for 180 days hot
total hot (180 days): 319.1 GB; at 10:1 compression 31.9 GB
```

How the `awk` line works: `-F,` splits each line at commas into `$1`, `$2` and `$3`. `NR > 1` skips the header row (`NR` is the line number). The main block multiplies events per day by bytes per event by 180 days, divides by `1e9` (1,000,000,000) to get gigabytes, and adds each result to `tot`. `printf` prints with fixed widths: `%-15s` is the name padded to 15 characters, `%9d` a whole number 9 characters wide, `%6.1f` a number with one decimal place. `END` runs once, after the last line. These are decimal gigabytes; the PowerShell inventory's `1MB` is 1,048,576 bytes (1024 x 1024). Tools and vendors mix the two, so say which you mean when you size storage.

Sysmon alone is almost half the total, because it records every process and connection on every workstation. That's typical: endpoint telemetry is the most valuable and the most voluminous source. The firewall writes the most events but small ones. The portal's export log, the source behind requirement B5, is tiny, so keeping it for a full year (or longer) costs almost nothing. The 10:1 compression figure is an assumption for compressed archives, which is cold storage (text logs usually compress well); measure your own before buying storage. Don't apply it to hot storage: searchable storage keeps indexes beside the data. Splunk's capacity guide, for example, puts compressed raw data plus index files at about 50% of the incoming volume, and many teams keep a second copy for resilience, so plan hot storage near the raw total, not the 10:1 figure. The useful output isn't the total, it's the ranking: if the budget is tight, tune the biggest source (filter noisy Sysmon events, as [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5)'s configuration did) before you cut retention on the small, critical ones.

### Worked example: pseudonymizing a proxy log

Here are three made-up lines from Northstar's web proxy. Two of them leaked secrets into URLs: a portal token and a file share session ID. This teaching tool redacts those, keeps only the /24 subnet of the client address, and replaces each user name with an HMAC pseudonym. The key file is obviously fake; a real one belongs in a secret manager, held by someone other than the analysts.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-sources
# Write proxy.log: three proxy log lines with user names and secrets in the URLs (sample data)
cat > proxy.log <<'EOF'
2026-11-05T09:14:02Z 10.20.30.71 jlee GET https://portal.lab.test/export?project=arctic&token=eyJhbGciOiJIUzI1NiJ9.demo.sig 200
2026-11-05T09:15:40Z 10.20.30.88 dana GET https://portal.lab.test/browse?project=arctic 200
2026-11-05T09:16:11Z 10.20.30.71 jlee GET https://share.example/upload?file=arctic.zip&session=8f2c41d0aa 200
EOF
# Write the lab pseudonym key and make it readable only by you
printf 'lab-pseudonym-key-not-real\n' > pseudo.key && chmod 600 pseudo.key
# Write scrub.py: replaces user names with keyed pseudonyms, cuts IPs to the subnet and redacts token, session and password values
cat > scrub.py <<'EOF'
#!/usr/bin/env python3
"""Pseudonymize and redact proxy log lines before they leave the collector (teaching tool).
Usage: scrub.py KEYFILE LOG"""
import hashlib, hmac, re, sys

key = open(sys.argv[1], 'rb').read().strip()
def pseudonym(user):
    return 'u_' + hmac.new(key, user.encode(), hashlib.sha256).hexdigest()[:10]

for line in open(sys.argv[2]):
    ts, ip, user, method, url, status = line.split()
    ip = '.'.join(ip.split('.')[:3]) + '.0/24'                     # keep the subnet, drop the host
    url = re.sub(r'(token|session|password)=[^&\s]+', r'\1=REDACTED', url)
    print(ts, ip, pseudonym(user), method, url, status)
EOF
# Scrub the proxy log
python3 scrub.py pseudo.key proxy.log
```

```text
2026-11-05T09:14:02Z 10.20.30.0/24 u_912a962ef9 GET https://portal.lab.test/export?project=arctic&token=REDACTED 200
2026-11-05T09:15:40Z 10.20.30.0/24 u_86bb369577 GET https://portal.lab.test/browse?project=arctic 200
2026-11-05T09:16:11Z 10.20.30.0/24 u_912a962ef9 GET https://share.example/upload?file=arctic.zip&session=REDACTED 200
```

The token and session ID are gone, so the log store no longer holds working credentials for anyone who can search it. The user names are replaced, but consistently: `u_912a962ef9` appears twice, so an analyst can still see that the same person exported project data and then uploaded `arctic.zip` to an outside file share two minutes later, which is exactly the pattern from [Insiders and third parties](../12_Threats_attacks_and_threat_modeling/12-04_insider-threats.md) (Lesson 12.4) worth escalating. Confirming who `u_912a962ef9` is requires the key, which means asking the person who holds it, which creates a record. Because the key and the HMAC are fixed, your run prints the same pseudonyms as the output above.

How `scrub.py` works: it reads the key file as bytes (`'rb'`) and `.strip()` drops the trailing newline. `hmac.new(key, user.encode(), hashlib.sha256)` computes an HMAC with SHA-256 over the user name (`.encode()` turns text into bytes), `.hexdigest()` writes the result in hex, and `[:10]` keeps the first 10 characters to keep lines short. `line.split()` splits each log line at spaces into six fields. `ip.split('.')[:3]` keeps the first three octets and `'.'.join(...)` puts them back together. `re.sub` replaces the value after `token=`, `session=` or `password=`, up to the next `&` or space, with REDACTED; `\1` puts back whichever name matched.

It's a teaching tool, and it's simpler than a real collector in two ways that matter. It expects exactly six space-separated fields, so a real proxy line with more fields would make it stop with an error. And it knows only three parameter names, while real secrets turn up under many names; Try it part 8 finds one it misses. Real redaction uses maintained pattern lists and still needs testing against your own logs.

Notice the trade-off in the IP column: truncating to /24 protects staff privacy but makes it harder to tell two workstations apart. Choose per field, from the questions in your coverage matrix.

### Check your understanding

4. Northstar's portal export log is 0.1 GB for 180 days. Why is it reasonable to keep it in hot storage for a full year, even though Sysmon is kept for less?
5. Explain to a manager why the analysts who search the logs must not also hold the pseudonymization key.
6. A lawsuit is filed over a departed researcher's data exports. The export logs are due to expire next week under the normal schedule. What should happen, and what must the log store be able to do?

## Common mistakes

**Trusting default logging.** Defaults are built for troubleshooting. Check that the sources your investigations need are enabled, readable by your collector, and keep enough history.

**Measuring retention in megabytes instead of days.** A 15 MB log can hold three days or three hundred. Measure the oldest event, or better, forward events off the host and set retention centrally.

**Collecting everything and answering nothing.** A huge volume of the wrong data costs money and still leaves "what ran?" unanswered. Start from questions, build a coverage matrix, and close the gaps that matter first.

**Logging secrets.** Tokens, session IDs and passwords in URLs turn your log store into a credential store. Redact them at collection, before they're indexed and copied.

**Treating pseudonymized logs as anonymous.** A consistent pseudonym plus a key can be reversed, and patterns can identify people. Protect pseudonymized logs and the key with access control and audit.

## Try it

Parts 1 to 10 take about 50 minutes; Parts 11 to 13, the process-tree work, take about 90 more and are required. Parts 11 and 12 run in your Linux terminal in `~/m14lab/process-tree`, on files from "Worked example: rebuilding a process tree from recorded attack telemetry"; Part 13 needs a Windows machine you may administer. Parts 2 to 9 run in your Linux terminal, standing in `~/m14lab/log-sources`, and reuse files the worked examples made: `sources.json`, `volumes.csv`, `proxy.log`, `pseudo.key` and `scrub.py`. Each part starts with `cd ~/m14lab/log-sources`. If that fails, or a command says `No such file or directory`, run the worked example block that makes the missing file again: each block recreates its own files. Part 1 needs a Windows PC, and part 10 is a decision with no commands. Write your answers down, then compare them with **Try it answers** under "Check your answers".

**Part 1: Run the inventory with administrator rights**

Purpose: See how a collector's rights change what a log source shows.

Do: Run the PowerShell inventory from the first worked example in Windows PowerShell on your own Windows PC (the one your WSL2 terminal runs on, or a Windows VM) as an ordinary user, then again in an administrator PowerShell window. Note which lines change.

Expected: The ordinary run shows the Security line as `ERROR ... Attempted to perform an unauthorized operation`, as in the captured output. Your other lines will differ from the printed ones, because they depend on your own PC.

If it differs: With no Windows machine, or no administrator rights on it (a work or school PC), skip this part and read its answer. If the Sysmon line shows a size and record count instead of `ERROR`, Sysmon is installed on your PC.

**Part 2: Find the gaps on a server you haven't seen**

Purpose: Practice spotting sources that are missing, disabled, unreadable or short of history, and decide which to fix first.

Do: The lines below are a made-up inventory from a Northstar file server, taken on November 5, 2026 by a collector running without administrator rights. The first heredoc saves the worked example's loop as a small script, `history.sh`, which takes the inventory file and the capture date as arguments (`$1` and `$2`) and uses `date -u`, so your time zone can't shift the count. Run:

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-sources
# Write history.sh: the days-of-history loop from the first worked example, as a script that takes the file and date
cat > history.sh <<'EOF'
#!/usr/bin/env bash
# Days of history per Windows log, from an inventory file (teaching tool).
# Usage: history.sh INVENTORY CAPTURE-DATE
captured=$(date -u -d "$2" +%s)
while IFS='|' read -r name enabled mode mb records oldest; do
  case $enabled in
    ERROR*unauthorized*) echo "$name: NOT READ (needs administrator)" ;;
    ERROR*)              echo "$name: MISSING (not installed)" ;;
    False)               echo "$name: DISABLED" ;;
    *) days=$(( (captured - $(date -u -d "$oldest" +%s)) / 86400 ))
       echo "$name: $days days of history in $mb MB$([ $days -lt 30 ] && echo '  SHORT')" ;;
  esac
done < "$1"
EOF
# Write inventory-fs01.txt: a second server's log inventory (sample data)
cat > inventory-fs01.txt <<'EOF'
Security|ERROR Could not retrieve information about the Security log. Error: Attempted to perform an unauthorized operation..
System|True|Circular|20|41210|2026-09-30
Application|True|Circular|20|9120|2026-06-02
Microsoft-Windows-PowerShell/Operational|True|Circular|15|30022|2026-11-04
Microsoft-Windows-Sysmon/Operational|ERROR There is not an event log on the localhost computer that matches "Microsoft-Windows-Sysmon/Operational".
Microsoft-Windows-SMBServer/Security|True|Circular|8|5120|2026-08-11
Microsoft-Windows-TaskScheduler/Operational|True|Circular|10|2240|2026-10-22
Microsoft-Windows-DNS-Client/Operational|False|Circular|1||none
EOF
# Report each log's history as of 2026-11-05
bash history.sh inventory-fs01.txt 2026-11-05
```

```text
Security: NOT READ (needs administrator)
System: 36 days of history in 20 MB
Application: 156 days of history in 20 MB
Microsoft-Windows-PowerShell/Operational: 1 days of history in 15 MB  SHORT
Microsoft-Windows-Sysmon/Operational: MISSING (not installed)
Microsoft-Windows-SMBServer/Security: 86 days of history in 8 MB
Microsoft-Windows-TaskScheduler/Operational: 14 days of history in 10 MB  SHORT
Microsoft-Windows-DNS-Client/Operational: DISABLED
```

Expected: One line per log, eight in all. Look for the four kinds of problem: `NOT READ`, `MISSING`, `DISABLED` and `SHORT` (under 30 days). Then decide which single gap you'd fix first on a file server, and how.

If it differs: `date: invalid date` means a line changed while you copied it: run the `cat > inventory-fs01.txt` heredoc again. To check the script, run `bash history.sh inventory.txt 2026-11-05`: it should print the same nine lines as the worked example.

**Part 3: Save the coverage filter and deploy Sysmon**

Purpose: See how one change in collection closes a gap, and keep the filter in a file so you don't retype it.

Do: The first heredoc saves the worked example's filter as `coverage.jq`; `jq -r -f coverage.jq` reads the filter from that file. The second `jq` sets Sysmon's `collected` to true and writes a new file. `grep what-ran` keeps only lines containing that text.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-sources
# Write coverage.jq: the coverage filter from the worked example, saved in a file
cat > coverage.jq <<'EOF'
.sources as $s | .questions | to_entries[] | .key as $q
| [$s | to_entries[] | select(.value.answers | index($q))] as $all
| ([$all[] | select(.value.collected) | .key]) as $have
| ([$all[] | select(.value.collected | not) | .key]) as $miss
| "\($q): collected \($have | join(",") | if . == "" then "NONE" else . end)\(if $miss != [] then "; not collected \($miss | join(","))" else "" end)"
EOF
# Run it on sources.json (-f = read the filter from the file)
jq -r -f coverage.jq sources.json
# Copy sources.json with Sysmon marked collected
jq '.sources.sysmon.collected = true' sources.json > sources-v2.json
# Run the filter on the copy and keep only the what-ran line
jq -r -f coverage.jq sources-v2.json | grep what-ran
```

```text
who-signed-in: collected entra-signins,dc-security
what-ran: collected NONE; not collected sysmon,powershell-4104
what-changed: collected dc-security,backup-jobs
what-connected: collected firewall,proxy-access; not collected sysmon,dns-queries
what-left: collected portal-exports,proxy-access
what-ran: collected sysmon; not collected powershell-4104
```

Expected: The first five lines match the worked example's output exactly. The last line is the new `what-ran` line. What does it say now, and what gap remains?

If it differs: `jq: error` with `compile error` means `coverage.jq` was mistyped: run its heredoc again. `jq: command not found` means jq isn't installed: see "Before you start", or read the answer.

**Part 4: Add a question to the matrix**

Purpose: Practice the habit the matrix teaches: add a question, then see which sources answer it.

Do: This `jq` command makes three changes, joined by `|`: it adds a question, adds that question to the domain controller's `answers` list (`+=` appends to an array), and adds a privileged access management source that isn't collected yet ([Privileged and conditional access](../10_Identity_and_access/10-07_privileged-access.md) (Lesson 10.7)).

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-sources
# Add a question and a new, uncollected source pam-sessions, and mark dc-security as answering it; save as sources-v3.json
jq '.questions["who-used-admin"] = "Who used administrator rights, and when?"
  | .sources["dc-security"].answers += ["who-used-admin"]
  | .sources["pam-sessions"] = {"collected": false, "answers": ["who-used-admin"]}' sources-v2.json > sources-v3.json
# Run the filter on it
jq -r -f coverage.jq sources-v3.json
```

```text
who-signed-in: collected entra-signins,dc-security
what-ran: collected sysmon; not collected powershell-4104
what-changed: collected dc-security,backup-jobs
what-connected: collected sysmon,firewall,proxy-access; not collected dns-queries
what-left: collected portal-exports,proxy-access
who-used-admin: collected dc-security; not collected pam-sessions
```

Expected: Six lines; the new question is last. Is the domain controller's Security log enough to answer it?

If it differs: `sources-v2.json` or `coverage.jq` missing means part 3 wasn't run in this folder: run part 3 first.

**Part 5: Price the "what ran?" source**

Purpose: Weigh storage cost against the question a source answers.

Do: Run the sizing again without Sysmon's line (`$1 != "sysmon"` skips it):

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-sources
# Total the 180-day hot storage for every source except Sysmon
awk -F, 'NR > 1 && $1 != "sysmon" { gb = $2 * $3 * 180 / 1e9; tot += gb } END { printf "without sysmon: %.1f GB\n", tot }' volumes.csv
```

Expected: One line giving the 180-day hot total without Sysmon. Compare it with the 319.1 GB total. Is that saving worth losing "what ran?"

If it differs: `awk: cannot open "volumes.csv"` means you're in another folder or skipped the sizing example: run that block again.

**Part 6: Plan a year of hot and cold storage**

Purpose: Choose hot and cold periods from a requirement, not from one setting for everything.

Do: Suppose Northstar keeps everything for a year: 90 days hot, uncompressed, then 275 days cold at the worked example's assumed 10:1 compression. `gb` is now one day's gigabytes for each source:

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-sources
# Total 90 days hot, plus the next 275 days cold at 10:1 compression
awk -F, 'NR > 1 { gb = $2 * $3 / 1e9; hot += gb * 90; cold += gb * 275 / 10 }
  END { printf "hot (90 days): %.1f GB; cold (next 275 days at 10:1): %.1f GB\n", hot, cold }' volumes.csv
```

```text
hot (90 days): 159.6 GB; cold (next 275 days at 10:1): 48.8 GB
```

Expected: One line with the two totals. Now decide: requirement B5 needs a year of portal export history that auditors can search. Which source would you keep hot for all 365 days, and roughly what does that add? (Work it out from its line in `volumes.csv`.)

If it differs: Check the file with `head -n 3 volumes.csv`; it should start with the header `source,events_per_day,avg_bytes`.

**Part 7: Rotate the pseudonymization key**

Purpose: See what the key does, and what rotating it costs an investigation.

Do: Make a second (fake) key and count the pseudonyms each key produces. `awk '{print $3}'` prints the third field, the pseudonym; `sort | uniq -c` counts each distinct value.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-sources
# Write a second key
printf 'a-different-key\n' > other.key
# Scrub with the second key and count each pseudonym (field 3)
python3 scrub.py other.key proxy.log | awk '{print $3}' | sort | uniq -c
# Scrub with the first key and count each pseudonym
python3 scrub.py pseudo.key proxy.log | awk '{print $3}' | sort | uniq -c
```

Expected: Two pseudonyms per key, one used twice and one once. What changes between the keys, what stays the same, and why does that matter if the key is rotated?

If it differs: `FileNotFoundError` names the missing file: run the pseudonymization example again.

**Part 8: Catch a secret the scrubber misses**

Purpose: Test redaction against new data, fix the pattern safely, and decide what to do about a secret that already leaked.

Do: Two new made-up proxy lines; the first carries an API key under a name `scrub.py` doesn't know. Run the scrubber, change its pattern with `sed -i` (which edits the file in place: here it adds `api_key` to the list of names), show the changed line with `grep -n`, and run it again:

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-sources
# Write proxy2.log: two more proxy lines, one with an api_key in the URL (sample data)
cat > proxy2.log <<'EOF'
2026-11-05T10:02:17Z 10.20.30.71 jlee GET https://api.lab.test/v1/files?api_key=lab-demo-key-0000&project=arctic 200
2026-11-05T10:03:05Z 10.20.30.88 dana GET https://portal.lab.test/browse?project=arctic 200
EOF
# Scrub it with the current script
python3 scrub.py pseudo.key proxy2.log
# Add api_key to the list of URL parameters scrub.py redacts, editing the script in place
sed -i 's/(token|session|password)=/(token|session|password|api_key)=/' scrub.py
# Show the changed line with its line number
grep -n 'REDACTED' scrub.py
# Scrub the file again
python3 scrub.py pseudo.key proxy2.log
```

```text
2026-11-05T10:02:17Z 10.20.30.0/24 u_912a962ef9 GET https://api.lab.test/v1/files?api_key=lab-demo-key-0000&project=arctic 200
2026-11-05T10:03:05Z 10.20.30.0/24 u_86bb369577 GET https://portal.lab.test/browse?project=arctic 200
13:    url = re.sub(r'(token|session|password|api_key)=[^&\s]+', r'\1=REDACTED', url)
2026-11-05T10:02:17Z 10.20.30.0/24 u_912a962ef9 GET https://api.lab.test/v1/files?api_key=REDACTED&project=arctic 200
2026-11-05T10:03:05Z 10.20.30.0/24 u_86bb369577 GET https://portal.lab.test/browse?project=arctic 200
```

Expected: In the first run, the user names are pseudonymized but `api_key=lab-demo-key-0000` passes through. `grep` shows the `re.sub` line with `api_key` added, and the second run shows `api_key=REDACTED`. The pseudonyms match the ones from the worked example, because the key is the same. Now decide: the first, unredacted line had already reached the log store. What do you do?

If it differs: If `grep` shows the old pattern, `scrub.py` didn't contain the exact text `sed` looks for: run the pseudonymization example again to recreate it, then this part. Running that example again later also undoes this change, which is fine.

**Part 9: Measure your own Linux history and test a source**

Purpose: Measure real history in days, check your account can read the journal, and prove a new message arrives.

Do: In your Linux terminal, run these one at a time. `--disk-usage` reports the journal's size. `--list-boots` lists the boots it remembers; `tail -n +2` drops the header line and `wc -l` counts the rest. `-q` hides informational messages, `-o short-iso` prints dates in ISO form, `--no-pager` prints straight to the terminal, `head -n 1` keeps the oldest entry, and `cut -c1-25` keeps the time and drops the computer name that follows it. Then `logger -t m14-lab` writes a test line tagged `m14-lab`, and `journalctl -t m14-lab -o cat` shows only lines with that tag, message text only (no computer name).

**Linux**

```bash
# Show how much disk the journal uses
journalctl --disk-usage
# Count the boots the journal remembers (tail -n +2 drops the header line)
journalctl --list-boots --no-pager | tail -n +2 | wc -l
# Show the time of the oldest journal entry (-o short-iso = ISO dates, head keeps the first line)
journalctl -q -o short-iso --no-pager | head -n 1 | cut -c1-25
# Write a test line to the system log, tagged m14-lab (-t)
logger -t m14-lab 'log-sources test line'
# Show the newest line with that tag, message only (-o cat)
journalctl -t m14-lab -o cat --no-pager | tail -n 1
```

```text
Archived and active journals take up 808.0M in the file system.
34
2026-11-13T02:15:49+00:00
log-sources test line
```

Expected: A size, a number of boots, the time of the oldest entry, and finally `log-sources test line`. How far back does your history go, and does its size tell you that?

If it differs: If `journalctl` warns that you're not seeing messages from other users and the system, your account isn't allowed to read the whole journal: the Linux version of the Security log line in the Windows inventory. In the lab guest, the journal usually survives reboots, so expect more boots and a longer history than in WSL2. If `journalctl` says no journal files were found, or `logger` reports that `/dev/log` doesn't exist, systemd isn't running in your WSL2; read the answer instead.

**Part 10: Make the call**

Purpose: Practice the analyst's decision, not just the commands.

Do: The morning after the proxy lines above, a detection rule (Module 15 builds these) flags `u_912a962ef9`: a portal export of project arctic, then two minutes later an upload of `arctic.zip` to `share.example`, from `10.20.30.0/24`. Using only what this lesson's outputs show, write three short answers: (a) would you pass this on for investigation or close it, and why? (b) what do you collect next, from which sources, before anything expires? (c) what one logging change would have made this alert easier to work?

Expected: Three answers of a sentence or two each, each tied to a source or gap from this lesson.

If it differs: There's no single right answer; compare your reasoning with the answer, especially for (b).

**Part 11: Tag three events with ATT&CK technique IDs**

This part is optional if you haven't read [Programming fundamentals](../08_Scripting_automation_and_version_control/08-01_programming-basics.md) (Lesson 8.1), because it asks you to write Python yourself.

Purpose: Turn what you read in the tree into rules a script can apply, and write the mapping yourself.

Do: Work in `~/m14lab/process-tree` with `tree.py` and `evt-cmd.json` from the worked example. Extend `tree.py` so that, after the tree, it prints a section headed `ATT&CK mapping`. Write three rules. Each rule is a technique ID, a technique name and a test on one Sysmon event:

1. `T1204.002`, User Execution: Malicious File. An Event ID 1 whose `Image` path contains `\Downloads\` and whose `ParentImage` file name is `explorer.exe`.
2. `T1059.003`, Command and Scripting Interpreter: Windows Command Shell. An Event ID 1 whose `Image` file name is `cmd.exe` and whose `ParentImage` path contains `\Users\`.
3. `T1685.001`, Disable or Modify Tools: Disable or Modify Windows Event Log. An Event ID 13 whose `TargetObject` ends with `\Services\EventLog\Start`.

Compare paths in lower case, because Windows paths aren't case-sensitive and these events mix cases (`C:\Windows\Explorer.EXE`, `System32` and `system32`). Go through every Sysmon event in time order, and for each rule that matches print the time, the event ID, the technique ID and name, then the evidence on a second line: the `CommandLine` for an Event ID 1, or `TargetObject = Details` and the process that set it for an Event ID 13. Write it before you look at the answer. Then run it.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/process-tree
# Show tree.py's output from the "ATT&CK mapping" line to the end
python3 tree.py evt-cmd.json | sed -n '/^ATT&CK mapping/,$p'
```

```text
ATT&CK mapping
15:20:23  Event 1   T1204.002  User Execution: Malicious File
          "C:\Users\IT01-Pedro\Downloads\payload.exe" 
15:20:54  Event 1   T1059.003  Command and Scripting Interpreter: Windows Command Shell
          C:\Windows\system32\cmd.exe
15:21:16  Event 13  T1685.001  Disable or Modify Tools: Disable or Modify Windows Event Log
          HKLM\System\CurrentControlSet\Services\EventLog\Start = DWORD (0x00000004)  (set by pid 2652, reg.exe)
```

Expected: Three matches, in that order. The `sed` command prints only from the `ATT&CK mapping` line to the end. Which rules would you trust least on a busy company network, and why?

If it differs: No matches at all usually means a case problem (`Explorer.EXE` against `explorer.exe`) or a single backslash inside a Python string: write `"\\downloads\\"`. A `KeyError: 'Image'` means a rule looked for a field on an event type that doesn't have it; test `EventID` first in each rule.

**Part 12: Two more recordings of the same technique**

Purpose: See what a process tree cannot show, and find the source that fills the gap.

Do: The same dataset has two more recordings in which the same registry value was changed another way. Download both, then run your finished `tree.py` on each. If you skipped Part 11, first add the `ATT&CK mapping` code from its answer to your `tree.py`.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/process-tree
# Save the dataset folder's address in B
B=https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/defense_evasion/host
# Download the PowerShell variant of the attack
curl -sSLO $B/psh_disable_eventlog_service_startuptype_modification.zip
# Download the reg.exe variant
curl -sSLO $B/reg_disable_eventlog_service_startuptype_modification_via_registry.zip
# Record both files' SHA-256
sha256sum psh_disable_eventlog_service_startuptype_modification.zip reg_disable_eventlog_service_startuptype_modification_via_registry.zip
# Unpack the PowerShell variant, skipping Mac metadata
unzip -o -q psh_disable_eventlog_service_startuptype_modification.zip -x '__MACOSX/*'
# Unpack the reg.exe variant
unzip -o -q reg_disable_eventlog_service_startuptype_modification_via_registry.zip -x '__MACOSX/*'
# Give the PowerShell variant a short name
mv psh_disable_eventlog_service_startuptype_modification.json evt-psh.json
# Give the reg.exe variant a short name
mv reg_disable_eventlog_service_startuptype_modification_via_registry.json evt-reg.json
# Show the ATT&CK mapping for the PowerShell variant
python3 tree.py evt-psh.json | sed -n '/^ATT&CK mapping/,$p'
# Show the ATT&CK mapping for the reg.exe variant
python3 tree.py evt-reg.json | sed -n '/^ATT&CK mapping/,$p'
```

```text
aaf99c001735e37dcf64206d369114087f0bd239f9d5c477a44f6d0d4cbce85a  psh_disable_eventlog_service_startuptype_modification.zip
d79d5a13fbb1e7957d748955a1be5c68294e58d322b76e41393d6987fe769656  reg_disable_eventlog_service_startuptype_modification_via_registry.zip
ATT&CK mapping
15:36:35  Event 1   T1204.002  User Execution: Malicious File
          "C:\Users\IT01-Pedro\Downloads\payload.exe" 
15:37:04  Event 13  T1685.001  Disable or Modify Tools: Disable or Modify Windows Event Log
          HKLM\System\CurrentControlSet\Services\EventLog\Start = DWORD (0x00000004)  (set by pid 596, services.exe)
ATT&CK mapping
14:50:56  Event 1   T1204.002  User Execution: Malicious File
          "C:\Users\IT01-Pedro\Downloads\payload.exe" 
14:51:04  Event 13  T1685.001  Disable or Modify Tools: Disable or Modify Windows Event Log
          HKLM\System\CurrentControlSet\Services\EventLog\Start = DWORD (0x00000004)  (set by pid 7836, payload.exe)
```

  Now run the full tree for each file (`python3 tree.py evt-psh.json`, then `evt-reg.json`) and look under `payload.exe`. Then search the PowerShell log inside the first file:

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/process-tree
# Print the PowerShell script-block (4104) text and show the first line that mentions set-service (-i any case, -m1)
jq -r 'select(.EventID == 4104) | .Message' evt-psh.json | grep -i -m1 'set-service'
```

```text
Set-Service -Name EventLog -StartUpType Disabled
```

Expected: Two matches per file, not three, and in both trees `payload.exe` has no children. Answer three questions. (a) In `evt-psh.json` the value was set by `services.exe`. Did the Windows service manager attack this PC? What does the 4104 line tell you? (b) In `evt-reg.json`, which process set the value, and why is there no `cmd.exe` or `reg.exe`? (c) A detection that looks for `reg.exe` with `EventLog` on its command line would have caught how many of the three recordings? What would catch all three?

If it differs: If `curl` prints `404`, the dataset has moved: open the project's page (see Sources) and search for the dataset ID `SDWIN-220708104215`. If your mapping section is empty for these files but worked in Part 11, your third rule is probably tied to `reg.exe`; the rule is about the registry value, not the tool.

**Part 13: Your own telemetry, with a published configuration**

Purpose: Collect process telemetry on a machine you control, rebuild a chain from it, and leave the sensor running for the lessons that follow.

Do: On your Windows lab VM (or your own Windows PC if that is where you did Module 7), in an Administrator PowerShell window, follow "Worked example: a published Sysmon configuration on the test VM": download the configuration, record its hash, install, run the chain command, count the events by ID, save `walkup.ps1` and run it, then load the one LSASS rule the worked example ends with (after the count, so it does not change your table; Part 8 of *SIEM, EDR, NDR and XDR* and *Credential dumping from LSASS* need it). Then export your Event ID 1 records, one JSON object per line, in the same shape as the recordings:

**Windows PowerShell**

```powershell
# Read your own Sysmon Event ID 1 records, oldest first, and for each one ...
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} -Oldest | ForEach-Object {
    # ... start an ordered table with the log name and event ID
    $d = [ordered]@{ Channel = $_.LogName; EventID = $_.Id }
    # ... copy in each named EventData field
    foreach ($n in ([xml]$_.ToXml()).Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    # ... and write it as one line of JSON (-Compress); the lines are saved to my-sysmon1.json
    $d | ConvertTo-Json -Compress
} | Set-Content C:\NorthstarLab\my-sysmon1.json -Encoding UTF8
# Count the lines in the file
(Get-Content C:\NorthstarLab\my-sysmon1.json).Count
```

```text
65
```

  If Windows is the PC your WSL2 terminal runs on, run your own script on your own telemetry: `python3 tree.py /mnt/c/NorthstarLab/my-sysmon1.json`. From a VM, copy the file out through a shared folder first, or skip this step. One chain from the test VM's export came out like this (computer name replaced; the first line is the course's capture script):

```text
(started before the capture)  pid 4708  powershell  -NoProfile -ExecutionPolicy Bypass -File C:\nsvm\capture-g2c.ps1
  04:11:52  pid 4528  "C:\Windows\system32\cmd.exe" /c "powershell -NoProfile -Command "ping -n 1 127.0.0.1 | Out-Null; whoami | Out-Null""  [NSLAB-PC\analyst, High]
    04:11:52  pid 9796  powershell  -NoProfile -Command "ping -n 1 127.0.0.1 | Out-Null; whoami | Out-Null"  [NSLAB-PC\analyst, High]
      04:11:52  pid 3468  "C:\Windows\system32\PING.EXE" -n 1 127.0.0.1  [NSLAB-PC\analyst, High]
      04:11:52  pid 992   "C:\Windows\system32\whoami.exe"  [NSLAB-PC\analyst, High]
```

Expected: `Configuration file validated.` and `Sysmon64 started.` from the install; a count table led by ID 1; a walk-up that ends at `(parent not recorded)`; and an export whose line count equals your number of Event ID 1 records (65 on the test VM, yours will differ). Your `ATT&CK mapping` section should be empty for your own file. On a lab VM, leave Sysmon installed: later lessons collect from it. On a PC you use every day, uninstall it as [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5) shows unless you want it. Put `tree.py`, `walkup.ps1`, the configuration's hash and a short note of what each recording showed in your portfolio repository under this module, with your own computer and user names replaced.

If it differs: `Get-WinEvent : No events were found` means the window isn't elevated or Sysmon isn't running: check `Get-Service Sysmon64`. If `walkup.ps1` prints only the record count, no `ping.exe` was recorded: run the chain command again, then the script. If Python stops with `JSONDecodeError` on line 1 of your export, the file starts with a byte order mark and your `load` isn't opening it with `utf-8-sig`. If a third-party antivirus blocks Sysmon's driver, don't add an exclusion; use the captured outputs. With no Windows machine, read the worked example and the answer.

## Summary

- You can't detect or investigate what was never logged; AA23-193A's intrusion was caught through one specific log source that, in 2023, only premium customers had.
- A log source is anything that produces security-relevant event records; choose sources by starting from investigation questions.
- A coverage matrix maps questions (or behaviors) to sources and shows gaps and redundancy; Northstar's biggest gap was "what ran?"
- A process tree arranges processes under their parents, built by matching each Sysmon Event ID 1's `ParentProcessGuid` to another's `ProcessGuid`; it shows parentage, a timeline shows sequence, and some actions (a change made through `services.exe`) need a second source to name the actor.
- A source is only covered if it's enabled, readable by the collector and keeps enough history; history depends on event volume, not file size.
- Retention comes from requirements and is split between hot (searchable) and cold (archived) storage; U.S. federal rules went from M-21-31's 12 plus 18 months to M-26-14 (May 2026): risk-based, with logs searchable for 6 months and retrievable for a year.
- A legal hold preserves specific logs beyond normal retention; logs need integrity protection and completeness monitoring.
- Redact secrets at collection and pseudonymize identities with a keyed hash, keeping the key separate; pseudonymized logs still need protection.

### Key terms

- **Log source:** Any system, device or application that produces records of events for security use.
- **Coverage matrix:** A table mapping the questions or behaviors you need to detect and investigate against the log sources that would show them.
- **Process tree:** The processes on a host arranged by which process started which, so each one sits under its parent.
- **Hot storage:** Log storage that is indexed and immediately searchable, used for current detection and recent investigations.
- **Cold storage:** Cheaper, slower log storage that must be restored before it can be searched, used for older events.
- **Legal hold:** An instruction to preserve specific records beyond their normal retention because they may be needed for litigation, an investigation or a regulator.
- **Pseudonymization:** Replacing identifying values with consistent stand-ins so data can't be linked to a person without separately held additional information.

## Check your answers

1. Any two of: **forward PowerShell events to a central log store within minutes** (*The collection pipeline*), so the local file's size no longer matters; **increase the log's maximum size** to cover your target period; **install EDR or Sysmon**, which record process activity independently; and **alert on suspicious script blocks** so someone looks while the record still exists. Forwarding is the real fix.
2. **Because investigations ask questions about activity, not about devices.** A device list says what you own; it doesn't tell you whether you could answer "what ran on this laptop?" Starting from questions shows which answers are missing (here, "what ran?") and which sources matter most.
3. **Redundancy means losing one source (an outage, a misconfiguration, an attacker disabling it) doesn't leave the question unanswered.** But DNS logs show lookups, including lookups that never became a connection through the firewall or proxy, such as malware checking whether its command server's name resolves, or DNS used to carry data out. They answer a related but different question.
4. **Because it's tiny and critical.** Requirement B5 needs a year of export history, and at 0.1 GB per 180 days the cost is negligible. Retention should follow value and requirements, not one setting for everything; Sysmon's volume is what makes long retention expensive.
5. **Because pseudonymization only protects identities if the people searching can't reverse it.** If analysts held the key, the pseudonyms would be a formality. A separate key holder means unmasking someone requires a request with a reason, which creates an audit trail.
6. **A legal hold should be placed on the relevant export logs before they expire**, so they're preserved beyond the normal schedule. The log store must be able to exempt specific data from automatic deletion (and record that it did), and the logs' integrity must be provable.

**Try it answers.**

1. The authoring run used an ordinary account, so the Security line showed `ERROR ... Attempted to perform an unauthorized operation`. In an administrator window, Get-WinEvent can normally read the Security log, so that line shows its state, size, record count and oldest event instead. Your other lines will differ from the printed ones because they depend on your own PC. (The administrator run wasn't captured for this lesson.)
2. From the dates in the file, System holds about 36 days, Application 156 and SMBServer/Security 86, while PowerShell Operational (1 day) and Task Scheduler (14 days) are SHORT. Security is NOT READ, Sysmon is MISSING and the DNS client log is DISABLED. **Fix the Security log's access first**: on a file server it holds the logons and, with auditing on, the file access an investigation needs, and the fix is cheap (give the collector's account the Event Log Readers group, or run the collector as a service with that right). Next, forward the PowerShell log off the host before it overwrites itself. Another order is fine if you can say which question each fix answers.
3. The first command printed the same five lines as the worked example. The real run of the `what-ran` check printed `what-ran: collected sysmon; not collected powershell-4104`. Sysmon answers the question, but PowerShell script block logging is still off, so the content of PowerShell scripts (as opposed to the fact that `powershell.exe` ran) wouldn't be recorded.
4. The last line should show `dc-security` as collected and `pam-sessions` as not collected. **The domain controller answers part of it**: group changes and special-privilege logons show that administrator rights were used and when, but not what the administrator did with them. Session records from a privileged access management tool fill that in, so this is a real but smaller gap than "what ran?".
5. The real run printed `without sysmon: 165.2 GB`, about half. For most organizations that saving isn't worth it: "what ran?" is the first question in almost every endpoint investigation. A better saving is to tune Sysmon's configuration to drop high-volume, low-value events.
6. Hot is much larger than cold even though it covers fewer days, because cold is compressed. **Keep `portal-exports` hot for all 365 days**: 900 events x 600 bytes x 365 days is about 197 million bytes, roughly 0.2 GB a year, so it adds almost nothing. Remember the worked example's warning: real hot storage also needs room for indexes.
7. With `other.key`, the run printed `2 u_5914045916` and `1 u_b2d1fbf539`; with `pseudo.key`, `1 u_86bb369577` and `2 u_912a962ef9`. The pseudonyms change completely with the key, but within one key they stay consistent (`jlee` appears twice either way). If the key is rotated, old and new logs no longer link: an investigation spanning the rotation needs the old key, so rotate on a schedule and keep old keys under the same control.
8. **Treat the API key as exposed**: anyone who can search the log store could have read it. Ask its owner to revoke and replace it (rotating, from [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7)), remove or re-scrub the stored copies through your normal change process, and search the store for other names secrets travel under (`key=`, `secret=`, `auth=`). Then add a test line for each new name, so the next change to the pattern can't quietly drop one.
9. In the course's WSL2 terminal (November 13, 2026), the journal took up 808.0M and remembered 34 boots, yet its oldest entry was from 02:15 UTC that same day: about 16 hours of history. **Size didn't tell you the history; volume did.** No warning appeared, because the first account WSL2 creates is in the `adm` group, which may read the whole journal. On a system where your account isn't, the warning is the Linux version of the Security log's `ERROR` line in part 1. The test line coming back proves that a message written now reaches the journal and that you can read it: the "enabled and readable" check for this source.
10. (a) **Pass it on for investigation; don't close it.** An export followed minutes later by an upload of a file with the project's name to an outside file share is the pattern from [Insiders and third parties](../12_Threats_attacks_and_threat_modeling/12-04_insider-threats.md) (Lesson 12.4), and nothing here shows it's approved. (b) Ask the key holder to unmask `u_912a962ef9`, giving your reason (that request is recorded); pull the portal export log for that morning (what was exported, how much); pull the full proxy and firewall records for `share.example`; and ask whether a legal hold is needed before those logs expire. Note that "what ran?" can't be answered on that workstation, because Sysmon isn't collected. (c) Any one of: collect Sysmon; keep the full client address (pseudonymized with the HMAC, like the user name) instead of only the /24, so you can tell which workstation it was; or log upload sizes in the proxy.
11. The real run printed three matches: `payload.exe` at 15:20:23 as `T1204.002`, `cmd.exe` at 15:20:54 as `T1059.003`, and the registry event at 15:21:16 as `T1685.001`, set by pid 2652, `reg.exe`. One way to write it is to add a helper and a rule list above `main`, and a loop at the end of `main`:

    ```python
    def leaf(path):
        """File name part of a Windows path, lower case."""
        return (path or "").rsplit("\\", 1)[-1].lower()


    # Each rule: technique ID, technique name, and a test that takes one event and returns True or False.
    RULES = [
        ("T1204.002", "User Execution: Malicious File",
         lambda e: e["EventID"] == 1 and "\\downloads\\" in e["Image"].lower()
         and leaf(e["ParentImage"]) == "explorer.exe"),
        ("T1059.003", "Command and Scripting Interpreter: Windows Command Shell",
         lambda e: e["EventID"] == 1 and leaf(e["Image"]) == "cmd.exe"
         and "\\users\\" in e["ParentImage"].lower()),
        ("T1685.001", "Disable or Modify Tools: Disable or Modify Windows Event Log",
         lambda e: e["EventID"] == 13
         and e["TargetObject"].lower().endswith("\\services\\eventlog\\start")),
    ]


    # At the end of main(), after the tree (indent these lines to match):
    print("ATT&CK mapping")
    for e in sorted(sysmon, key=lambda e: e["UtcTime"]):
        for tid, name, test in RULES:
            if test(e):
                what = e["CommandLine"] if e["EventID"] == 1 else f"{e['TargetObject']} = {e['Details']}"
                by = "" if e["EventID"] == 1 else f"  (set by pid {e['ProcessId']}, {leaf(e['Image'])})"
                print(f"{e['UtcTime'][11:19]}  Event {e['EventID']:<2}  {tid}  {name}")
                print(f"          {what}{by}")
    ```

    **Trust the first two least.** Any installer a user runs from Downloads matches rule 1, and plenty of legitimate programs under `\Users\` start `cmd.exe`, so on a company network both would fire all day. They describe this recording; they aren't detections. Rule 3 is the strong one: almost nothing has a good reason to rewrite the EventLog service's `Start` value. A mapping is a claim with evidence beside it, which is why the script prints the evidence line. Only the third mapping comes from the dataset's authors; the first two are this lesson's reading of the events.
12. (a) **No.** `Set-Service` doesn't write the registry itself; it asks the service manager, `services.exe`, to make the change, so Sysmon truthfully records `services.exe` as the process that set the value. The tree and the registry event can't name the real actor. The PowerShell log can: event 4104 recorded the script block `Set-Service -Name EventLog -StartUpType Disabled` within a second of the registry change (in this file the `@timestamp` field runs 7 hours behind Sysmon's `UtcTime`, so check time zones before you line two sources up). That is why "what ran?" needed two sources in the coverage matrix. (b) **`payload.exe` itself** (pid 7836): the dataset's notes say the operator used a registry command built into the remote session, so no shell and no `reg.exe` ever started. (c) **One of three.** A rule on the tool catches only the recording that used the tool. A rule on the effect, any process setting `HKLM\System\CurrentControlSet\Services\EventLog\Start`, catches all three; that's rule 3. Detect what the attacker must change, not how they happened to change it this time. The real runs printed two matches for each file.
13. On the course's test VM (Windows 11 Pro 26H2, Sysmon 15.22, November 14, 2026) the install printed `Configuration file validated.`, the first count was 16 of ID 1, 4 of ID 11, 3 of ID 22 and one each of IDs 4, 16, 12 and 13, and the walk-up ended at `(parent not recorded)  pid 4228  C:\Windows\explorer.exe`. The export held 65 lines, and `tree.py` printed the `cmd.exe`, PowerShell, `PING.EXE` and `whoami.exe` chain with an empty mapping section. An empty mapping on your own machine is the result you want: the three rules describe an intrusion, and a harmless chain doesn't match them. If rule 1 or 2 did match something of yours, look at the event before deciding anything; that is the false-positive problem from Part 11 in your own data.

## Sources and further reading

Sources and facts checked as of November 5, 2026.

- CISA and FBI, [AA23-193A: Enhanced Monitoring to Detect APT Activity Targeting Outlook Online](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-193a) (July 12, 2023, updated July 14, 2023): `MailItemsAccessed` events with an unexpected AppId observed in mid-June 2023, "not aware of other audit logs or events that would have detected this activity," and Purview Audit (Premium) logging requiring G5/E5 licensing. Text checked in the FBI-hosted copy of the advisory, [ic3.gov/CSA/2023/230712.pdf](https://www.ic3.gov/CSA/2023/230712.pdf), on November 19, 2026.
- Microsoft Security Blog, [How Microsoft is expanding cloud logging to give customers deeper security visibility](https://www.microsoft.com/en-us/security/blog/2023/07/19/expanding-cloud-logging-to-give-customers-deeper-security-visibility/) (July 19, 2023): Purview Audit (Standard) customers to receive detailed email-access logs and more than 30 other previously premium log types, rolling out from September 2023, with default retention raised from 90 to 180 days.
- Microsoft Learn, [Use MailItemsAccessed to investigate compromised accounts](https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts): "The MailItemsAccessed action is part of Audit (Standard) functionality."
- OMB, M-21-31, *Improving the Federal Government's Investigative and Remediation Capabilities Related to Cybersecurity Incidents* (August 27, 2021): 12 months active and 18 months cold storage for most log types, as summarized in CISA's [operational guidance for implementing M-21-31](https://www.cisa.gov/sites/default/files/2023-02/TLP%20CLEAR%20-%20Guidance%20for%20Implementing%20M-21-31_Improving%20the%20Federal%20Governments%20Investigative%20and%20Remediation%20Capabilities_.pdf) and agency compliance pages.
- OMB, [M-26-14: Ensuring Effective and Efficient Agency Logging and Network Visibility to Defend Against Evolving Cyber Threats](https://www.whitehouse.gov/wp-content/uploads/2026/05/M-26-14-Ensuring-Effective-and-Efficient-Agency-Logging-and-Network-Visibility-to-Defend-Against-Evolving-Cyber-Threats.pdf) (May 22, 2026): "Effective immediately, OMB Memorandum M-21-31 is rescinded"; a "risk-based, prioritized logging approach"; logs searchable "for a minimum of 6 months after creation" and retrievable "for a year after creation"; time synchronized to NTP or equivalent.
- Regulation (EU) 2016/679 (GDPR), [Article 4(5)](https://gdpr-info.eu/art-4-gdpr/): pseudonymisation, with the additional information "kept separately."
- Regulation (EU) 2016/679 (GDPR), [Recital 26](https://gdpr-info.eu/recitals/no-26/): personal data that have undergone pseudonymisation "should be considered to be information on an identifiable natural person."
- Splunk, [Estimate your storage requirements](https://help.splunk.com/en/splunk-enterprise/get-started/deployment-capacity-manual/10.2/hardware-capacity-planning/estimate-your-storage-requirements): rawdata about 15% and index (TSIDX) files about 35% of pre-indexed data, "approximately 50% of pre-indexed data volume" combined.
- Microsoft Learn, [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent): `-ListLog`, `-Oldest` and `-MaxEvents`. The Windows output above is a real capture from a Windows 11 PC.
- Microsoft Learn, [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) (checked November 27, 2026): Event ID 10 "generally should only be" enabled "with filters that remove expected accesses"; `-c` updates the configuration of an installed Sysmon. The LSASS rule and its output are the course's run on the test VM, November 26, 2026.
- SwiftOnSecurity, [sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) (last commit to its master branch October 16, 2021, read with git on November 19, 2026): `sysmonconfig-export.xml`, header "Source version: 74 | Date: 2021-07-08", 123,257 bytes, SHA-256 055FEBC600E6D7448CDF3812307275912927A62B1F94D0D933B64B294BC87162 as downloaded on November 14, 2026. Installed and tested on the course's Windows 11 Pro 26H2 test VM with Sysmon 15.22 on that date; the VM was then returned to its clean snapshot.
- Open Threat Research Forge, [Security Datasets](https://github.com/OTRF/Security-Datasets) (MIT license; last commit to its master branch September 20, 2023, read with git on November 19, 2026; all three files downloaded November 14, 2026): dataset `SDWIN-220708104215`, "Stopping Event Log Service via Modification of Start Up Type", by Jose Rodriguez, created July 8, 2022; its metadata maps the dataset to T1562.002 and describes the three recordings (cmd with `reg`, a registry command in the remote session, and PowerShell `Set-Service`).
- MITRE ATT&CK v20.1 (checked November 14, 2026): [T1685.001, Disable or Modify Windows Event Log](https://attack.mitre.org/techniques/T1685/001) (created April 14, 2026, last modified May 12, 2026; the old address for T1562.002 redirects to it), [T1204.002, User Execution: Malicious File](https://attack.mitre.org/techniques/T1204/002/) and [T1059.003, Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/).

---

[Module 14 overview](00_Module_overview.md)

Next: [The collection pipeline](14-02_log-pipeline.md) (Lesson 14.2)

# Lesson 17.4: Windows and application artifacts

Module 17: Digital forensics · about 130 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

In a 2011 Florida murder trial, prosecutors told the jury that someone at the defendant's home had visited a website about chloroform 84 times. The number came from a report produced by CacheBack, a browser-history tool. After testifying, its developer, John Bradley, found that the figure was wrong: the site in question had been visited once. An earlier police analysis with a different tool, NetAnalysis, had shown a single visit all along. The New York Times reported in July 2011 that Bradley had alerted prosecutors and that the jury never heard the correction.

Windows and its applications leave an enormous number of records behind: registry entries, browser databases, execution traces, scheduled tasks, event logs. Each one was built for some purpose other than forensics, each has quirks, and tools that parse them can be wrong. This lesson covers the records that matter most in a Windows investigation, what each one can and can't prove, and how to check a tool's answer against the raw data instead of reading a report aloud.

## Before you start

This lesson builds on these:

- Processes, services, scheduled tasks, the registry and Run keys, from [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4).
- Windows event logs and events 4688 (process created) and 7045 (service installed), from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5).
- Live acquisition and the order of volatility, from [Acquiring disks and memory](17-02_acquisition.md) (Lesson 17.2), and filesystem timestamps and timestomping, from [Filesystem artifacts and timelines](17-03_filesystem-artifacts.md) (Lesson 17.3).
- Northstar's portal incident: the lookalike page Maya Patel (`mpatel`) opened from ws21, and the persistence found on portal01, from [Scoping and building a timeline](../16_Incident_response/16-02_incident-scoping.md) (Lesson 16.2) and [Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 (its built-in `sqlite3` module); nothing in Try it Parts 1 to 5 needs root or the network. Tested on Ubuntu 24.04 under WSL2 with Python 3.12.3.
- For Try it Part 6 only: the Kusto emulator and Splunk Free containers and the `kql.sh` and `spl.sh` helpers from [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4) Try it Part 9; the PC & lab setup pages "Kusto emulator" and "Splunk Free" give their downloads, licenses and limits. Both are free and need no account. Part 6's outputs were captured on December 18, 2026 in Ubuntu 24.04 with rootless Podman 4.9.3, the Kusto emulator image `kustainer-linux:latest` and Splunk 10.6.2.5.
- For Try it Part 7 only: the lab kit `17-04-portal01-evtx.zip` (Part 7 links it), `jq`, and a one-time download of Hayabusa 4.5.2 (program under the Reciprocal Public License 1.5, rules under the Detection Rule License 1.1) and Chainsaw 2.18.1 (GNU GPL 3.0; its bundled Sigma rules under the Detection Rule License 1.1) from GitHub, about 59 MB. Both are free and need no account or root; the PC & lab setup pages "Hayabusa" and "Chainsaw" give their licenses and limits. Part 7's outputs were captured on December 18, 2026 in Ubuntu 24.04 as an ordinary user, with the network off after the download.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

**If you have not read one of these, this is enough to start:**

- [Acquiring disks and memory](17-02_acquisition.md) (Lesson 17.2): Live acquisition collects evidence while a system runs. The order of volatility says to collect first what disappears fastest: running processes and network connections before the disk. A command's output is a snapshot; you can't collect it again later.
- [Filesystem artifacts and timelines](17-03_filesystem-artifacts.md) (Lesson 17.3): A filesystem keeps times for each file, such as when it was created and last modified. Timestomping is deliberately changing those times so a file looks older. So check a date against a second, independent record before you trust it.

## What you'll be able to do

- Name the main Windows artifacts, where they live and whether each shows that a program ran or only that a file existed.
- Read a browser history database read-only and turn its rows into a UTC timeline.
- Analyze a scheduled task's definition and test its claims against event logs, by script, with KQL and SPL searches, or with Sigma-based triage tools such as Hayabusa and Chainsaw.
- Tie a live connection snapshot to the process and service behind it, and say what it does and doesn't show.

## Registry, browser and application artifacts

### The problem

[Scoping and building a timeline](../16_Incident_response/16-02_incident-scoping.md) (Lesson 16.2) placed Maya's visit to the lookalike portal at 08:43 to 08:44 UTC from proxy logs. Proxy logs show traffic from an address. They don't show who was at the keyboard, which page was open, or whether the visit came from a link or was typed. Jordan Lee (`jlee`) has ws21's disk image from November 4. What on that disk can confirm the visit from ws21's side, and what else would show what ran on the machine?

### Traces built for something else

A **forensic artifact** is any trace a system or application leaves behind that records past activity, even though recording evidence wasn't its purpose. A browser keeps history so it can suggest addresses as you type; Windows keeps execution traces to start programs faster or check compatibility. That's why artifacts are both valuable and tricky: each records exactly what its designers needed and no more, and the details change between versions.

The registry is the first place to look. A **registry hive** is a group of registry keys and values stored in its own file, loaded when Windows starts or a user signs in. Microsoft's documentation lists the machine-wide hives (SAM, SECURITY, SOFTWARE, SYSTEM, and DEFAULT for the settings used when no user is signed in) with their files in `%SystemRoot%\System32\Config`, and each user has their own hive, `NTUSER.DAT`, in their profile folder. On a disk image you read these files directly with a registry parser; you don't need the machine to run. Copy each hive with the transaction log files beside it (for example `SYSTEM.LOG1` and `SYSTEM.LOG2`): Windows writes changes there first, so they can hold data not yet in the hive file itself, and registry parsers can replay them. Every key also carries a last write time: Microsoft's documentation for `RegQueryInfoKey` describes it as the last time the key or any of its values was modified. Values have no time of their own, so a key's last write time tells you something in that key changed, not which value.

Investigators group artifacts by what they can prove. **Evidence of execution** is an artifact that shows a program actually ran, as opposed to one that only shows a file was present on the system. The difference matters: "the attacker's tool was on the server" and "the attacker's tool ran on the server" are different findings. Three Windows artifacts come up in nearly every case, and they differ exactly on this point:

| Artifact | Where it lives | What it records | Shows execution? |
|---|---|---|---|
| Prefetch file | `%SystemRoot%\Prefetch\NAME.EXE-<hash>.pf` | Executable name, run count, last run time (several on newer Windows), files used at start-up | Yes, when Prefetch is enabled |
| Amcache | `C:\Windows\AppCompat\Programs\Amcache.hve` | Path, size and a SHA-1 hash of executables and drivers, installed programs | Sometimes; many entries only show presence |
| Shimcache | The SYSTEM hive, `...\Control\Session Manager\AppCompatCache` | Path and the file's last-modified time | Not on Windows 10 and later; presence only |

- A **Prefetch file** is a file Windows creates when a program runs, recording the program's name, how many times it ran and when it last ran, so later starts can be faster. The Forensics Wiki notes that a Prefetch file's own creation time marks the first run and its modification time the most recent one; Magnet Forensics notes Windows 8 and later keep up to eight run times inside.

    Two cautions on those times. TrustedSec notes Windows writes the snapshot about ten seconds after the program starts. And the creation time is the .pf file's own, so if the file was deleted and later recreated, it marks the first run since then, not the first run ever.

    Prefetch can be turned off (the `EnablePrefetcher` value in the SYSTEM hive), so an empty Prefetch folder proves nothing by itself. Servers matter most here: TrustedSec and Belkasoft both warn that Prefetch files may be missing on Windows servers, where the feature is commonly disabled. On a server like portal01, read `EnablePrefetcher` from the image's SYSTEM hive before you read anything into a missing .pf file, and expect to lean on event logs and live-response output instead.
- **Amcache** is a registry hive file in which Windows records metadata about executables, drivers and installed programs for application compatibility. Kaspersky's 2025 analysis notes that its SHA-1 covers only the first 31,457,280 bytes (30 MiB) of a file, and that many entries only confirm the file was present, with no record of whether or when it ran. ANSSI's detailed study of the AmCache is the reference when you need the exceptions.
- **Shimcache** (the AppCompatCache) is a list in the SYSTEM hive of executables Windows checked for compatibility, with each file's path and last-modified time. Cyber Triage's 2025 guide sums up its limits: at most 1,024 entries, no execution time, run count or user, written to the registry only at a clean restart or shutdown, and not proof of execution on Windows 10 and later.

Applications keep their own records. A **browser history database** is the file in which a browser records the addresses a user visited and when. Chromium-based browsers, including Chrome and Microsoft Edge, use an SQLite database named `History` in the user's profile, with a `urls` table (one row per address, with a visit count) and a `visits` table (one row per visit). SANS's guide to Chrome forensics notes that visit times are stored as microseconds since midnight UTC on January 1, 1601, so every time needs converting before it means anything. Most other tools count from the Unix epoch instead, midnight UTC on January 1, 1970, and 11,644,473,600 seconds separate the two starting points. To convert by hand, divide the stored value by 1,000,000 to get seconds, subtract 11,644,473,600, and you have ordinary Unix seconds that any date function can read.

The usual tools for these are free and mostly Windows programs: Eric Zimmerman's PECmd (Prefetch), AmcacheParser and AppCompatCacheParser, RegRipper for hives, and Hindsight for Chromium history (a Python tool installed with `pip`, so it isn't tied to Windows). None of them is used here, and no real Windows hive is printed in this lesson.

### Worked example: Maya's browser history

The script below builds a small made-up `History` database for Maya on ws21, using a subset of the real tables and columns. In a real case you'd copy `History` from the disk image together with any companion file beside it: `History-journal`, or `History-wal` and `History-shm` if the browser had SQLite's write-ahead log (WAL) switched on, which Chromium's source controls with a feature setting. Both kinds of companion file can hold recent changes that aren't in the main file yet. The script then records the database's hash:

**Linux**

```bash
# Make the lab folder and move into it (-p: no error if it already exists)
mkdir -p ~/m17lab/win && cd ~/m17lab/win
# Write make-history.py: builds History, a made-up Chromium-style browser history database for mpatel on ws21
cat > make-history.py <<'EOF'
#!/usr/bin/env python3
"""Teaching builder for Lesson 17.4: writes History, a made-up browser history database
for mpatel on ws21, using a subset of the tables and columns Chromium-based browsers
(Chrome, Microsoft Edge) use. Times are microseconds since 1601-01-01 UTC."""
import os, sqlite3
from datetime import datetime, timedelta, timezone

def webkit(text):
    t = datetime.strptime(text, '%Y-%m-%d %H:%M:%S.%f').replace(tzinfo=timezone.utc)
    return (t - datetime(1601, 1, 1, tzinfo=timezone.utc)) // timedelta(microseconds=1)

URLS = [(1, 'https://intranet.lab.test/', 'Northstar intranet'),
        (2, 'https://portal.lab.test.account-verify.example/login', 'Northstar Research Portal - Sign in'),
        (3, 'https://portal.lab.test.account-verify.example/login/verify', 'Verifying your account'),
        (4, 'https://portal.lab.test/', 'Northstar Research Portal'),
        (5, 'https://intranet.lab.test/news', 'News')]
VISITS = [(1, 1, '2026-11-02 16:05:12.901', 0), (2, 1, '2026-11-03 08:20:07.412', 0),
          (3, 2, '2026-11-03 08:43:51.208', 0), (4, 3, '2026-11-03 08:44:19.655', 3),
          (5, 4, '2026-11-03 08:44:20.031', 4), (6, 5, '2026-11-03 09:02:44.870', 2)]
if os.path.exists('History'):
    os.remove('History')
db = sqlite3.connect('History')
db.execute('CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, '
           'visit_count INTEGER DEFAULT 0 NOT NULL, typed_count INTEGER DEFAULT 0 NOT NULL, '
           'last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0 NOT NULL)')
db.execute('CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER NOT NULL, '
           'visit_time INTEGER NOT NULL, from_visit INTEGER)')
for uid, url, title in URLS:
    mine = [v for v in VISITS if v[1] == uid]
    db.execute('INSERT INTO urls VALUES (?,?,?,?,0,?,0)',
               (uid, url, title, len(mine), max(webkit(v[2]) for v in mine)))
for vid, uid, when, src in VISITS:
    db.execute('INSERT INTO visits VALUES (?,?,?,?)', (vid, uid, webkit(when), src))
db.commit()
db.close()
print('wrote History')
EOF
# Build it
python3 make-history.py
# Record the database's hash before anything reads it
sha256sum History > history.sha256
# Show the recorded hash
cat history.sha256
```

```text
wrote History
9477004a678f0c513951f412609c409c1bb8a4e01cca94cc360a6629cdf1070d  History
```

Your digest will probably differ: SQLite records its own version number in the file's header, so the same script gives different bytes on different systems. What matters is that the digest you record now still verifies after the reader runs. The builder counts microseconds with whole-number arithmetic (`// timedelta(microseconds=1)`, how many whole microseconds fit in the gap) rather than `total_seconds() * 1000000`: Python's documentation warns that `total_seconds()` loses microsecond accuracy over spans longer than about 270 years, and 1601 to 2026 is 425.

The reader below opens the database read-only, converts every visit time to UTC, and shows which earlier visit led to each one. Three pieces do the work. `sqlite3.connect('file:History?mode=ro', uri=True)` passes the name as a URI, a `file:` address with options after the `?`; `uri=True` tells Python to read it that way, and without it Python would treat the whole string as a file name and create a new, empty database with that odd name. The query's `JOIN urls u ON u.id = v.url` pairs each `visits` row with the `urls` row whose `id` it points to, so each visit prints with its address. And `utc()` adds the stored number of microseconds to midnight on January 1, 1601 with `timedelta`, then cuts the last three digits off the text (`[:-3]`) so times show to the millisecond:

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/win
# Write history.py: lists every visit oldest first, with UTC times and the visit that led to it (opens the database read-only)
cat > history.py <<'EOF'
#!/usr/bin/env python3
"""Teaching reader for Lesson 17.4: lists every visit in a Chromium-style History
database, oldest first, with UTC times and the visit that led to it. Opens the
database read-only. Real tools: Hindsight, or any SQLite browser on a copy."""
import sqlite3, sys
from datetime import datetime, timedelta

def utc(webkit):
    return (datetime(1601, 1, 1) + timedelta(microseconds=webkit)).strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]

db = sqlite3.connect('file:%s?mode=ro' % sys.argv[1], uri=True)
rows = db.execute('SELECT v.id, v.visit_time, u.url, v.from_visit FROM visits v '
                  'JOIN urls u ON u.id = v.url ORDER BY v.visit_time').fetchall()
for vid, when, url, src in rows:
    print('%s  visit %d  %s%s' % (utc(when), vid, url, '  (from visit %d)' % src if src else ''))
print('\nPer-URL summary (urls table):')
for url, count, last in db.execute('SELECT url, visit_count, last_visit_time FROM urls ORDER BY id'):
    print('  %d visit(s), last %s  %s' % (count, utc(last), url))
EOF
# List the visits
python3 history.py History
# Confirm reading it changed nothing
sha256sum -c history.sha256
```

```text
2026-11-02 16:05:12.901  visit 1  https://intranet.lab.test/
2026-11-03 08:20:07.412  visit 2  https://intranet.lab.test/
2026-11-03 08:43:51.208  visit 3  https://portal.lab.test.account-verify.example/login
2026-11-03 08:44:19.655  visit 4  https://portal.lab.test.account-verify.example/login/verify  (from visit 3)
2026-11-03 08:44:20.031  visit 5  https://portal.lab.test/  (from visit 4)
2026-11-03 09:02:44.870  visit 6  https://intranet.lab.test/news  (from visit 2)

Per-URL summary (urls table):
  2 visit(s), last 2026-11-03 08:20:07.412  https://intranet.lab.test/
  1 visit(s), last 2026-11-03 08:43:51.208  https://portal.lab.test.account-verify.example/login
  1 visit(s), last 2026-11-03 08:44:19.655  https://portal.lab.test.account-verify.example/login/verify
  1 visit(s), last 2026-11-03 08:44:20.031  https://portal.lab.test/
  1 visit(s), last 2026-11-03 09:02:44.870  https://intranet.lab.test/news
History: OK
```

Lined up with the proxy log from [Scoping and building a timeline](../16_Incident_response/16-02_incident-scoping.md) (Lesson 16.2):

- **08:43:51.208**: visit 3 to the lookalike's `/login` page. The proxy logged a GET to the same host at 08:43:51. No `from visit`, so it didn't follow another page in the browser. That fits a link clicked in the email program, but a typed address or a bookmark also has no `from_visit`. A real `History` file can settle it with a `transition` column this teaching database leaves out: Chromium's source defines core value 0 as a clicked link and 1 as an address typed in the address bar, and adds a qualifier flag when the page was opened from an external application.
- **08:44:19.655**: visit 4 to `/login/verify`, which came from visit 3. The proxy logged a POST at 08:44:19. The history doesn't record the form or what was typed; it records that the page after the form loaded.
- **08:44:20.031**: visit 5 to the real portal, from visit 4. Less than half a second later, the lookalike sent the browser to the genuine site, so Maya would have seen the real portal and probably thought nothing of it.

Two independent sources, recorded by different systems, agree to the second. That's much stronger than either alone. And the hash check at the end shows the read-only reader didn't change the file.

Notice the per-URL summary too. The `urls` table says the intranet home page was visited twice; the `visits` table has the two rows to prove it. The summary is a convenience field the browser maintains. When a count matters, as it did in the 2011 trial, count the underlying rows yourself, and if two tools disagree, go back to the raw data to find out why.

### Check your understanding

1. Shimcache on portal01 lists `C:\ProgramData\PortalSync\updater.exe`. What can you conclude from that alone, and which artifact would you check next to show it ran?
2. The `visits` table shows visit 4 came from visit 3. What does that add to the proxy log, and what does the history still not tell you?
3. Why does the reader open `History` with `mode=ro`, and why copy any `History-journal` or `History-wal` file along with it?

## Processes, services and network artifacts

### The problem

[Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5) found four attacker items on portal01 by comparing it with its baseline, including a scheduled task named `PortalSync` and a service named `PortalUpdater`. Eradication needed only to know they existed. The investigation needs more: when each was created, by which account, what it runs, and whether it was doing anything when the evidence was collected. The answers are spread across the task's own definition file, the event logs and the live-response commands Joe Doe (`jdoe`) ran on November 4 before portal01 was rebuilt.

### Configuration, events and snapshots

Persistence on Windows leaves three kinds of trace, and they fail in different ways:

- **Configuration.** Every scheduled task is defined by an XML file under `C:\Windows\System32\Tasks`, in the format Microsoft documents as the Task Scheduler schema, and Windows also registers each task under the SOFTWARE hive's `Schedule\TaskCache` key, so an examiner checks both; services are defined under the SYSTEM hive's `Services` key ([Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4)). Configuration says what will run, as whom, and when. But some of it is just text the creator supplied. The schema's `RegistrationInfo` element holds an author, a description and "the date and time when the task is registered", and nothing stops a task's author from writing a misleading description or a date that fits in. Treat those fields like a file's modification time in [Filesystem artifacts and timelines](17-03_filesystem-artifacts.md) (Lesson 17.3): a claim to test.
- **Events.** Event logs record when things happened, by whom, if the right auditing was on. [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5) covered 4688 (a process was created, with its command line only if that policy is enabled) and 7045 (a service was installed, in the System log). Event 4698 in the Security log records that a scheduled task was created, with the task's name and its XML, but Microsoft lists it under the "Audit Other Object Access Events" subcategory, so it exists only where that auditing was turned on. Logs also roll over, so old events disappear.
- **Snapshots.** Commands run during live acquisition (`netstat -ano` for connections and the process ID behind each, `tasklist /svc` for which services run in which process) show the state at one moment. They're volatile: nothing on disk records them afterward, which is why [Acquiring disks and memory](17-02_acquisition.md) (Lesson 17.2) puts them near the top of the order of volatility. They show what was happening when the command ran, not what happened before or after.

Each source covers a gap in the others. Configuration says what the task does but not when it really arrived. Events say when, if they exist. A snapshot ties a running connection to a process, but only at the moment it was taken.

![Three kinds of persistence trace side by side: configuration (task XML, TaskCache, the Services key) says what runs, as whom and when, but its author and date fields are the creator's own text; events (4688, 7045, 4698) say when and by whom, only if auditing was on; snapshots (netstat, tasklist) show one moment only.](assets/17-04-three-traces.svg)

### Worked example: PortalSync and PortalUpdater

The files below are made up for this lesson: portal01's task file for `PortalSync`, the relevant lines from an export of its Security and System logs for 11:30 to 12:15 UTC on November 3 (one line per event, in a simple CSV rather than the real EVTX format), and Joe's `netstat -ano` and `tasklist /svc` output from November 4. The teaching tool reads the task file, tests its registration date against event 4698, and builds one UTC timeline with the connection snapshot resolved to a service:

**Linux**

```bash
# Make a folder for portal01's evidence and move into it
mkdir -p ~/m17lab/win/portal01 && cd ~/m17lab/win/portal01
# Write PortalSync.xml: the scheduled task file (made up)
cat > PortalSync.xml <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!-- Made-up training artifact: portal01's C:\Windows\System32\Tasks\PortalSync -->
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Date>2024-06-11T09:00:00</Date>
    <Author>NORTHSTAR\svc-web</Author>
    <Description>Synchronizes portal thumbnails</Description>
    <URI>\PortalSync</URI>
  </RegistrationInfo>
  <Triggers>
    <TimeTrigger>
      <Repetition><Interval>PT30M</Interval></Repetition>
      <StartBoundary>2026-11-03T11:40:00Z</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal>
  </Principals>
  <Settings><Hidden>true</Hidden></Settings>
  <Actions Context="Author">
    <Exec>
      <Command>powershell.exe</Command>
      <Arguments>-NoProfile -WindowStyle Hidden -File C:\ProgramData\PortalSync\sync.ps1</Arguments>
    </Exec>
  </Actions>
</Task>
EOF
# Write events.csv: the exported event log lines (time, log, event ID, details)
cat > events.csv <<'EOF'
time_utc,log,id,detail
2026-11-03T11:38:52Z,Security,4688,SubjectUserName=svc-backup2 NewProcessName=C:\Windows\System32\schtasks.exe CommandLine=schtasks.exe /create /tn PortalSync /xml C:\ProgramData\PortalSync\task.xml
2026-11-03T11:38:53Z,Security,4698,SubjectUserName=svc-backup2 TaskName=\PortalSync
2026-11-03T11:40:00Z,Security,4688,SubjectUserName=PORTAL01$ NewProcessName=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ParentProcessName=C:\Windows\System32\svchost.exe
2026-11-03T11:40:03Z,System,7045,ServiceName=PortalUpdater ImagePath=C:\ProgramData\PortalSync\updater.exe StartType=auto start AccountName=LocalSystem
2026-11-03T12:10:00Z,Security,4688,SubjectUserName=PORTAL01$ NewProcessName=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ParentProcessName=C:\Windows\System32\svchost.exe
EOF
# Write netstat.txt: the live-response connection list (netstat -ano)
cat > netstat.txt <<'EOF'
# Made-up training artifact: netstat -ano on portal01, run by jdoe 2026-11-04T13:20:41Z
  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:443            0.0.0.0:0              LISTENING       4
  TCP    10.20.40.15:443        10.20.30.43:52011      ESTABLISHED     4
  TCP    10.20.40.15:51544      203.0.113.77:443       SYN_SENT        4412
EOF
# Write tasklist.txt: the live-response process list (tasklist /svc)
cat > tasklist.txt <<'EOF'
# Made-up training artifact: tasklist /svc on portal01, run by jdoe 2026-11-04T13:20:44Z
Image Name                     PID Services
========================= ======== ============================================
System                           4 N/A
w3wp.exe                      3120 N/A
updater.exe                   4412 PortalUpdater
EOF
# Go back to the lab folder
cd ~/m17lab/win
# Write portal01.py: reads the task file, events and snapshot, checks the task's claimed date against event 4698, and prints one UTC timeline
cat > portal01.py <<'EOF'
#!/usr/bin/env python3
"""Teaching tool for Lesson 17.4: reads a scheduled task's XML file, the exported
event lines and a live-response connection snapshot from one host, checks the task's
claimed registration date against event 4698, and prints one UTC timeline."""
import csv, re, sys, xml.etree.ElementTree as ET
from datetime import datetime

folder = sys.argv[1]
ns = {'t': 'http://schemas.microsoft.com/windows/2004/02/mit/task'}
task = ET.parse(folder + '/PortalSync.xml').getroot()
get = lambda path: task.findtext(path, default='', namespaces=ns)
claimed = get('t:RegistrationInfo/t:Date')
print('Task %s (from the task file)' % get('t:RegistrationInfo/t:URI'))
print('  claims: registered %s by %s, "%s"' % (claimed, get('t:RegistrationInfo/t:Author'),
                                             get('t:RegistrationInfo/t:Description')))
print('  runs as %s, run level %s, hidden %s' % (get('t:Principals/t:Principal/t:UserId'),
      get('t:Principals/t:Principal/t:RunLevel'), get('t:Settings/t:Hidden')))
print('  every %s from %s' % (get('t:Triggers/t:TimeTrigger/t:Repetition/t:Interval'),
                             get('t:Triggers/t:TimeTrigger/t:StartBoundary')))
print('  action: %s %s' % (get('t:Actions/t:Exec/t:Command'), get('t:Actions/t:Exec/t:Arguments')))

events = list(csv.DictReader(open(folder + '/events.csv')))
created = [e for e in events if e['id'] == '4698' and 'TaskName=\\PortalSync' in e['detail']]
if created:
    real = datetime.strptime(created[0]['time_utc'], '%Y-%m-%dT%H:%M:%SZ')
    days = (real - datetime.strptime(claimed, '%Y-%m-%dT%H:%M:%S')).days
    print('  CHECK: event 4698 says it was created %s (%s); the file\'s date is %d days earlier'
          % (created[0]['time_utc'], created[0]['detail'].split()[0], days))
else:
    print('  CHECK: no event 4698 for this task; the registration date cannot be tested')

timeline = [(e['time_utc'], '%s %s  %s' % (e['log'], e['id'], e['detail'])) for e in events]
services = {}
for line in open(folder + '/tasklist.txt'):
    m = re.match(r'(\S+)\s+(\d+)\s+(\S+)$', line.strip())
    if m:
        services[m.group(2)] = '%s (%s)' % (m.group(1), m.group(3))
when = re.search(r'run by \S+ (\S+)', open(folder + '/netstat.txt').read()).group(1)
for line in open(folder + '/netstat.txt'):
    f = line.split()
    if f and f[0] == 'TCP' and not f[2].startswith(('0.0.0.0', '10.')):
        timeline.append((when, 'netstat  %s -> %s %s, PID %s = %s'
                         % (f[1], f[2], f[3], f[4], services.get(f[4], 'unknown'))))
print('\nTimeline (UTC):')
for t, text in sorted(timeline):
    print(' ', t, text)
EOF
# Build portal01's timeline from its folder
python3 portal01.py portal01
```

```text
Task \PortalSync (from the task file)
  claims: registered 2024-06-11T09:00:00 by NORTHSTAR\svc-web, "Synchronizes portal thumbnails"
  runs as S-1-5-18, run level HighestAvailable, hidden true
  every PT30M from 2026-11-03T11:40:00Z
  action: powershell.exe -NoProfile -WindowStyle Hidden -File C:\ProgramData\PortalSync\sync.ps1
  CHECK: event 4698 says it was created 2026-11-03T11:38:53Z (SubjectUserName=svc-backup2); the file's date is 875 days earlier

Timeline (UTC):
  2026-11-03T11:38:52Z Security 4688  SubjectUserName=svc-backup2 NewProcessName=C:\Windows\System32\schtasks.exe CommandLine=schtasks.exe /create /tn PortalSync /xml C:\ProgramData\PortalSync\task.xml
  2026-11-03T11:38:53Z Security 4698  SubjectUserName=svc-backup2 TaskName=\PortalSync
  2026-11-03T11:40:00Z Security 4688  SubjectUserName=PORTAL01$ NewProcessName=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ParentProcessName=C:\Windows\System32\svchost.exe
  2026-11-03T11:40:03Z System 7045  ServiceName=PortalUpdater ImagePath=C:\ProgramData\PortalSync\updater.exe StartType=auto start AccountName=LocalSystem
  2026-11-03T12:10:00Z Security 4688  SubjectUserName=PORTAL01$ NewProcessName=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ParentProcessName=C:\Windows\System32\svchost.exe
  2026-11-04T13:20:41Z netstat  10.20.40.15:51544 -> 203.0.113.77:443 SYN_SENT, PID 4412 = updater.exe (PortalUpdater)
```

How the tool works, briefly: it reads the XML with Python's `xml.etree.ElementTree`, naming each element with the task schema's namespace (the `t:` prefix), reads the CSV with `csv.DictReader` so each line becomes a dictionary keyed by the header row, and matches each `tasklist` line with a regular expression to map a PID to its image name and service.

Two shortcuts to know before you trust it.

- It adds only connections whose foreign address doesn't start with `0.0.0.0` or `10.`, which hides the inbound web connection from 10.20.30.43 here and, on a real case, would hide movement between internal hosts, so read `netstat.txt` itself too.
- And the CSV is a stand-in: real Windows logs are binary `.evtx` files, read with Event Viewer, `Get-WinEvent` or a parser such as EvtxECmd.

In the snapshot, `netstat -a` lists all connections and listening ports, `-n` shows numbers instead of names and `-o` adds the owning process ID. PID 4 is the System process; it owns port 443 because Windows' kernel-mode HTTP driver, HTTP.sys, accepts web connections on IIS's behalf. In the task file, `PT30M` is an ISO 8601 duration: a period of 30 minutes.

Start with the task. It claims to have been registered on June 11, 2024, by `NORTHSTAR\svc-web`, to synchronize thumbnails. Event 4698 says it was created at 11:38:53 UTC on November 3, 2026, by `svc-backup2`, the administrator account [Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5) identified as the attacker's. The date and author in the file are false; the event, which Windows wrote itself, is the record to trust. The rest of the definition matters too: it runs as `S-1-5-18` (the LocalSystem account, Windows' most privileged built-in identity), with the highest available run level, every 30 minutes, hidden from the Task Scheduler window, starting a hidden PowerShell window running a script in `C:\ProgramData`.

Then the timeline:

- 11:38:52, a process event records `schtasks.exe /create /tn PortalSync /xml ...` run by `svc-backup2`. The task was imported from a prepared XML file, which explains where the 2024 date came from: it was in the file.
- 11:38:53, event 4698: the task was created.
- 11:40:00 and 12:10:00, PowerShell started by `svchost.exe`, the process that hosts the Task Scheduler service, as `PORTAL01$`, the computer's own account (how LocalSystem appears in these events), exactly on the task's 30-minute schedule. That's evidence of execution: the task really ran. This export kept only the fields shown. Command-line logging was on (the 11:38:52 event carries one), so the real 4688 events for these runs would also carry PowerShell's command line, naming `sync.ps1` and tying each run to PortalSync directly. Ask for the full events, and for a copy of `sync.ps1`.
- 11:40:03, event 7045: the service `PortalUpdater` was installed, running `updater.exe` from the same folder as LocalSystem.
- November 4, 13:20:41, Joe's snapshot: process 4412 was trying to connect to `203.0.113.77` on port 443, and `tasklist /svc` says process 4412 is `updater.exe`, hosting the `PortalUpdater` service.

The connection state is `SYN_SENT` (the connection states from [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4)): portal01 had sent the first packet of a TCP connection (the SYN) and was still waiting for a reply; a refusal (a reset) would have ended the attempt, not left it in this state. That's consistent with portal01's outbound traffic being blocked by the time of collection, under [Containment decisions](../16_Incident_response/16-03_containment.md) (Lesson 16.3)'s containment, or with the outside server simply not answering. `netstat` can't tell you which. What it does show is that the service was still trying to reach the attacker's address a day later, so it was a live foothold, not a leftover.

Careful wording keeps this defensible. "The PortalSync task was created at 11:38:53 UTC by svc-backup2 (event 4698), with a falsified 2024 registration date" is an observation. "svc-backup2 was used by the attacker" rests on [Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5)'s findings. "updater.exe beaconed to the attacker" overstates one snapshot: it shows one attempted connection at one moment. The network evidence that could show more is [Network forensics](17-06_network-forensics.md) (Lesson 17.6)'s subject.

### Check your understanding

4. The task file says it was registered in June 2024. What makes event 4698's time more trustworthy, and what would you have if 4698 auditing had been off?
5. Which line in the timeline is evidence of execution for `PortalSync`, and why isn't the task file itself enough?
6. A colleague's report says "updater.exe was connected to the attacker's server on November 4." Explain what's wrong with the sentence and give them a better one.

## Common mistakes

**Treating presence as execution.** Shimcache and most Amcache entries show a file was there. Use Prefetch, process events or other evidence of execution before writing "ran".

**Believing descriptive fields.** Task descriptions, authors and registration dates, file version details and service display names are written by whoever created them. Test them against records the system wrote itself.

**Reading a tool's report aloud.** Parsers make mistakes and artifacts change between Windows versions. When a number matters, check it against the raw rows, and if two tools disagree, find out why before you testify to either. A triage tool's "0 detections" means only that its loaded rules matched nothing through its field mappings, not that the host is clean.

**Opening evidence databases read-write.** SQLite and registry tools can write to the files they open. Work on hashed copies, open them read-only, and copy companion files (`-journal`, `-wal`, `.LOG1`, `.LOG2`) with them.

**Expecting events that were never logged.** Process command lines, 4698 and many other events depend on audit settings. Record which settings were in force before concluding that something didn't happen.

## Try it

This exercise takes about 80 minutes. Every part works in `~/m17lab/win` and uses files the worked examples made: `History`, `history.sha256`, `portal01.py` and the `portal01` folder. If any is missing, or you aren't sure it's unchanged, rerun the worked examples' three blocks in order; they rebuild everything (your `History` hash will be new, which is fine). Parts that change anything work on a labeled copy, so the originals stay as the worked examples left them. Part 6 asks two questions of the event export in KQL and SPL, in the Kusto emulator and Splunk Free containers from [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4). Part 7 runs Hayabusa and Chainsaw over portal01's event logs as EVTX files from the course's lab kit.

**Part 1: Convert a browser time by hand**

Purpose: check a tool's time conversion yourself, as you would before quoting a time in a report.

Do: the first command converts one stored `visit_time` with SQLite's own `datetime()` function. It divides by 1,000,000 to get seconds, subtracts 11,644,473,600 to move the starting point from 1601 to 1970, and `'unixepoch'` tells SQLite the result is Unix seconds. `':memory:'` opens a throwaway database in memory, so nothing on disk is touched. The second command opens `History` read-only and asks which visit has that stored value; it prints the visit's `id` and the `url` number it points to.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/win
# Convert one stored visit_time with SQLite's datetime(): microseconds to seconds, minus 11,644,473,600 to move from 1601 to 1970 (':memory:' touches no file)
python3 -c "import sqlite3; print(sqlite3.connect(':memory:').execute(\"SELECT datetime(13438169031208000 / 1000000 - 11644473600, 'unixepoch')\").fetchone()[0])"
# Open History read-only (mode=ro) and show which visit has that stored time (its id and url number)
python3 -c "import sqlite3; print(sqlite3.connect('file:History?mode=ro', uri=True).execute('SELECT id, url FROM visits WHERE visit_time = 13438169031208000').fetchall())"
```

```text
2026-11-03 08:43:51
[(3, 2)]
```

Expected: a date and time to the whole second, then a list holding one pair of numbers. Match the pair against the reader's output in the worked example. Which visit is this, which page is it, and what precision did the conversion lose?

If it differs: an empty list `[]` means no visit has that exact value, so your `History` wasn't made by this lesson's builder; rerun the worked example. `unable to open database file` means you aren't in `~/m17lab/win` or `History` is missing.

**Part 2: See how little it takes to change an evidence database**

Purpose: see for yourself why evidence databases are opened read-only, and only as copies.

Do: make a labeled copy, `History-copy`, with `cp -p` (which keeps the file's times). The Python line opens the copy read-write and runs one `PRAGMA`, SQLite's command for reading or changing a database setting rather than its data; `journal_mode=WAL` switches the copy to write-ahead logging. Then compare hashes, and look at two bytes of each header with `xxd -s 18 -l 2` (start at offset 18, show 2 bytes). SQLite's file format documentation says bytes 18 and 19 hold 1 for the usual rollback journal and 2 for WAL. To start again, rerun the block: `cp -p` overwrites the copy.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/win
# Make a labeled copy, keeping the file's times (-p)
cp -p History History-copy
# Open the copy read-write and switch it to write-ahead logging (PRAGMA journal_mode=WAL)
python3 -c "import sqlite3; sqlite3.connect('History-copy').execute('PRAGMA journal_mode=WAL')"
# Hash both
sha256sum History History-copy
# Show 2 bytes at offset 18 of the original header (1 = rollback journal, 2 = WAL)
xxd -s 18 -l 2 History
# The same 2 bytes of the copy
xxd -s 18 -l 2 History-copy
# Confirm the original is unchanged
sha256sum -c history.sha256
```

```text
9477004a678f0c513951f412609c409c1bb8a4e01cca94cc360a6629cdf1070d  History
4313d59851ef333952fe340330a12e0a70eb2afcb675af66c63f373ef8bf4426  History-copy
00000012: 0101                                     ..
00000012: 0202                                     ..
History: OK
```

Expected: two different hashes, header bytes `0101` in `History` and `0202` in `History-copy`, and `History: OK`, because the original was never opened read-write. Did the copy's hash change? The command only changed a setting; what does that tell you about opening evidence databases?

If it differs: if the two hashes match, check that the Python line printed no error. If `xxd` isn't installed (it comes with Vim on Ubuntu), skip those two lines; the hashes make the same point. If the last line says `History: FAILED`, the original was changed: rebuild it with the worked example, which records a fresh hash.

**Part 3: Lose a witness: 4698 auditing off**

Purpose: see what the date check can and can't do when the best record is missing, as on a host where "Audit Other Object Access Events" was never turned on.

Do: build `portal01-noaudit`, a labeled copy of the portal01 evidence in which `events.csv` has no 4698 line. `grep -v ',4698,'` prints only the lines that do NOT contain `,4698,`, and `>` writes them to the copy, replacing whatever was there, so the block is safe to rerun. `wc -l` counts the lines in both versions so you can confirm exactly one went. Then run the tool on the copy and read its whole output.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/win
# Make a folder for a labeled copy of the evidence
mkdir -p portal01-noaudit
# Copy three files unchanged
cp -p portal01/PortalSync.xml portal01/netstat.txt portal01/tasklist.txt portal01-noaudit/
# Copy the events without the 4698 line (-v prints lines that do NOT match)
grep -v ',4698,' portal01/events.csv > portal01-noaudit/events.csv
# Count lines in both, to confirm exactly one went
wc -l portal01/events.csv portal01-noaudit/events.csv
# Run the tool on the copy
python3 portal01.py portal01-noaudit
```

```text
   6 portal01/events.csv
   5 portal01-noaudit/events.csv
  11 total
Task \PortalSync (from the task file)
  claims: registered 2024-06-11T09:00:00 by NORTHSTAR\svc-web, "Synchronizes portal thumbnails"
  runs as S-1-5-18, run level HighestAvailable, hidden true
  every PT30M from 2026-11-03T11:40:00Z
  action: powershell.exe -NoProfile -WindowStyle Hidden -File C:\ProgramData\PortalSync\sync.ps1
  CHECK: no event 4698 for this task; the registration date cannot be tested

Timeline (UTC):
  2026-11-03T11:38:52Z Security 4688  SubjectUserName=svc-backup2 NewProcessName=C:\Windows\System32\schtasks.exe CommandLine=schtasks.exe /create /tn PortalSync /xml C:\ProgramData\PortalSync\task.xml
  2026-11-03T11:40:00Z Security 4688  SubjectUserName=PORTAL01$ NewProcessName=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ParentProcessName=C:\Windows\System32\svchost.exe
  2026-11-03T11:40:03Z System 7045  ServiceName=PortalUpdater ImagePath=C:\ProgramData\PortalSync\updater.exe StartType=auto start AccountName=LocalSystem
  2026-11-03T12:10:00Z Security 4688  SubjectUserName=PORTAL01$ NewProcessName=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ParentProcessName=C:\Windows\System32\svchost.exe
  2026-11-04T13:20:41Z netstat  10.20.40.15:51544 -> 203.0.113.77:443 SYN_SENT, PID 4412 = updater.exe (PortalUpdater)
```

Expected: 6 lines in the original `events.csv` and 5 in the copy; the tool's `CHECK:` line now says there's no event 4698; the timeline has four events and the netstat line. What does the tool say now? Which lines in the timeline still contradict the 2024 date?

If it differs: if both files have 6 lines, the `grep` pattern didn't match; check both commas in `',4698,'`. If the tool can't find a file, rerun the block from the top.

**Part 4: A snapshot taken too late**

Purpose: see why `netstat -ano` and `tasklist /svc` are collected together, seconds apart, and why a tool's filter needs watching.

Do: build `portal01-late`, a labeled copy in which `tasklist.txt` lacks the `updater.exe` line, as if `tasklist` had been run after that process exited. `grep -v '^updater.exe'` drops lines that start (`^`) with `updater.exe`. `tail -n 1` keeps only the tool's last line, the netstat entry. The last command shows the established connections in the raw snapshot, including any the tool left out. Rerunning the block is safe.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/win
# Make a folder for another labeled copy
mkdir -p portal01-late
# Copy three files unchanged
cp -p portal01/PortalSync.xml portal01/events.csv portal01/netstat.txt portal01-late/
# Copy the process list without updater.exe's line
grep -v '^updater.exe' portal01/tasklist.txt > portal01-late/tasklist.txt
# Run the tool on the copy and keep only its last line (tail -n 1)
python3 portal01.py portal01-late | tail -n 1
# Show the connections that were established in the snapshot
grep ESTABLISHED portal01/netstat.txt
```

```text
  2026-11-04T13:20:41Z netstat  10.20.40.15:51544 -> 203.0.113.77:443 SYN_SENT, PID 4412 = unknown
  TCP    10.20.40.15:443        10.20.30.43:52011      ESTABLISHED     4
```

Expected: the netstat line now ends `PID 4412 = unknown`, and the `grep` shows an inbound connection from 10.20.30.43 to port 443, owned by PID 4, that never appeared in the tool's timeline. With only the late `tasklist`, what can you say about PID 4412, and why can't you just look the PID up later?

If it differs: if the line still ends `updater.exe (PortalUpdater)`, the `grep -v` didn't remove the line; compare with `cat portal01-late/tasklist.txt`.

**Part 5: Write the finding**

Purpose: practice the examiner's writing: turn records into a finding a reviewer can check, with observation kept apart from inference.

Do: the block writes a template and, the first time only, copies it to `finding-portal01.txt` (`[ -e FILE ] ||` copies only if the file doesn't exist yet, so rerunning never wipes your draft). Fill in `finding-portal01.txt` with any text editor, for example `nano finding-portal01.txt`, for one subject: `updater.exe` on portal01. Use only this lesson's records (the 7045 event, the netstat and tasklist snapshot) and what the Prefetch and Amcache bullets say. Give every observation its source and UTC time, rate your confidence and say why, and name the evidence you'd request next.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/win
# Write a blank finding template: observation, inference, confidence
cat > finding-portal01-template.txt <<'EOF'
Finding: updater.exe on portal01
Observation (record, source, UTC time):
Inference (what the observations support):
Confidence (high, medium or low, and why):
Next evidence to request:
EOF
# Copy the template to finding-portal01.txt only if that file does not exist yet (your notes are never overwritten)
[ -e finding-portal01.txt ] || cp finding-portal01-template.txt finding-portal01.txt
# Show your finding file
cat finding-portal01.txt
```

```text
Finding: updater.exe on portal01
Observation (record, source, UTC time):
Inference (what the observations support):
Confidence (high, medium or low, and why):
Next evidence to request:
```

Expected: the five template lines the first time; on later runs, your own text, untouched. Then compare your draft with the model answer under "Check your answers". Did any inference slip into an observation line?

If it differs: to start your draft again, run `cp finding-portal01-template.txt finding-portal01.txt`, which overwrites it.

**Part 6: Ask the event export the same questions in KQL and SPL**

Purpose: test the task's claims with searches instead of a script, the way you'd do it in a SIEM that holds portal01's logs, in Kusto Query Language (KQL) and Splunk's Search Processing Language (SPL). Question 1 finds every event that mentions PortalSync and the account behind each. Question 2 measures the gap between the PowerShell runs and compares it with the task's trigger. Then you check one value the helper prints against the stored data, the same habit the CacheBack case at the top of this lesson is about.

Do: this part reuses the Kusto emulator and Splunk Free containers and the `kql.sh` and `spl.sh` helpers from [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4) Try it Part 9. If you haven't done that part, do its steps 1 and 2 first (the PC & lab setup pages "Kusto emulator" and "Splunk Free" give the downloads and licenses). Then:

1. Copy the event export where both engines can read it, and start the engines. `podman start` prints the name of each container it starts; one that's already running is left alone, and the command prints nothing for it.

**Linux**

```bash
# Copy portal01's event export where both engines can read it
mkdir -p ~/siemlab/data/m17 && cp ~/m17lab/win/portal01/events.csv ~/siemlab/data/m17/
# Start both engines again (nothing changes for one that's already running)
podman start kusto splunk
```

2. Load the export into the emulator: one table, `Events`, with a type for each of the CSV's four columns. Run the block once: loading a file twice loads its rows twice.

**Linux**

```bash
# Wait until the emulator answers
until curl -s -o /dev/null http://127.0.0.1:8080/v1/rest/mgmt; do sleep 5; done
# Make an in-memory database for this lesson
echo '.create database M17 volatile ifnotexists' | ~/siemlab/kql.sh NetDefaultDB
# Make the Events table: the CSV's four columns, each with its type
echo ".create-merge tables Events (time_utc: datetime, log: string, id: int, detail: string)" | ~/siemlab/kql.sh M17
# Load events.csv, skipping its header line
echo '.ingest into table Events (@"/kustodata/lab/m17/events.csv") with (format="csv", ignoreFirstRecord=true)' | ~/siemlab/kql.sh M17
```

3. Index the same file in Splunk, once for the same reason.

**Linux**

```bash
# Wait until Splunk Web answers and the image's first-start setup has finished
until curl -s -o /dev/null http://127.0.0.1:8000 && podman logs splunk 2>&1 | grep -q 'Ansible playbook complete'; do sleep 10; done
# Index events.csv; the csv source type reads the header line as field names
podman exec -u splunk splunk /opt/splunk/bin/splunk add oneshot /lab/m17/events.csv -index main -sourcetype csv
```

4. Question 1: which events mention PortalSync, and which account is behind each? The account is buried in the `detail` text, so each language pulls it out with a regular expression: `extract` in KQL, `rex` in SPL. `\S+` means one or more characters that aren't spaces.

**Linux**

```bash
# Question 1 in KQL: every PortalSync event, with the account pulled out of the detail text
~/siemlab/kql.sh M17 <<'EOF'
Events
| where detail has "PortalSync"
| extend user = extract(@"SubjectUserName=(\S+)", 1, detail)
| project time_utc, id, user, detail
EOF
# Question 1 in SPL: the same events, with rex pulling out the same account
~/siemlab/spl.sh <<'EOF'
index=main source="/lab/m17/events.csv" "PortalSync"
| rex field=detail "SubjectUserName=(?<user>\S+)"
| sort _time
| table time_utc, id, user, detail
EOF
```

5. Question 2: how far apart were the scheduled PowerShell runs? Both languages compare each row with the one before it, so the rows must be in time order first. In KQL, `prev(time_utc)` reads the previous row's time and the subtraction gives a timespan; in SPL, `delta` subtracts the previous event's `_time` and gives seconds.

**Linux**

```bash
# Question 2 in KQL: the PowerShell process events in order, each with the gap since the one before
~/siemlab/kql.sh M17 <<'EOF'
Events
| where id == 4688 and detail has "powershell.exe"
| sort by time_utc asc
| extend gap = time_utc - prev(time_utc)
| project time_utc, gap
EOF
# Question 2 in SPL: the same events, with delta giving the gap in seconds
~/siemlab/spl.sh <<'EOF'
index=main source="/lab/m17/events.csv" id=4688 "powershell.exe"
| sort _time
| delta _time AS gap
| table time_utc, gap
EOF
```

6. Look again at Question 1's KQL output: the task name is printed as `\\PortalSync`, while Splunk printed `\PortalSync`. Ask the emulator how long the stored value really is, and count the characters in the line `events.csv` holds.

**Linux**

```bash
# How many characters the emulator stored for the 4698 event's detail
echo 'Events | where id == 4698 | project len = strlen(detail)' | ~/siemlab/kql.sh M17
# How many characters the same detail has in the file (printf adds no newline)
printf '%s' 'SubjectUserName=svc-backup2 TaskName=\PortalSync' | wc -c
```

Then answer: which engine's display was faithful, and what in `kql.sh` changed the text it printed? Which PortalSync event names no account at all, and what does that leave unproven? Stop both containers when you're done: `podman stop -t 30 kusto splunk`.

Expected: step 2 prints the new database, the table and one row for the file loaded. In step 4 both languages list the same three events: 4688 at 11:38:52 and 4698 at 11:38:53, both by `svc-backup2`, and 7045 at 11:40:03 with an empty `user`. In step 5 both list the runs at 11:40:00 and 12:10:00, with a gap of `00:30:00` in KQL and `1800` (seconds) in SPL; the first row has no gap, because nothing comes before it. In step 6 both commands print 48.

If it differs: `General_BadRequest` from the emulator means a typing error in the command or query; it doesn't say where, so compare it with the block character by character. If the emulator was restarted since you loaded the data, its `volatile` database is gone: rerun step 2. If every row appears twice, a load step ran twice: for the emulator, run `echo '.drop database M17' | ~/siemlab/kql.sh NetDefaultDB` and then step 2 once; for Splunk, put `| dedup _raw` after the first line of each search. If SPL's `user` column is empty on every row, the `rex` line is missing or mistyped: in the course's run, Splunk didn't split the `key=value` pairs inside a CSV field by itself. If step 3 prints `Authentication needed, run "splunk login"`, Splunk's first-start setup hadn't finished: wait a minute and run step 3 again. If `podman start` says there's no such container, do Try it Part 9 of [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4) steps 1 and 2 again.

**Part 7: Triage portal01's event logs with Hayabusa and Chainsaw**

Purpose: run two free triage tools over real Windows event log files (EVTX) and compare what their Sigma rules flag with what you found by hand. Hayabusa and Chainsaw each read EVTX files directly, run thousands of Sigma rules over them and list the events that match. The course's lab kit holds portal01's Security and System logs from the morning of November 3 as real EVTX files: the same events as `events.csv`, with every field Windows records, plus a few ordinary events around them. The course made them with the script in the kit's `generator` folder, following the event layouts Microsoft documents, so they're a teaching copy, not a capture from a real server. You'll see that a tool's silence isn't the same as an all-clear, and that the full events answer a question Part 5's finding left at medium confidence.

Do: work in WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as your ordinary user. Step 2 downloads about 59 MB from GitHub and keeps it, unpacked, in `~/m17lab/tools`, about 220 MB in all; every other step works offline. You need `jq`, installed in [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4) (`sudo apt install jq` if `jq --version` says it isn't found). The PC & lab setup pages "Hayabusa" and "Chainsaw" give each tool's license and limits.

1. Get the lab kit, [17-04-portal01-evtx.zip](../../Lab_Toolkit/Module17/17-04-portal01-evtx.zip). Reading online? Download the kit and use the path of your download below. In the course folder it's in `Lab_Toolkit`, `Module17`. Put its path into the block, which extracts the kit into `~/m17lab/win/evtx-kit` and checks the two logs against the kit's hash list. Spaces in the path are fine. If it holds an apostrophe, copy the zip to `C:\Users\Public\Documents` first. In an Ubuntu VM, also on a Mac, copy the zip into the VM and use its full Linux path, such as `/home/you/Downloads/17-04-portal01-evtx.zip`.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Find 17-04-portal01-evtx.zip in File Explorer, right-click it (in Windows 10, hold Shift while you right-click) and choose
# Copy as path. Paste it between the single quotes; the double quotes around it may stay. Example:
# KIT_WIN='"C:\Users\you\Downloads\17-04-portal01-evtx.zip"'
KIT_WIN='<full path of the zip>'
# Take the double quotes out of the path
KIT_WIN="${KIT_WIN//\"/}"
# Take away spaces and line ends before and after it
KIT_WIN="$(printf '%s' "$KIT_WIN" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
# Put the Linux path in KIT: wslpath turns a Windows path into one WSL can open; a path that starts with / stays as it is
case "$KIT_WIN" in /*) KIT="$KIT_WIN" ;; *) KIT="$(wslpath "$KIT_WIN")" ;; esac
# Make a folder for the event log kit
mkdir -p ~/m17lab/win/evtx-kit
# Extract the kit with Python's built-in zip tool
python3 -m zipfile -e "$KIT" ~/m17lab/win/evtx-kit
# Check both logs against the kit's hash list
cd ~/m17lab/win/evtx-kit && sha256sum -c portal01-evtx.sha256
# Show the Security log's first 8 bytes: the signature every EVTX file starts with
head -c 8 portal01-evtx/Security.evtx | od -c
)
```

2. Download both tools, pinned to the versions the course tested, and check each download against the SHA-256 value its release page publishes.

**Linux**

```bash
# Make a folder for the two tools and move into it
mkdir -p ~/m17lab/tools && cd ~/m17lab/tools
# Download Hayabusa 4.5.2 for 64-bit Linux (-f: fail on an HTTP error, -L: follow redirects, -O: keep the file name)
curl -fLO https://github.com/Yamato-Security/hayabusa/releases/download/v4.5.2/hayabusa-4.5.2-lin-x64-gnu.zip
# Download Chainsaw 2.18.1 with its rules, Sigma rules and mapping files
curl -fLO 'https://github.com/WithSecureOpenSource/chainsaw/releases/download/v2.18.1/chainsaw_all_platforms+rules.zip'
# Check both downloads against the SHA-256 values on their release pages
sha256sum -c <<'EOF'
2e8b61c3ec33bb28648c8449a312a8cf83883052be8994cec6e811a65f12680f  hayabusa-4.5.2-lin-x64-gnu.zip
d6626cef5f48e93f1b7f93b5e7eccdf39098c07bc1e555553f4e870bb6a4adf8  chainsaw_all_platforms+rules.zip
EOF
# Extract Hayabusa into its own folder and Chainsaw here (its ZIP holds a chainsaw folder)
python3 -m zipfile -e hayabusa-4.5.2-lin-x64-gnu.zip hayabusa && python3 -m zipfile -e 'chainsaw_all_platforms+rules.zip' .
# Python's zip tool doesn't keep the run permission: give it back to the two Linux programs
chmod +x hayabusa/hayabusa-4.5.2-lin-x64-gnu chainsaw/chainsaw_x86_64-unknown-linux-gnu
# Print each tool's version
hayabusa/hayabusa-4.5.2-lin-x64-gnu help | head -n 1; chainsaw/chainsaw_x86_64-unknown-linux-gnu --version
```

3. Run Hayabusa over both logs. Its `dfir-timeline` command writes one CSV row per rule match; a short Python script then prints them in time order.

**Linux**

```bash
# Work in Hayabusa's folder: it reads its rules from ./rules
cd ~/m17lab/tools/hayabusa
# Build a timeline from both logs: -w no setup questions, -U times in UTC, -q no banner, -N no summary, -K no colors, -C replace an old CSV, -o save as CSV; its progress messages go to a log file
./hayabusa-4.5.2-lin-x64-gnu dfir-timeline -d ~/m17lab/win/evtx-kit/portal01-evtx -w -U -q -N -K -C -o ~/m17lab/win/hayabusa-portal01.csv > ~/m17lab/win/hayabusa-run.log 2>&1
# Print one line per detection in time order: time, level, event ID, record number, rule title
python3 - ~/m17lab/win/hayabusa-portal01.csv <<'EOF'
import csv, sys
rows = sorted(csv.DictReader(open(sys.argv[1], encoding='utf-8')), key=lambda r: (r['Timestamp'], r['RuleTitle']))
for r in rows:
    print(r['Timestamp'][11:19], r['Level'].ljust(4), r['EventID'], r['RecordID'], r['RuleTitle'])
print(len(rows), 'detections')
EOF
```

4. Run Chainsaw over the same logs with SigmaHQ's main rule set, the mapping file Chainsaw ships for event logs, and Chainsaw's own rules.

**Linux**

```bash
# Work in Chainsaw's folder
cd ~/m17lab/tools/chainsaw
# Hunt with the main Sigma rule set (-s), the mapping file Chainsaw ships for event logs, and Chainsaw's own rules (-r)
./chainsaw_x86_64-unknown-linux-gnu hunt ~/m17lab/win/evtx-kit/portal01-evtx -s sigma/rules --mapping mappings/sigma-event-logs-all.yml -r rules/
```

5. Chainsaw's first hunt found nothing. Find out why. A Sigma rule names fields, and Chainsaw only knows where to find a field in an event if its mapping file lists it. The rule Hayabusa flagged as high reads `TaskContent`, the field of event 4698 that holds the task's XML. Look for it in the mapping, add it to a copy, and hunt again.

**Linux**

```bash
# Work in Chainsaw's folder
cd ~/m17lab/tools/chainsaw
# How many lines of the mapping file mention TaskContent, the 4698 field that holds the task's XML
grep -c 'TaskContent' mappings/sigma-event-logs-all.yml
# The mapping's entry for TaskName, the field next to it in event 4698
grep -n -A1 'from: TaskName$' mappings/sigma-event-logs-all.yml
# Write a copy of the mapping with a TaskContent entry added after TaskName's (sed's a command appends lines)
sed '/^        to: Event.EventData.TaskName$/a\      - from: TaskContent\n        to: Event.EventData.TaskContent' mappings/sigma-event-logs-all.yml > ~/m17lab/win/mapping-taskcontent.yml
# Show the only difference between the two files
diff mappings/sigma-event-logs-all.yml ~/m17lab/win/mapping-taskcontent.yml
# Hunt again with the copy; -q hides the banner, --jsonl prints one JSON line per detection, jq picks three fields
./chainsaw_x86_64-unknown-linux-gnu hunt ~/m17lab/win/evtx-kit/portal01-evtx -s sigma/rules --mapping ~/m17lab/win/mapping-taskcontent.yml -r rules/ -q --jsonl | jq -r '[.timestamp, .level, .name] | @tsv'
```

6. Now read the full events, which `events.csv` cut down to one line each. Chainsaw's `search` command finds events by text or by field. Event 4688 records the logon session of the account that started the process (`SubjectLogonId`); for the `schtasks` command it's `0x7c3a91`.

**Linux**

```bash
# Work in Chainsaw's folder
cd ~/m17lab/tools/chainsaw
# Every event that contains the text 0x7c3a91, the logon session behind the schtasks command: time, event ID, record, process, parent
./chainsaw_x86_64-unknown-linux-gnu search -q --jsonl 0x7c3a91 ~/m17lab/win/evtx-kit/portal01-evtx | jq -r '[.Event.System.TimeCreated_attributes.SystemTime, .Event.System.EventID, .Event.System.EventRecordID, .Event.EventData.NewProcessName // .Event.EventData.TaskName, .Event.EventData.ParentProcessName // "-"] | map(tostring) | join("\t")'
# The account that event 4698 says created the task: its SID and name
./chainsaw_x86_64-unknown-linux-gnu search -q --jsonl -t 'Event.System.EventID: =4698' ~/m17lab/win/evtx-kit/portal01-evtx | jq -r '.Event.EventData | [.SubjectUserSid, .SubjectUserName] | map(tostring) | join("\t")'
# The service install event: the SID in its System section's Security element, and the service name
./chainsaw_x86_64-unknown-linux-gnu search -q --jsonl -t 'Event.System.EventID: =7045' ~/m17lab/win/evtx-kit/portal01-evtx | jq -r '[.Event.System.Security_attributes.UserID, .Event.EventData.ServiceName] | map(tostring) | join("\t")'
```

Then answer: which events did Hayabusa flag, and at what levels? What did Chainsaw's first hunt prove about portal01, and what did step 5 show about why it found nothing? Which of the lesson's own findings did neither tool flag? And what do the full events in step 6 add to Part 5's finding about who installed PortalUpdater?

Expected: step 1 prints `OK` for both logs and the signature `E l f F i l e \0`. Step 2 prints `OK` for both downloads, then `Hayabusa v4.5.2 - December Release` and `chainsaw 2.18.1`. Step 3 prints 15 detections: one `high`, `Suspicious Scheduled Task Creation`, on the 4698 event at 11:38:53; six `low` ones on the `schtasks` process at 11:38:52 and the two PowerShell runs at 11:40:00 and 12:10:00; and eight `info` lines that simply name an event type, such as `Proc Exec`, `Task Created` and `Svc Installed` for the 7045 event at 11:40:03. Step 4 prints a banner, `Loaded 3147 detection rules (149 not loaded)` and `0 Detections found on 0 documents`. In step 5 `grep -c` prints `0`, `diff` shows the two added lines, and the second hunt prints one detection: `high` `Suspicious Scheduled Task Creation` at 11:38:53. Step 6 prints the `schtasks.exe` process (record 48213, parent `cmd.exe`) and the 4698 event for `\PortalSync`, then the same SID, ending `-1004`, twice: once with `svc-backup2` and once with `PortalUpdater`.

If it differs: if `sha256sum -c` says `FAILED` for a download, delete that file and run step 2 again; never run a tool whose hash doesn't match. If step 1 stops with `No such file or directory`, the path is wrong: copy it again and rerun step 1. If `wslpath` says `Invalid argument`, the block got no full path: put yours between the single quotes and run it again. `Permission denied` when a tool starts means the `chmod` line didn't run. If step 3 prints nothing and `hayabusa-portal01.csv` is missing, read `~/m17lab/win/hayabusa-run.log`: Hayabusa refuses to replace an existing CSV without `-C`, and it must run from its own folder to find its rules. Chainsaw prints `[!]` and some color codes around the "not loaded" count; that's normal, and the 149 rules are ones its Sigma support can't run. If step 5's second hunt prints nothing, the `sed` line was mistyped: `diff` must show exactly the two `TaskContent` lines. Newer releases of either tool ship different rules, so their counts and titles may differ from these: use the pinned versions to match the course's outputs.

## Summary

- Forensic artifacts are traces systems keep for their own purposes; each records only what its designers needed and changes between versions.
- Registry hives are files you can read from an image; keys carry last write times, values don't.
- Prefetch is evidence of execution when enabled; Shimcache and most Amcache entries only show a file was present.
- Chromium browsers keep history in an SQLite database with times in microseconds since 1601 UTC. Read it from a hashed copy, read-only, and check summary counts against the rows.
- Scheduled task definitions describe what runs, as whom and when, but their author, description and date are claims; events such as 4698, 4688 and 7045 record what Windows saw, if auditing was on.
- Live snapshots like `netstat -ano` and `tasklist /svc` tie connections to processes and services, but only at the moment they were taken.
- The same checks run as SIEM searches in KQL and SPL, and a helper's display can still mislead: verify a surprising value against the stored data, as with the CacheBack count.
- Sigma triage tools such as Hayabusa and Chainsaw read EVTX files directly and flag known patterns fast, but they can't judge claims like a task's date, and "0 detections" can mean a rule couldn't see the field it needs.

### Key terms

- **Forensic artifact:** A trace a system or application leaves behind that records past activity, though recording evidence wasn't its purpose.
- **Registry hive:** A group of registry keys and values stored in its own file, loaded when Windows starts or a user signs in.
- **Evidence of execution:** An artifact that shows a program actually ran, as opposed to one that only shows a file was present.
- **Prefetch file:** A file Windows creates when a program runs, recording its name, run count and recent run times so later starts are faster.
- **Amcache:** A registry hive file in which Windows records metadata, including SHA-1 hashes, about executables, drivers and installed programs.
- **Shimcache:** A list in the SYSTEM hive of executables Windows checked for compatibility, with each file's path and last-modified time.
- **Browser history database:** The file in which a browser records the addresses a user visited and when.

## Check your answers

1. **Only that the file was present on portal01 at some point while the cache was being kept.** On Windows 10 and later, a Shimcache entry doesn't show execution, and it has no execution time. To show it ran, look for process creation events (4688) for `updater.exe`, and use Joe's live snapshot: `tasklist /svc` on November 4 shows `updater.exe` running as process 4412, hosting PortalUpdater. Event 7045 shows the service was installed, which isn't the same as running. A Prefetch file for `UPDATER.EXE` would help only if Prefetch was enabled, and portal01 is a server, where it's commonly off: check `EnablePrefetcher` in its SYSTEM hive before reading anything into a missing file.
2. **It shows the browser loaded `/login/verify` as a result of the `/login` page, so the visits were one sequence in ws21's browser, not separate requests from the address.** It ties the proxy's GET and POST to Maya's browser profile. It still doesn't show what was typed into the form, who was at the keyboard, or that a password was submitted; those remain inferences.
3. **Because opening an SQLite database read-write can change it,** even without anyone editing data, and the evidence copy must stay identical to its hash. A `-wal` file can hold recent changes not yet written into the main file, and a `-journal` file left by an interrupted write is needed to read the main file consistently; leaving either behind can mean missing or misreading the most recent visits. Opening a WAL database read-write can also destroy that companion file: when the last read-write connection closes, SQLite copies the WAL's changes into the main file and deletes the WAL.
4. **Event 4698 was written by Windows when the task was created; the registration date is a field the task's creator supplied.** Without 4698 you'd still have the process event at 11:38:52 showing `schtasks.exe /create /tn PortalSync`, the first scheduled run at 11:40, and the task file's own filesystem times on the disk image, which would also contradict a 2024 creation.
5. **The 4688 events at 11:40:00 and 12:10:00, PowerShell started by `svchost.exe` as the computer account, exactly on the 30-minute schedule.** The task file only says what would run. The process events show it did.
6. **It overstates the snapshot.** `SYN_SENT` means a connection was attempted and not answered, at 13:20:41 UTC. A better sentence: "At 13:20:41 UTC on November 4, process 4412 (`updater.exe`, the PortalUpdater service) was attempting a TCP connection to 203.0.113.77:443 with no reply (netstat, live response)."

**Try it answers.**

1. The first command prints `2026-11-03 08:43:51` and the second `[(3, 2)]`. **It's visit 3, which points to URL 2, the lookalike `/login` page, and the conversion dropped the milliseconds (.208)** because the integer division and SQLite's `datetime` work in whole seconds. Use the full value when two sources need ordering within a second.
2. **Yes, the copy's hash changed. Switching the journal mode rewrote bytes 18 and 19 of the database header, from 01 01 to 02 02, so the file changed even though no data did.** The original still verifies because it was never opened read-write. Any tool that opens an evidence database read-write can do the same without telling you, which is why you work on a hashed copy and open it read-only.
3. The tool prints `CHECK: no event 4698 for this task; the registration date cannot be tested`. **The tool can no longer test the date, but the timeline still contains the 11:38:52 process event for `schtasks.exe /create /tn PortalSync`,** and the scheduled PowerShell runs at 11:40 and 12:10, all on November 3, 2026, which a task registered in 2024 wouldn't explain. The tool doesn't flag any of them: spotting them is your job. Missing auditing removes one witness, not all of them.
4. **Only that some process with PID 4412 was attempting a connection to 203.0.113.77:443 at 13:20:41 UTC; which program it was is now unknown.** A PID identifies a process only while it runs. Once it exits, Windows can give the same number to a new process, so a `tasklist` taken later can show a different program under 4412, or none. That's why Joe ran `tasklist /svc` three seconds after `netstat -ano`. The `grep` also shows the inbound connection from 10.20.30.43 to port 443 on PID 4, which the tool's filter dropped. Here it's the portal's ordinary web traffic, but on another case an internal connection could be the one that matters.
5. **A strong finding keeps records and conclusions apart.**

    One model:

    - *Observation:* System log event 7045 at 2026-11-03 11:40:03 UTC records service PortalUpdater installed with image path `C:\ProgramData\PortalSync\updater.exe`, start type auto start, account LocalSystem. Live response by Joe on 2026-11-04: `netstat -ano` at 13:20:41 UTC shows PID 4412 in `SYN_SENT` from 10.20.40.15:51544 to 203.0.113.77:443, and `tasklist /svc` at 13:20:44 UTC shows PID 4412 is `updater.exe` hosting PortalUpdater.
    - *Inference:* `updater.exe` was running as the PortalUpdater service on November 4 and trying to reach 203.0.113.77 without an answer; it was installed three seconds after the first PortalSync run, from the same folder, as part of the same intrusion.
    - *Confidence:* high that it was running and attempting that connection at that moment (two live commands three seconds apart); medium that the same intruder installed it (timing and the shared folder; this export doesn't name who installed it).
    - *Next evidence:* 4688 events for `updater.exe` from 11:40:03 UTC on November 3, with command lines; a copy of `updater.exe` from the image with its full SHA-256 (Amcache's SHA-1 covers only the first 30 MiB); the PortalUpdater entry under the SYSTEM hive's `Services` key; `EnablePrefetcher` from the same hive, since Prefetch is commonly off on servers; and firewall and proxy records for 203.0.113.77.

    A weak draft writes "updater.exe beaconed to the attacker" or puts "malicious" on an observation line.
6. In the real run both languages listed the same three events: 4688 at 11:38:52 (`schtasks.exe /create /tn PortalSync`) and 4698 at 11:38:53, both by `svc-backup2`, and 7045 at 11:40:03 with no account, and both measured the PowerShell runs 30 minutes apart (`00:30:00` in KQL, `1800` seconds in SPL), which is the task's `PT30M` trigger.

    **Splunk's display was faithful; `kql.sh` doubled the backslash.** The emulator stored 48 characters, the same as the file's line, so the value holds one backslash. `kql.sh` prints rows through jq's `@tsv` filter, and the jq manual says `@tsv` writes a backslash as the escape sequence `\\`. The engine had it right and the helper's display changed it, the same kind of error as the CacheBack count: check a surprising value against the stored data before you report it.

    **The 7045 event names no account**, because this export's service-install line carries only the service's name, image path, start type and run-as account. It shows PortalUpdater was installed from the PortalSync folder three seconds after the first run, but not who installed it, which is why the Part 5 model finding gives that inference only medium confidence.
7. In the course's run Hayabusa listed 15 detections. **Its one `high` was `Suspicious Scheduled Task Creation` on the 4698 event,** because that Sigma rule fires when a task's XML holds both a suspicious path and a suspicious command, and PortalSync's action runs `powershell.exe` on a script in `C:\ProgramData\`. The six `low` ones, `Possible LOLBIN`, `Scheduled Task Creation Via Schtasks.EXE` and `Non Interactive PowerShell Process Spawned`, also fire on ordinary administration, and the eight `info` lines only name the event type.

    **Chainsaw's `0 Detections` proved nothing about portal01, only that none of its loaded rules matched through its mapping.** Step 5 showed why for the 4698 rule: the mapping file has no `TaskContent` entry, so the rule couldn't see the task's XML, and with that one entry added the same rule fired. The same file has no `NewProcessName` entry either: SigmaHQ's process rules name the field `Image`, which the mapping sends to `Event.EventData.Image`, Sysmon's name for it, while event 4688 calls it `NewProcessName`; Hayabusa ships a converted copy of the `schtasks` rule that reads `NewProcessName` from 4688. And `Non Interactive PowerShell` is on the mapping's own exclusions list, so Chainsaw never runs it.

    **Neither tool flagged the lesson's main finding: the 4698 event's own task XML says it was registered in June 2024 by `NORTHSTAR\svc-web`, while Windows logged its creation on November 3, 2026, by `svc-backup2`.** No rule compares a claim with a record, and neither tool knows that `svc-backup2` is the new account [Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5) found; the 7045 install three seconds after the first run, from the same folder, got only an `info` line.

    **The full events tie the chain to one account.** The `schtasks.exe` process and the 4698 event carry the same logon session, `0x7c3a91`, so the account that ran the command in a `cmd.exe` window also created the task a second later. The 7045 event's System section carries a SID in its `Security` element, the security context the Service Control Manager logged it under, which the Windows Forensic Handbook describes as the installer's context, separate from the run-as account in `AccountName`. Here it's the same SID, ending `-1004`, that event 4698 gives for `svc-backup2`.

    So the Part 5 inference "installed as part of the same intrusion" can move from medium toward high: Windows recorded the install under the same account that created PortalSync. Keep the observation exact ("event 7045's UserID is svc-backup2's SID"), and ask next for the 4624 logon event that opened session `0x7c3a91`, which this kit's Security log doesn't contain (step 6 found only two events for it), to learn when and from where `svc-backup2` signed in.

## Sources and further reading

Sources and facts checked as of November 5, 2026; Try it Part 6 and Part 7 sources checked December 18, 2026.

- Lizette Alvarez, The New York Times, "Software Designer Reports Error in Anthony Trial" (July 18, 2011), [as republished by NBC News](https://www.nbcnews.com/id/wbna43807133): sci-spot.com visited once according to NetAnalysis and 84 times according to CacheBack.
- Microsoft Learn, [Registry hives](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives) and [RegQueryInfoKeyW](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeyw): hive files in `%SystemRoot%\System32\Config`; a key's last write time.
- Forensics Wiki, [Prefetch](https://forensics.wiki/prefetch/), and Magnet Forensics, [Forensic analysis of prefetch files in Windows](https://magnetforensics.com/blog/forensic-analysis-of-prefetch-files-in-windows): location, run count, run times, and what the .pf file's own times mean.
- Cristian Souza and Kaspersky Security Services, Securelist, [analysis of the AmCache artifact](https://securelist.com/amcache-forensic-artifact/117622/) (October 1, 2025): location, SHA-1 over the first 31,457,280 bytes, and which entries indicate execution, and Blanche Lagny, ANSSI, [Analysis of the AmCache](https://cyber.gouv.fr/sites/default/files/2019/01/anssi-coriin_2019-analysis_amcache.pdf) (July 25, 2019).
- Cyber Triage, [ShimCache and AmCache forensic analysis](https://www.cybertriage.com/blog/shimcache-and-amcache-forensic-analysis-2025/) (May 2, 2025): ShimCache location and limitations.
- Forensics Wiki, [Google Chrome](https://forensics.wiki/google_chrome/) (read January 1, 2027): the `History` database, a query that joins the `urls` and `visits` tables and times in microseconds since January 1, 1601 UTC.
- Microsoft Learn, [RegistrationInfo element](https://learn.microsoft.com/en-us/windows/win32/taskschd/taskschedulerschema-registrationinfo-tasktype-element) of the Task Scheduler schema, and [4698(S): A scheduled task was created](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698): generated under Audit Other Object Access Events, with the task's XML.
- TrustedSec, [Prefetch: The Little Snitch That Tells on You](https://trustedsec.com/blog/prefetch-the-little-snitch-that-tells-on-you) (July 25, 2023), and Belkasoft, [Windows Forensics: Analyzing Prefetch Files with Belkasoft X](https://belkasoft.com/windows-prefetch-forensics): the snapshot written about ten seconds after a program starts, `EnablePrefetcher`, and Prefetch files missing on Windows servers where the feature is disabled.
- Chromium source, [history_database.cc](https://chromium.googlesource.com/chromium/src/+/main/components/history/core/browser/history_database.cc), [sql/database.h](https://chromium.googlesource.com/chromium/src/+/main/sql/database.h) and [page_transition_types.h](https://github.com/chromium/chromium/blob/main/ui/base/page_transition_types.h): WAL off by default and switched on for History by a feature setting; transition core values (0 link, 1 typed) and the external-application qualifier.
- SQLite, [Database File Format](https://www.sqlite.org/fileformat2.html): header bytes 18 and 19 are 1 for rollback journal modes and 2 for WAL. [Write-Ahead Logging](https://www.sqlite.org/wal.html): when the last connection to a database closes, it checkpoints and deletes the WAL file.
- Python documentation, [datetime: timedelta.total_seconds()](https://docs.python.org/3/library/datetime.html#datetime.timedelta.total_seconds): microsecond accuracy lost for intervals longer than about 270 years.
- Microsoft Security Blog, [Tarrask malware uses scheduled tasks for defense evasion](https://www.microsoft.com/en-us/security/blog/2022/04/12/tarrask-malware-uses-scheduled-tasks-for-defense-evasion/) (April 12, 2022): task XML files in `C:\Windows\System32\Tasks` and the matching `TaskCache` registry keys.
- Maxim Suhanov, [Windows registry file format specification](https://github.com/msuhanov/regf/blob/master/Windows%20registry%20file%20format%20specification.md): the `.LOG1` and `.LOG2` transaction log files and the data they hold.
- Obsidian Forensics, [Hindsight](https://github.com/obsidianforensics/hindsight): installed with `pip install pyhindsight`.
- Microsoft Learn, [netstat](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netstat): the `-a`, `-n` and `-o` options; and RFC 9293, [Transmission Control Protocol](https://www.rfc-editor.org/rfc/rfc9293): a reset received in SYN-SENT closes the connection.
- Microsoft Learn, [prev()](https://learn.microsoft.com/en-us/kusto/query/prev-function) (read December 18, 2026, as a text summary of the page): `prev()` returns a column's value from an earlier row of a serialized row set, by default the row before, and null when there is none. Splunk, [delta](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.2/search-commands/delta) (read December 18, 2026, as a text summary of the page): the difference between a numeric field's value in an event and in the previous one, including the time between events.
- jq, [manual for jq 1.7](https://github.com/jqlang/jq/blob/master/docs/content/manual/v1.7/manual.yml) (read December 18, 2026; `jq --version` printed jq-1.7 in the course's run): `@tsv` outputs line feed, carriage return, tab and backslash as the escape sequences `\n`, `\r`, `\t` and `\\`. Part 6 was run on December 18, 2026 in the course's test environment (Ubuntu 24.04, rootless Podman 4.9.3, Kusto emulator `kustainer-linux:latest`, Splunk 10.6.2.5 under the Free license); the outputs in the Try it answers are from that run.
- Yamato Security, [Hayabusa v4.5.2 release](https://github.com/Yamato-Security/hayabusa/releases/tag/v4.5.2) (released December 8, 2026; read December 18, 2026, as a text copy of the page) for the SHA-256 of `hayabusa-4.5.2-lin-x64-gnu.zip`, and the [README](https://github.com/Yamato-Security/hayabusa) and `LICENSE.txt` at tag v4.5.2: the program is under the Reciprocal Public License 1.5, its rules under the Detection Rule License 1.1, and `dfir-timeline --help` (run December 18, 2026) for `-d`, `-w`, `-U`, `-q`, `-N`, `-K`, `-C` and `-o` as used in Part 7. The converted rule `proc_creation_win_schtasks_creation.yml` in its `rules/sigma/builtin` folder reads `NewProcessName` from event 4688.
- WithSecure, [Chainsaw v2.18.1 release](https://github.com/WithSecureOpenSource/chainsaw/releases/tag/v2.18.1) (released November 29, 2026; read December 18, 2026, as a text copy of the page) for the SHA-256 of `chainsaw_all_platforms+rules.zip`, and the [README](https://github.com/WithSecureOpenSource/chainsaw) and `LICENCE` at tag v2.18.1 (GNU GPL 3.0; the repository moved from WithSecureLabs). In that ZIP, `mappings/sigma-event-logs-all.yml` has no `TaskContent` or `NewProcessName` entry, maps `Image` to `Event.EventData.Image` and lists `Non Interactive PowerShell` under `exclusions`; `sigma/LICENSE` is the Detection Rule License 1.1.
- SigmaHQ, `win_security_susp_scheduled_task_creation.yml` ("Suspicious Scheduled Task Creation", as shipped in both tools' rule sets, read December 18, 2026): event 4698 whose `TaskContent` contains one of a list of paths (including `C:\ProgramData\`) and one of a list of commands (including `powershell`).
- Microsoft Learn, [4688(S): A new process has been created](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688) and the 4698 page above (read December 18, 2026, as text copies of the pages): the fields of each event, including `SubjectLogonId`, `NewProcessName`, `ParentProcessName` and `TaskContent`, which the course's EVTX files follow. The files were written by the kit's `generator/make_portal01_evtx.py`, with layouts checked against real sample records from the Chainsaw and Hayabusa sample-log repositories, and parsed without errors by both tools.
- Psmths, Windows Forensic Handbook, [System/7045: Service Installed](https://github.com/Psmths/windows-forensic-artifacts/blob/main/persistence/evtx-7045-service-install.md) (read December 18, 2026): `System/Security/@UserID` gives the SID of the security context the event was generated under, the installer's context, not the run-as account in `AccountName`. Part 7 was run on December 18, 2026 in the course's test environment (Ubuntu 24.04 as an ordinary user, network off after step 2's download, Hayabusa 4.5.2 and Chainsaw 2.18.1); the outputs in the Expected text and the Try it answers are from that run.

---

Previous: [Filesystem artifacts and timelines](17-03_filesystem-artifacts.md) (Lesson 17.3)

[Module 17 overview](00_Module_overview.md)

Next: [Memory forensics](17-05_memory-forensics.md) (Lesson 17.5)

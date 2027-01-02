# Lesson 14.2: The collection pipeline

Module 14: Logging, SIEM and security operations · about 135 minutes · status: reviewed · facts checked 2026-12-19

## Why this matters

At 09:14 one morning, Northstar's domain controller records two failed sign-ins for Jordan Lee (`jlee`) from an outside address. At 09:15, Jordan's workstation starts an encoded PowerShell command that connects to an unknown server. In the central search screen, the order looks wrong: the PowerShell appears to run about eight minutes *after* the failed sign-ins, and after its own outbound connection, because the workstation's clock is seven minutes fast. At the same time, the second domain controller has sent nothing since 07:41, more than an hour and a half, and nobody has noticed, because silence doesn't raise an alert.

None of that is an attacker's trick. It's what happens when logs travel from hundreds of machines to one place without anyone designing how. The international guidance on event logging that Australia's ASD published with CISA, the NSA and others in August 2024 puts it plainly: "If the generation, collection and ingestion of event logs is delayed," the ability to identify incidents is delayed too, and "Time servers should be synchronised and validated throughout all environments."

[What to log and why](14-01_log-sources.md) (Lesson 14.1) decided what to log. This lesson builds the path those logs take to the central store, and the checks that tell you the path is working: collection, normalization into one format, correct time, no duplicates, and an alarm when a source goes quiet.

## Before you start

This lesson builds on these:

- NTP, clock offset and stratum, from [DHCP, ICMP and NTP](../05_Core_network_services/05-02_dhcp-icmp-ntp.md) (Lesson 5.2).
- Log sources, the coverage matrix and hot storage, from [What to log and why](14-01_log-sources.md) (Lesson 14.1).
- The Linux journal and log files, from [Linux logging and auditing](../03_Linux_fundamentals/03-05_linux-logging.md) (Lesson 3.5), and Windows event IDs such as 4625 (failed logon), from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5).
- JSON and `jq`, from [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3), and retries, from [Talking to APIs](../08_Scripting_automation_and_version_control/08-04_apis.md) (Lesson 8.4).
- Metrics and alert thresholds, from [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6).
- A terminal: your WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. Run the blocks in order in one terminal: the first one creates and enters `~/m14lab/log-pipeline`, and every file a later block reads comes from an earlier block. Nothing here needs `sudo`. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3, jq 1.7.1, util-linux logger 2.39.3) in November 2026.
- `python3`, `logger` (part of util-linux, already installed) and `jq`. If `jq --version` fails, install it first, as in [What to log and why](14-01_log-sources.md) (Lesson 14.1):

**Linux**
```
# Install jq
sudo apt install jq
```

## What you'll be able to do

- Describe the stages of a log pipeline and send real syslog messages to a collector.
- Normalize events from different formats into one common schema, and handle formats with missing time zones.
- Tell event time from ingestion time, measure delivery delay, and recognize clock skew and late events.
- Explain why duplicates happen and remove them with a content hash.
- Monitor source health (silent sources, low volume and parse failures), and choose what a cloud SIEM collects and which tier each table lives in.

## Collection and normalization

### The problem

Every product writes logs its own way. A Linux service writes a syslog line, a domain controller writes a Windows event with dozens of named fields, a firewall writes comma-separated values with a Unix timestamp (the number of seconds since 00:00:00 UTC on January 1, 1970), and a cloud service hands you JSON through an API. To search "everything Jordan did this morning" across all of them, they have to arrive in one place and say "user" in the same way.

### The stages of a pipeline

A log pipeline usually has four stages:

1. **Generate:** the source writes the event (the journal, the Windows event log, the application's own file).
2. **Collect and forward:** something reads the event and sends it on. A **log forwarder** is software, usually an agent on the source host, that reads local logs and sends them to a central collector, buffering them if the connection is down. Windows Event Forwarding, the Wazuh agent and Elastic Agent are examples, as are Fluent Bit and Vector. On Ubuntu 24.04, the journal (journald) keeps local events, and rsyslog 8.2312, the local syslog daemon, can forward them to a collector. Network devices that can't run an agent send directly.
3. **Parse and normalize:** a collector splits each event into fields and renames them to a common schema.
4. **Store and index:** the events land in the hot store from [What to log and why](14-01_log-sources.md) (Lesson 14.1), where they can be searched and alerted on.

The picture shows the four stages and, ahead of the rest of this lesson, the problem each stage can add and its fix.

![The four stages of a log pipeline, left to right: generate, collect and forward, parse and normalize, store and index. Under each stage, what can go wrong there in this lesson: at generate, ws07's clock runs about 422 seconds fast; at collect and forward, dc02 goes silent at 07:41 and a retried batch delivers two dc01 events twice; at parse and normalize, 37 of portal01's 38 events fail to parse after an update; at store and index, those gaps show up only if health checks watch each source. Below, the fixes: NTP, alerts on last seen and low volume, hashing the identifying fields, and counting parse failures.](assets/14-02-pipeline-faults.svg)

The oldest and most common transport is syslog. **Syslog** is the standard protocol and message format for sending event messages to a log collector; RFC 5424 (2009) defines the current format, which starts with a priority value and a version number (`1`), then a timestamp, hostname, application name, process ID and message ID, then optional structured data in square brackets, then the message itself.

The priority packs two numbers together: a *facility* (which part of the system, such as `auth` or `local4`) multiplied by 8, plus a *severity* from 0 (emergency) to 7 (debug). RFC 5424 lists them all. Facilities run from 0 to 23: `kern` is 0, `user` 1, `auth` 4, `authpriv` 10, and `local0` to `local7` are 16 to 23. Severities are 0 emergency, 1 alert, 2 critical, 3 error, 4 warning, 5 notice, 6 informational and 7 debug. To decode a priority, divide it by 8: the whole number is the facility and the remainder is the severity.

The older RFC 3164 format is still everywhere and has a serious flaw you'll see in a moment. Plain syslog over UDP port 514 is unencrypted and unacknowledged; RFC 5425 defines syslog over TLS on TCP port 6514, which is what a design should use across networks.

**Normalization** is converting events from different formats into one common schema, with the same field names, types and time zone, so they can be searched and correlated together. Real products use published schemas such as the Elastic Common Schema (ECS) or the Open Cybersecurity Schema Framework (OCSF). The ASD guidance recommends a structured format such as JSON with a consistent schema for exactly this reason.

### Worked example: sending real syslog to a collector

This teaching collector listens for UDP syslog on port 5514 of the loopback address for a few seconds and writes each message as a JSON line with the time it arrived. The `logger` command, part of every Linux system, sends one message in each format. Nothing here needs `sudo`, because port 5514 is above 1024. The `sed` at the end replaces the timestamp and your machine's host name with the words `TIMESTAMP` and `HOST`, so your output matches the one below.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m14lab/log-pipeline && cd ~/m14lab/log-pipeline
# Write collector.py: a small UDP syslog collector that saves each message as one JSON line with its arrival time
cat > collector.py <<'EOF'
#!/usr/bin/env python3
"""A minimal UDP syslog collector (teaching tool). Writes one JSON line per message
with the time it arrived. Usage: collector.py PORT OUT.jsonl SECONDS"""
import json, socket, sys, time
from datetime import datetime, timezone

port, out, life = int(sys.argv[1]), sys.argv[2], float(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('127.0.0.1', port))
s.settimeout(0.5)
end = time.time() + life
with open(out, 'a') as f:
    while time.time() < end:
        try:
            data, peer = s.recvfrom(65535)
        except socket.timeout:
            continue
        now = datetime.now(timezone.utc).isoformat(timespec='milliseconds')
        f.write(json.dumps({'ingest_time': now, 'peer': peer[0], 'raw': data.decode(errors='replace')}) + '\n')
        f.flush()
EOF
# Delete any earlier output so the run starts clean
rm -f collected.jsonl
# Start the collector on UDP 5514 for 4 seconds, in the background (&) in a subshell, capped at 10 s by timeout; wait 1 s for it to listen
( timeout 10 python3 collector.py 5514 collected.jsonl 4 & ) ; sleep 1
# Send an SSH failure to the collector (-n server, -P port, -d UDP) in RFC 5424 format, tag sshd, facility auth, severity warning
logger -n 127.0.0.1 -P 5514 -d --rfc5424 -t sshd -p auth.warning "Failed password for jlee from 203.0.113.50 port 40112 ssh2"
# Send a portal export message in the older RFC 3164 format, tag portal, facility local4, severity notice
logger -n 127.0.0.1 -P 5514 -d --rfc3164 -t portal -p local4.notice "export user=jlee project=arctic file=samples.csv"
# Wait until the collector has stopped
sleep 4
# Print the raw messages it saved, with the time stamp, host name and sync accuracy replaced by fixed words so the output matches the lesson
jq -r '.raw' collected.jsonl | sed -E \
  -e 's/^(<[0-9]+>1) [^ ]+ [^ ]+ /\1 TIMESTAMP HOST /' \
  -e 's/^(<[0-9]+>)[A-Z][a-z]{2} [ 0-9][0-9] [0-9:]{8} [^ ]+ /\1TIMESTAMP HOST /' \
  -e 's/syncAccuracy="[0-9]+"/syncAccuracy="N"/'
```

```text
<36>1 TIMESTAMP HOST sshd - - [timeQuality tzKnown="1" isSynced="1" syncAccuracy="N"] Failed password for jlee from 203.0.113.50 port 40112 ssh2
<165>TIMESTAMP HOST portal: export user=jlee project=arctic file=samples.csv
```

The collector runs in the background for four seconds. The `&` starts it in the background so the shell moves on to the next command, the parentheses run it in a subshell ([Bash scripting](../08_Scripting_automation_and_version_control/08-02_bash-scripting.md) (Lesson 8.2)) so the shell doesn't print job messages, `sleep 1` gives it a second to start listening, and `timeout 10` guarantees it ends. Each `logger` option does one thing: `-n 127.0.0.1` sends to that server instead of the local system log, `-P 5514` picks the port, `-d` uses UDP only, `--rfc5424` or `--rfc3164` picks the message format, `-t` sets the tag (the application name, here `sshd` or `portal`), and `-p` sets the priority as `facility.severity` (the default is `user.notice`). At the end, `jq` prints the raw messages the collector received. To see the real values, run `jq -r '.raw' collected.jsonl` on its own: the timestamp is the time you ran the block, and the host name is your machine's. If `logger` reports your clock as synchronized, it also adds `syncAccuracy`, the clock's maximum error in microseconds, which changes from run to run; the last `sed` expression replaces its value with `N`.

This is a test shortcut. With `-n`, `logger` skips the local journal and rsyslog and sends straight to the collector over UDP, so nothing buffers or resends the message if the collector isn't listening. A real host logs locally and lets its forwarder deliver.

Compare the two lines:

- **RFC 5424:** `<36>` is facility 4 (`auth`) times 8 plus severity 4 (`warning`). Then version `1`, a full timestamp with microseconds and an explicit offset such as `+00:00` (shown here as `TIMESTAMP`), the hostname, the application, and structured data in square brackets. `logger` even added `timeQuality`: `tzKnown="1"` says the time zone is known, and `isSynced` says whether the kernel believes the clock is synchronized (`1`) or not known to be (`0`). A collector can use that to decide how far to trust the timestamp.
- **RFC 3164:** `<165>` is facility 20 (`local4`) times 8 plus 5 (`notice`). The timestamp (an earlier run printed `Nov  5 19:57:51`) has month, day and time, but *no year and no time zone*. A collector receiving this has to guess both, and this lesson's second concept is about what guessing wrong does to an investigation.

### Worked example: normalizing four sources into one schema

Here are five made-up raw events, each tagged with its format: a syslog line in each format, a Windows failed-logon event exported as JSON with local time and an offset, a firewall CSV line with a Unix timestamp, and one garbled line from a misconfigured device. This teaching normalizer turns each into the same fields, in UTC, and reports what it couldn't parse instead of silently dropping it.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-pipeline
# Write raw-sample.log: five raw lines, each tagged with its kind (syslog, winevent, firewall), one of them garbled (sample data)
cat > raw-sample.log <<'EOF'
syslog|<36>1 2026-11-05T09:14:07.120Z ws07 sshd - - - Failed password for jlee from 203.0.113.50 port 40112 ssh2
syslog|<165>Nov  5 02:16:40 portal01 portal: export user=jlee project=arctic file=samples.csv
winevent|{"TimeCreated": "2026-11-05 02:14:09", "TimeZone": "-07:00", "Computer": "dc01", "EventID": 4625, "TargetUserName": "jlee", "IpAddress": "203.0.113.50"}
firewall|1793870140,10.20.30.71,198.51.100.77,443,allow
firewall|garbled line from a misconfigured device
EOF
# Write normalize.py: turns the three formats into one common schema with UTC times, and reports lines it can't parse
cat > normalize.py <<'EOF'
#!/usr/bin/env python3
"""Turn three log formats into one common schema (teaching tool).
Input lines are 'kind|raw'. Output: one JSON object per event, or a PARSE ERROR on stderr."""
import json, re, sys
from datetime import datetime, timezone, timedelta

def utc(dt):
    return dt.astimezone(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')

def syslog(raw):
    m = re.match(r'<(\d+)>1 (\S+) (\S+) (\S+) \S+ \S+ \S+ (.*)', raw)          # RFC 5424
    if m:
        pri, ts, host, app, msg = m.groups()
        t, assumed = datetime.fromisoformat(ts.replace('Z', '+00:00')), False
    else:
        m = re.match(r'<(\d+)>(\w{3} [ \d]\d \d\d:\d\d:\d\d) (\S+) ([^:]+): (.*)', raw)  # RFC 3164
        pri, ts, host, app, msg = m.groups()
        # RFC 3164 has no year and no time zone: assume the lab year and the sender's site zone
        t = datetime.strptime('2026 ' + ts, '%Y %b %d %H:%M:%S').replace(tzinfo=timezone(timedelta(hours=-7)))
        assumed = True
    user = re.search(r'(?:for |user=)(\w+)', msg)
    ip = re.search(r'from (\d+\.\d+\.\d+\.\d+)', msg)
    action = 'logon' if 'password' in msg else ('export' if 'export' in msg else 'other')
    return {'time': utc(t), 'host': host, 'source': app, 'user': user and user.group(1),
            'src_ip': ip and ip.group(1), 'action': action,
            'outcome': 'failure' if 'Failed' in msg else 'success',
            'severity': int(pri) % 8, 'time_assumed': assumed}

def winevent(raw):
    e = json.loads(raw)
    h, m = map(int, e['TimeZone'].split(':'))
    t = datetime.strptime(e['TimeCreated'], '%Y-%m-%d %H:%M:%S').replace(
        tzinfo=timezone(timedelta(hours=h, minutes=-m if h < 0 else m)))
    return {'time': utc(t), 'host': e['Computer'], 'source': 'Security/%d' % e['EventID'],
            'user': e['TargetUserName'], 'src_ip': e['IpAddress'], 'action': 'logon',
            'outcome': 'failure' if e['EventID'] == 4625 else 'success', 'severity': 4, 'time_assumed': False}

def firewall(raw):
    epoch, src, dst, port, verdict = raw.split(',')
    return {'time': utc(datetime.fromtimestamp(int(epoch), timezone.utc)), 'host': 'fw01', 'source': 'nft',
            'user': None, 'src_ip': src, 'action': 'connect %s:%s' % (dst, port),
            'outcome': 'success' if verdict == 'allow' else 'blocked', 'severity': 6, 'time_assumed': False}

ok = bad = 0
for n, line in enumerate(open(sys.argv[1]), 1):
    kind, raw = line.rstrip('\n').split('|', 1)
    try:
        parse = {'syslog': syslog, 'winevent': winevent, 'firewall': firewall}[kind]
        print(json.dumps(parse(raw)))
        ok += 1
    except Exception as e:
        print('PARSE ERROR line %d (%s): %s' % (n, kind, type(e).__name__), file=sys.stderr)
        bad += 1
print('parsed %d, failed %d' % (ok, bad), file=sys.stderr)
EOF
# Normalize the sample into normalized.jsonl (parse errors and totals go to the screen)
python3 normalize.py raw-sample.log > normalized.jsonl
# Show the main fields of each normalized event, one per line (-c = compact)
jq -c '{time, host, source, user, src_ip, action, outcome, time_assumed}' normalized.jsonl
```

```text
PARSE ERROR line 5 (firewall): ValueError
parsed 4, failed 1
{"time":"2026-11-05T09:14:07Z","host":"ws07","source":"sshd","user":"jlee","src_ip":"203.0.113.50","action":"logon","outcome":"failure","time_assumed":false}
{"time":"2026-11-05T09:16:40Z","host":"portal01","source":"portal","user":"jlee","src_ip":null,"action":"export","outcome":"success","time_assumed":true}
{"time":"2026-11-05T09:14:09Z","host":"dc01","source":"Security/4625","user":"jlee","src_ip":"203.0.113.50","action":"logon","outcome":"failure","time_assumed":false}
{"time":"2026-11-05T09:15:40Z","host":"fw01","source":"nft","user":null,"src_ip":"10.20.30.71","action":"connect 198.51.100.77:443","outcome":"success","time_assumed":false}
```

The errors print first because they go to the terminal immediately, while the normalized events go to a file for `jq` to read. Four events now share one schema, and every time is UTC:

- The sshd and Windows events both describe Jordan's failed sign-in from 203.0.113.50, two seconds apart, from two different systems. Only after normalization can a search for `user == "jlee"` find both. Read the second one again: it says a public address reached a domain controller, which should never be reachable from the internet. In real work that is the most urgent line here, before any question about Jordan.
- The Windows event said `02:14:09` with offset `-07:00` (Northstar is in Arizona, UTC-07:00 all year); the normalizer converted it to `09:14:09Z`.
- The firewall's Unix timestamp became `09:15:40Z`: Jordan's workstation (ws07, address 10.20.30.71) connected out about a minute and a half after the failed sign-ins, matching the PowerShell below.
- The RFC 3164 portal line had no year or zone, so the normalizer *assumed* the lab's year (2026) and Northstar's zone and marked `time_assumed: true`. A real collector usually assumes the current year, which goes wrong for events sent just before New Year and read just after. If the portal server's clock were set to UTC instead, that assumption would shift the export by seven hours.
- The garbled firewall line failed to parse and was **counted**, not silently dropped. Parse failures are a health signal you'll use in the third concept.

### Reading the normalizer, and where it cuts corners

The script reads the file one line at a time. `enumerate(..., 1)` numbers the lines from 1, `split('|', 1)` splits each line at the first `|` into the kind and the raw event, and the dictionary `{'syslog': syslog, ...}[kind]` picks the function for that kind. Any exception inside `try` is counted and reported on standard error with `print(..., file=sys.stderr)`. In the return values, `user and user.group(1)` gives `None` when `re.search` found nothing and the captured name when it did, which is why the portal line's `src_ip` is `null`.

Time is the part to read slowly. A Python `datetime` is either *aware* (it carries an offset from UTC) or *naive* (it has no zone at all):

- `datetime.fromisoformat()` reads an RFC 3339 timestamp, which carries its own offset, so the result is aware. Python 3.12 reads a final `Z` directly; the `.replace('Z', '+00:00')` only matters on Python 3.10 and older.
- `datetime.strptime(text, layout)` reads a timestamp in a stated layout (`%b` is a month abbreviation such as `Nov`, `%d` the day, `%H:%M:%S` the time) and returns a naive time. `.replace(tzinfo=timezone(timedelta(hours=-7)))` then attaches the -07:00 offset without changing the clock reading.
- `datetime.fromtimestamp(epoch, timezone.utc)` turns a Unix timestamp into an aware UTC time.
- `utc()` calls `.astimezone(timezone.utc)`, which converts an aware time to UTC (02:14:09 at -07:00 becomes 09:14:09), then writes it with whole seconds, which is why `09:14:07.120Z` became `09:14:07Z`. Called on a naive time, `astimezone()` silently assumes the machine's own zone, so always attach a zone first.

The script is a teaching model, and it cuts corners a real parser can't:

- Its RFC 5424 pattern expects the structured data to be `-` or a single word. The lines `logger` sent in the previous example carry `[timeQuality tzKnown="1" ...]`, which contains spaces, so part of it would land in the message. Real parsers read structured data element by element.
- It takes the user as the word after `for ` or `user=`. sshd's `Failed password for invalid user bob` would give the user `invalid`. Real parsers use one pattern per known message type.
- Some values are fixed in the code: every firewall line gets host `fw01`, and every RFC 3164 sender gets Northstar's -07:00 zone.
- A line that fails is counted, but its text isn't kept. Real pipelines keep the original text (ECS has a field for it, `event.original`) or send failures to a separate store, so the events can be parsed again once the parser is fixed.
- Its field names are short and made up. In ECS, the event time is `@timestamp`, the source address is `source.ip` and the user is `user.name`, and ECS has fields for two more times: `event.created`, when an agent or pipeline first read the event, and `event.ingested`, when it arrived in the central store. OCSF uses its own names for the same ideas.

### Check your understanding

1. Explain to a classmate how to decode the syslog priority `<86>` into a facility number and severity, given that facility 10 is `authpriv`.
2. Why is RFC 3164's timestamp format a problem for investigations, and what did the normalizer do about it?
3. A colleague's normalizer quietly skips lines it can't parse. Explain why it should count and report them instead.

## Time, delay and duplication

### The problem

Correlation is about order: the failed sign-ins came first, then the PowerShell, then the outbound connection. If times are wrong, the story is wrong. And the pipeline itself distorts time: events arrive late, out of order, and sometimes twice.

### Two times for every event

Every event has two times that matter. **Event time** is when the event actually happened, according to the clock of the system that recorded it. **Ingestion time** is when the event arrived at the central collector. The difference is the delivery delay. A healthy pipeline delivers in seconds; a laptop that was offline delivers hours later; a stuck queue delivers nothing until someone fixes it.

Three things go wrong, and each looks different in the numbers:

- **Clock skew.** If a source's clock is wrong, its event times are wrong. A clock that's *ahead* produces a negative delay, an event that apparently arrived before it happened, which is impossible and easy to spot. A clock that's *behind* looks like a late event. NTP from [DHCP, ICMP and NTP](../05_Core_network_services/05-02_dhcp-icmp-ntp.md) (Lesson 5.2) is the fix, and the ASD guidance asks for synchronized, validated time servers everywhere, ideally more than one.
- **Late events.** A laptop that comes back online sends a day of events at once. Detection rules that only look at "the last five minutes by ingestion time" may miss them, and rules that look "by event time" may already have run for that period. Good pipelines alert on delay, and detection searches allow for late arrivals.
- **Duplicates.** Forwarders protect against loss by retrying. Most use **at-least-once delivery**: a delivery guarantee in which every message is sent until acknowledged, so none is lost, but some may arrive more than once (when the acknowledgment, not the message, was lost). Duplicates inflate counts, so "5 failed sign-ins" becomes "10," which can trip thresholds. The fix is to deduplicate with a stable event ID, or a hash of the fields that identify an event. That makes ingestion idempotent, in the sense from [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6): receiving the same event twice has the same effect as receiving it once.

### Worked example: delay, skew and duplicates

Seven events arrived at Northstar's collector in this order. They're made up for this lesson, with both times recorded. This teaching tool computes each event's delay, flags clock skew and late arrivals, and drops duplicates by hashing the source, event time and message.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-pipeline
# Write arrivals.jsonl: events with the time they happened and the time they arrived (sample data)
cat > arrivals.jsonl <<'EOF'
{"source": "dc01", "event_time": "2026-11-05T09:14:09Z", "ingest_time": "2026-11-05T09:14:11Z", "msg": "4625 jlee 203.0.113.50"}
{"source": "dc01", "event_time": "2026-11-05T09:14:30Z", "ingest_time": "2026-11-05T09:14:32Z", "msg": "4625 jlee 203.0.113.50"}
{"source": "ws07", "event_time": "2026-11-05T09:22:05Z", "ingest_time": "2026-11-05T09:15:03Z", "msg": "sysmon 1 powershell.exe -enc ..."}
{"source": "ws07", "event_time": "2026-11-05T09:22:41Z", "ingest_time": "2026-11-05T09:15:40Z", "msg": "sysmon 3 powershell.exe 198.51.100.77:443"}
{"source": "laptop12", "event_time": "2026-11-05T07:02:10Z", "ingest_time": "2026-11-05T09:16:20Z", "msg": "sysmon 1 setup.exe"}
{"source": "dc01", "event_time": "2026-11-05T09:14:09Z", "ingest_time": "2026-11-05T09:16:45Z", "msg": "4625 jlee 203.0.113.50"}
{"source": "dc01", "event_time": "2026-11-05T09:14:30Z", "ingest_time": "2026-11-05T09:16:45Z", "msg": "4625 jlee 203.0.113.50"}
EOF
# Write timecheck.py: measures each event's delivery delay, flags clocks that run ahead or late arrivals, and drops duplicates
cat > timecheck.py <<'EOF'
#!/usr/bin/env python3
"""Measure delivery delay, spot clock skew and drop duplicates (teaching tool)."""
import hashlib, json, sys
from datetime import datetime

def t(s): return datetime.fromisoformat(s.replace('Z', '+00:00'))
seen, kept = set(), []
for line in open(sys.argv[1]):
    e = json.loads(line)
    key = hashlib.sha256(('%s|%s|%s' % (e['source'], e['event_time'], e['msg'])).encode()).hexdigest()
    delay = (t(e['ingest_time']) - t(e['event_time'])).total_seconds()
    note = ''
    if delay < 0:
        note = 'CLOCK AHEAD by about %d s (event time is after arrival)' % -delay
    elif delay > 600:
        note = 'LATE by %.1f h (offline device or a stuck queue)' % (delay / 3600)
    if key in seen:
        print('%-8s %s  DUPLICATE, dropped' % (e['source'], e['event_time']))
        continue
    seen.add(key)
    kept.append(e)
    print(('%-8s %s  delay %6d s  %s' % (e['source'], e['event_time'], delay, note)).rstrip())
print('kept %d of %d events' % (len(kept), sum(1 for _ in open(sys.argv[1]))))
EOF
# Check the arrivals
python3 timecheck.py arrivals.jsonl
```

```text
dc01     2026-11-05T09:14:09Z  delay      2 s
dc01     2026-11-05T09:14:30Z  delay      2 s
ws07     2026-11-05T09:22:05Z  delay   -422 s  CLOCK AHEAD by about 422 s (event time is after arrival)
ws07     2026-11-05T09:22:41Z  delay   -421 s  CLOCK AHEAD by about 421 s (event time is after arrival)
laptop12 2026-11-05T07:02:10Z  delay   8050 s  LATE by 2.2 h (offline device or a stuck queue)
dc01     2026-11-05T09:14:09Z  DUPLICATE, dropped
dc01     2026-11-05T09:14:30Z  DUPLICATE, dropped
kept 5 of 7 events
```

This is the scenario from the start of the lesson, in numbers:

- **dc01** delivers in 2 seconds. Healthy.
- **ws07**'s events "arrived" about seven minutes *before* they happened. Its clock is about 422 seconds fast. Subtract that and the encoded PowerShell ran at about 09:15:03, a minute after the failed sign-ins, not eight minutes later. That restores the order, and ws07's NTP configuration needs a ticket.
- **laptop12**'s event is 2.2 hours late. It was probably a laptop that was off the network, or possibly a forwarder whose queue was stuck. Either way, a detection that ran at 07:05 never saw it.
- **The last two dc01 lines** are exact repeats delivered at 09:16:45: a forwarder retried a batch whose acknowledgment was lost. Counted twice, Jordan's 2 failed sign-ins would look like 4.

Hashing only the fields that identify the event (source, event time and message) and ignoring the ingestion time is what makes the retry recognizable. Real pipelines prefer a unique event ID set at the source when one exists, such as a Windows `EventRecordID`, which numbers events within one log on one computer, so it's combined with the computer and log name. A content hash has a cost: two genuinely separate events with identical fields, such as two identical failures in the same second, hash the same, and one is wrongly dropped. So hash every identifying field the source provides, including fractions of a second when they exist.

The table above is in arrival order, which is ingestion order. To rebuild what actually happened, correct any known clock skew first, then sort by event time. Try it part 5 sorts the same events both ways with `jq`.

### Check your understanding

4. A source's events always arrive with a delay of minus 30 seconds. Explain to a colleague what that means and how to fix it.
5. A rule alerts on "5 or more failed sign-ins for one user in 10 minutes." Explain how at-least-once delivery without deduplication could cause a false alert, and how late events could cause a missed one.
6. Explain to a colleague why the duplicate check hashes events without their ingestion time.

## Health monitoring

### The problem

Most pipeline failures are silent. A forwarder crashes, a firewall rule changes, a certificate expires, a disk fills, a vendor changes their log format. Nothing alerts, because nothing happens: events simply stop arriving, or arrive and fail to parse. The SOC sees a quiet dashboard and assumes a quiet network. As [What to log and why](14-01_log-sources.md) (Lesson 14.1) said, a source that silently stops is as damaging as one an attacker edits; attackers sometimes stop it themselves.

### Watching the watchers

Each source needs a few health checks, run on a schedule like [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6)'s control validation:

- **Last seen:** how long since the last event. A **silent source** is a log source that has stopped delivering events for longer than its normal maximum gap, while it's expected to be running. The normal gap differs a lot: a domain controller writes every second; a portal export log might be quiet for an hour at night.
- **Volume:** events in the last hour against the normal range. A drop to half often means one of two collectors or nodes stopped.
- **Parse failures:** the share of events that couldn't be normalized. A sudden jump usually means the source changed its format after an update.
- **Delay:** the delivery delay you measured above, alerted when it grows.

Health checks are metrics with thresholds, exactly as in [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6). Their thresholds come from each source's normal behavior, which [Baselines, anomalies and measurement](../15_Detection_engineering/15-02_baselines.md) (Lesson 15.2) measures more carefully as a baseline.

### Worked example: checking Northstar's sources

Northstar records what each source normally does (the longest normal silence and the minimum events per hour) and what each source did in the last hour. Both files are made up for this lesson. This teaching tool compares them at 10:00:

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-pipeline
# Write expected.json: for each source, the longest silence and the lowest hourly volume that are normal (sample data)
cat > expected.json <<'EOF'
{"now": "2026-11-05T10:00:00Z",
 "sources": {
  "dc01":     {"max_silence_min": 10,  "min_per_hour": 2000},
  "dc02":     {"max_silence_min": 10,  "min_per_hour": 2000},
  "fw01":     {"max_silence_min": 5,   "min_per_hour": 30000},
  "proxy01":  {"max_silence_min": 5,   "min_per_hour": 10000},
  "portal01": {"max_silence_min": 120, "min_per_hour": 1}
 }}
EOF
# Write observed.json: what each source actually sent (sample data)
cat > observed.json <<'EOF'
{"dc01":     {"last_seen": "2026-11-05T09:59:51Z", "last_hour": 2610, "parse_errors": 0},
 "dc02":     {"last_seen": "2026-11-05T07:41:02Z", "last_hour": 0,    "parse_errors": 0},
 "fw01":     {"last_seen": "2026-11-05T09:59:59Z", "last_hour": 41877, "parse_errors": 0},
 "proxy01":  {"last_seen": "2026-11-05T09:59:58Z", "last_hour": 1204, "parse_errors": 0},
 "portal01": {"last_seen": "2026-11-05T09:31:15Z", "last_hour": 38,   "parse_errors": 37}}
EOF
# Write health.py: flags sources that went silent, sent too little, or produced parse errors
cat > health.py <<'EOF'
#!/usr/bin/env python3
"""Check each log source against what it normally sends (teaching tool).
Usage: health.py expected.json observed.json"""
import json, sys
from datetime import datetime

def t(s): return datetime.fromisoformat(s.replace('Z', '+00:00'))
exp, obs = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
now = t(exp['now'])
for name, rule in exp['sources'].items():
    o = obs.get(name)
    if o is None:
        print('%-9s NEVER SEEN' % name); continue
    quiet = (now - t(o['last_seen'])).total_seconds() / 60
    problems = []
    if quiet > rule['max_silence_min']:
        problems.append('SILENT for %d min (limit %d)' % (quiet, rule['max_silence_min']))
    if o['last_hour'] < rule['min_per_hour']:
        problems.append('LOW volume %d/h (expected at least %d)' % (o['last_hour'], rule['min_per_hour']))
    if o['last_hour'] and o['parse_errors'] / o['last_hour'] > 0.05:
        problems.append('PARSE errors %d of %d' % (o['parse_errors'], o['last_hour']))
    print('%-9s %s' % (name, '; '.join(problems) or 'ok'))
EOF
# Check every source
python3 health.py expected.json observed.json
```

```text
dc01      ok
dc02      SILENT for 138 min (limit 10); LOW volume 0/h (expected at least 2000)
fw01      ok
proxy01   LOW volume 1204/h (expected at least 10000)
portal01  PARSE errors 37 of 38
```

Three of five sources have problems, and none would have raised an alert on its own:

- **dc02 has been silent since 07:41.** A domain controller that stops logging could be a crashed forwarder, a network change, or an attacker who stopped the Event Log service (ATT&CK v20.1 lists this as T1685.001, Disable or Modify Windows Event Log, under its Defense Impairment tactic). Either way, half of Northstar's sign-in evidence is missing. This is the first thing to fix.
- **proxy01 is still sending, but at about an eighth of its expected minimum.** It isn't silent, so a last-seen check alone misses it. A drop this large means most of its events aren't arriving: for example, the busier of two proxy nodes stopped forwarding, or a changed forwarder filter now drops most events. One of two equal nodes stopping would look more like a drop to half.
- **portal01 is sending, but 37 of 38 events failed to parse.** Its update this morning probably changed the log format. The events exist in the raw store but are invisible to any search on normalized fields, including the export searches requirement B5 depends on.

### Check your understanding

7. A colleague wants one rule, "alert if no events in 10 minutes," for every source. Explain why that threshold can't fit them all.
8. proxy01 passed the last-seen check but failed the volume check. Give a realistic cause and say what an attacker could do with the same situation.
9. A parse-error spike appears the morning after a portal upgrade. What does it mean for detections that use normalized fields, and what should the SOC do?

## Collection rules and data tiers in a cloud SIEM

### The problem

Everything so far assumed every event reaches one store and stays there. A cloud SIEM charges by what you send and by how fast you want to search it, so two decisions sit around the pipeline: which events leave the host at all, and which tier each table lives in once it arrives. Getting the first wrong drops the evidence before anyone knew it mattered; getting the second wrong either pays analytics prices for firewall noise or puts the data you need in a place too slow to alert on. Microsoft Sentinel names the tools: data collection rules on the Azure Monitor Agent, summary rules, and KQL jobs in the Sentinel data lake.

### Choosing what leaves the host

Sentinel's **Windows Security Events via AMA** connector collects the Security log with the Azure Monitor Agent and writes it to the `SecurityEvent` table. Microsoft's event set page offers four choices. *All events* is the whole Security and AppLocker logs. *Common* keeps a full user audit trail, sign-in and sign-out (4624, 4634) with group changes and Kerberos operations, at a lower volume. *Minimal* keeps only events that may show a breach, such as 4624 and 4625, and leaves out 4634; most of its volume is sign-ins and process creation (4688). *Custom* is your own list, written into a **data collection rule** (DCR): the Azure Monitor object that says which agent collects what, and sends it where.

A custom DCR filters with XPath, in the form `LogName!XPathQuery`, for example `Security!*[System[(EventID=4648)]]`. Microsoft's page says to test a query first on a Windows machine with `Get-WinEvent -FilterXPath`, that a DCR takes up to 20 expressions where `Get-WinEvent` takes 23, and that Windows event XPath supports only part of XPath 1.0: `position`, `Band` and `timediff` work, `starts-with` and `contains` don't. Collection also needs the log files on a local disk, not a network share.

### Choosing where it lives

Not every table needs fast search. A **summary rule** runs a query on a schedule, in bins, over any tier, including the cheap ones, and writes the results to a custom `_CL` table on the Analytics plan, where rules and workbooks can use them quickly. Microsoft's example matches noisy network logs kept on a low-cost plan against threat intelligence. Creating one needs Microsoft Sentinel Contributor.

A **KQL job** is a one-time or scheduled KQL query over the data lake, with a time range of up to 12 years and a one-hour run limit. Its results are promoted to a new analytics-tier table ending in `_KQL_CL`, or appended to an existing one. Schedules run by the minute, hour, day, week or month; a tenant can have 100 enabled jobs and run 5 at once, and a sixth is rejected, not queued. Microsoft lists the uses: long one-time queries during an incident, aggregation of low-fidelity logs, retrospective threat intelligence matching and anomaly scans.

### Worked example: three choices on made-up data

`tiers.py` makes a day of Security events, a day of firewall connections and 90 days of connections in a model lake, then applies a DCR filter, a summary rule and a one-time lake job. Run it in this lesson's folder.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-pipeline
# Write tiers.py: a teaching model of a collection rule's XPath filter, a summary rule and a one-time lake job (made-up events)
cat > tiers.py <<'PY'
#!/usr/bin/env python3
"""Three cloud SIEM pipeline decisions, on made-up data. Not Azure Monitor or Sentinel:
  1. a data collection rule's XPath filters, in the small form used here: Log!*[System[(EventID=N or EventID=M)]]
  2. a summary rule: hourly totals from a cheap tier, written to an analytics-tier table
  3. a one-time KQL-job-style search of 90 days of lake data for an indicator, results promoted to a new table"""
import collections, random, re, sys

random.seed(7)
EVENTS = [{"log": "Security", "EventID": e} for e, n in ((4624, 900), (4634, 860), (4625, 40), (4688, 1200),
                                                          (4672, 300), (5156, 4000), (4720, 1)) for _ in range(n)]
DCR = ["Security!*[System[(EventID=4624 or EventID=4625 or EventID=4688 or EventID=4720)]]"]

def xpath_keep(event, xpath):
    log, query = xpath.split("!", 1)
    if re.search(r"starts-with|contains", query):
        raise SystemExit(f"rejected: {query} (starts-with and contains are not supported in Windows event XPath)")
    ids = {int(i) for i in re.findall(r"EventID=(\d+)", query)}
    return event["log"] == log and event["EventID"] in ids

if len(sys.argv) > 1:
    DCR = sys.argv[1:]                                     # test other XPath filters instead
kept = [e for e in EVENTS if any(xpath_keep(e, x) for x in DCR)]
print(f"1. collection rule: {len(kept)} of {len(EVENTS)} events sent ({100 * len(kept) // len(EVENTS)}%):",
      ", ".join(f"{k} x{v}" for k, v in sorted(collections.Counter(e['EventID'] for e in kept).items())))

# A firewall's connection log for one day, kept in the cheap tier: one row per connection, office hours only
SRC = ["10.20.30.%d" % i for i in range(10, 60)]
FW = [(h, random.choice(SRC), "203.0.113.%d" % random.randint(1, 40)) for h in range(7, 19) for _ in range(4000)]
FW += [(h, "10.20.30.52", "198.51.100.23") for h in range(2, 5) for _ in range(30)]      # one host calling out at night
summary = collections.Counter((h, src) for h, src, _dst in FW)
print(f"2. summary rule: {len(FW)} connection rows summarized into {len(summary)} rows of NetSummary_CL (hour, source, count)")
print("   night rows (00:00 to 05:59) in NetSummary_CL:",
      ", ".join(f"{h:02d}:00 {src} x{n}" for (h, src), n in sorted(summary.items()) if h < 6))
# 90 days in the lake; a new indicator arrives today, and the question is whether it was ever seen
LAKE = [(day, random.choice(SRC), "203.0.113.%d" % random.randint(1, 40)) for day in range(90) for _ in range(300)]
LAKE += [(61, "10.20.30.52", "198.51.100.23"), (62, "10.20.30.52", "198.51.100.23")]
hits = [(d, s, t) for d, s, t in LAKE if t == "198.51.100.23"]
print(f"3. lake job over {len(LAKE)} rows in 90 days: {len(hits)} match(es) promoted to TIMatches_KQL_CL:",
      ", ".join(f"day -{90 - d} {s}" for d, s, _ in hits))
PY
# Run the three decisions
python3 tiers.py
# Try a filter with a function Windows event XPath doesn't support
python3 tiers.py "Security!*[EventData[starts-with(Data,'C:\Temp')]]" 2>&1 || true
```

Expected result:

```text
1. collection rule: 2141 of 7301 events sent (29%): 4624 x900, 4625 x40, 4688 x1200, 4720 x1
2. summary rule: 48090 connection rows summarized into 603 rows of NetSummary_CL (hour, source, count)
   night rows (00:00 to 05:59) in NetSummary_CL: 02:00 10.20.30.52 x30, 03:00 10.20.30.52 x30, 04:00 10.20.30.52 x30
3. lake job over 27002 rows in 90 days: 2 match(es) promoted to TIMatches_KQL_CL: day -29 10.20.30.52, day -28 10.20.30.52
rejected: *[EventData[starts-with(Data,'C:\Temp')]] (starts-with and contains are not supported in Windows event XPath)
```

**1. Collection.** The custom DCR keeps 29% of the events: every sign-in, failure, process creation and the one new account (4720). Sign-outs (4634), special privileges (4672) and the 4,000 firewall-platform events (5156) never leave the host. That is fine until an investigation needs to know when someone signed out; the cost saving and the missing answer were chosen at the same moment, so write the choice down.

**2. Summary.** 48,090 connection rows became 603 hourly rows. The question "who talks at night?" now runs against the small table, and the answer is one host, `10.20.30.52`, 30 connections an hour from 02:00 to 04:00. The raw rows stay in the cheap tier for the investigation that follows.

**3. Lake job.** An indicator, `198.51.100.23`, arrives today. A one-time job over 90 days finds the same host talking to it 29 and 28 days ago, which no rule could have caught then. The two rows are promoted to `TIMatches_KQL_CL`, where an analytics rule or a workbook can use them.

The last command is the trap from Microsoft's list: `starts-with` is refused, so a filter on a path prefix has to be written another way or done after collection.

### Check your understanding

10. The Minimal event set leaves out 4634. Name one investigation question that choice makes impossible to answer from the SIEM, and where you could still look.
11. Why did the night-time question run against `NetSummary_CL` and not the raw firewall table, and what would be lost if the raw rows were deleted after summarizing?

## Common mistakes

**Shipping logs over plain UDP across networks.** UDP syslog is unencrypted and unacknowledged, so messages can be read, forged or lost without trace. Use TLS (TCP 6514) or an agent with an acknowledged, encrypted channel.

**Letting each system keep its own time zone and clock.** Mixed zones and unsynchronized clocks reorder events and break correlation. Store everything in UTC with ISO 8601 timestamps, and synchronize every source to validated time servers.

**Searching only by ingestion time.** Late events from laptops and stuck queues land after detections have run. Measure delay, alert when it grows, and design searches to allow for late arrivals.

**Counting duplicates as separate events.** At-least-once delivery creates repeats, which inflate counts and trip thresholds. Deduplicate on a source event ID or a hash of identifying fields.

**Assuming silence means safety.** A quiet source may be broken or switched off by an attacker. Monitor last-seen, volume and parse-failure rates for every source, with thresholds that fit each one.

## Try it

This exercise takes about 45 minutes and has seven parts. Run every part in one terminal, standing in `~/m14lab/log-pipeline`. Parts 1 to 5 reuse the files the worked examples made: `collector.py`, `raw-sample.log`, `normalize.py`, `arrivals.jsonl`, `timecheck.py`, `expected.json`, `observed.json` and `health.py`. Check they're there with `ls ~/m14lab/log-pipeline`. If any are missing, run the three worked-example blocks again in order; each one recreates its own files. Nothing here needs `sudo`.

**Part 1: Normalize a Windows event recorded in UTC**

Purpose: see why a timestamp is only useful with its offset.

Do: write a one-line test file and normalize it.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-pipeline
# Write a one-line test file: a Windows event from dc02 with a +00:00 time zone
echo 'winevent|{"TimeCreated": "2026-11-05 02:14:09", "TimeZone": "+00:00", "Computer": "dc02", "EventID": 4624, "TargetUserName": "dana", "IpAddress": "10.20.30.88"}' > try.log
# Normalize it and show its time, host and outcome
python3 normalize.py try.log | jq -c '{time, host, outcome}'
```

Expected: the report line `parsed 1, failed 0` and one JSON line. What time does it get, and why is that seven hours from the dc01 event with the same `TimeCreated`?

If it differs: `PARSE ERROR line 1 (winevent): JSONDecodeError` or `KeyError` means the line was mistyped; copy it again exactly, with single quotes outside and double quotes inside. `No such file or directory` means you aren't in the lab folder or `normalize.py` is missing.

**Part 2: Read only the normalizer's report**

Purpose: see the parse-failure count on its own, the way a health check reads it.

Do: run the normalizer and keep only standard error.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-pipeline
# Normalize the sample but show only the error messages (2>&1 to the screen, then >/dev/null drops the events)
python3 normalize.py raw-sample.log 2>&1 >/dev/null
```

The redirections work left to right: `2>&1` sends standard error to where standard output goes now (the terminal), then `>/dev/null` throws standard output away. Only the report is left.

Expected: two lines, the parse error for line 5 and the totals. What would you check first on the device that sent line 5?

If it differs: if nothing prints, you probably typed `>/dev/null 2>&1`, which throws both away; keep the order shown. If you also see JSON lines, the `>/dev/null` part is missing.

**Part 3: Recheck health after the portal fix**

Purpose: confirm that a fixed parser clears the health finding, and that nothing else was hiding behind it.

Do: `jq` sets portal01's parse errors to zero in a new copy of the observations (the original file isn't changed), and `grep` keeps only the portal01 line.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-pipeline
# Copy the observations with portal01's parse errors set to 0
jq '.portal01.parse_errors = 0' observed.json > observed-v2.json
# Check the sources again and show only portal01's line
python3 health.py expected.json observed-v2.json | grep portal01
```

Expected: one line for portal01. What does it report now?

If it differs: no output means `grep` found nothing; run `python3 health.py expected.json observed-v2.json` without the `grep` to see every line. A `jq` parse error means `observed.json` was damaged; recreate it by running the health worked example again.

**Part 4: Send your own syslog message, then lose one**

Purpose: build a priority value from a facility and a severity, and see what "unacknowledged" means.

Do: start the collector, send one message, wait, and read the last line it saved.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-pipeline
# Start the collector again for 4 seconds in the background
( timeout 10 python3 collector.py 5514 collected.jsonl 4 & ) ; sleep 1
# Send a backup failure in RFC 5424 format, tag backup, facility local0, severity err
logger -n 127.0.0.1 -P 5514 -d --rfc5424 -t backup -p local0.err "nightly job failed"
# Wait until the collector has stopped
sleep 4
# Show the last raw message it saved
jq -r '.raw' collected.jsonl | tail -1
```

Expected: one RFC 5424 line with your real timestamp and host name (this block doesn't hide them). What priority value appears, and does it match facility 16 (`local0`) and severity 3 (`err`)?

Then wait until the collector has stopped, send a message to nobody, and count how many copies the collector saved:

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-pipeline
# Wait until no collector is running
sleep 10
# Send a message with nobody listening and print logger's exit status
logger -n 127.0.0.1 -P 5514 -d --rfc5424 -t backup -p local0.err "sent with no collector"; echo "logger exit status: $?"
# Count how many copies of it the collector saved
jq -r '.raw' collected.jsonl | grep -c 'sent with no collector'
```

```text
logger exit status: 0
0
```

Did `logger` report an error? Where is the message now?

If it differs: if the first block's last line is the `portal` line from the worked example, the message was sent before the collector was listening; run the first block again. `OSError: [Errno 98] Address already in use` means an earlier collector is still running; wait 10 seconds and try again. If `logger` rejects `--rfc5424`, your util-linux is older than the one in Ubuntu 24.04; use the answer instead.

**Part 5: Put events in order, and catch a retried batch**

Purpose: compare arrival order with event-time order, and test what the duplicate check treats as "the same event".

Do: sort the arrivals two ways with `jq`. `-s` (slurp) reads every line into one array, `sort_by(.ingest_time)` sorts that array by one field, `[]` hands out the events one at a time again, and `[.source, .event_time]` prints just two fields per event.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-pipeline
# List the events in arrival order (-s reads them into one array)
jq -s -c 'sort_by(.ingest_time)[] | [.source, .event_time]' arrivals.jsonl
# Print a separator
echo ---
# List the same events in the order they happened
jq -s -c 'sort_by(.event_time)[] | [.source, .event_time]' arrivals.jsonl
```

```text
["dc01","2026-11-05T09:14:09Z"]
["dc01","2026-11-05T09:14:30Z"]
["ws07","2026-11-05T09:22:05Z"]
["ws07","2026-11-05T09:22:41Z"]
["laptop12","2026-11-05T07:02:10Z"]
["dc01","2026-11-05T09:14:09Z"]
["dc01","2026-11-05T09:14:30Z"]
---
["laptop12","2026-11-05T07:02:10Z"]
["dc01","2026-11-05T09:14:09Z"]
["dc01","2026-11-05T09:14:09Z"]
["dc01","2026-11-05T09:14:30Z"]
["dc01","2026-11-05T09:14:30Z"]
["ws07","2026-11-05T09:22:05Z"]
["ws07","2026-11-05T09:22:41Z"]
```

Sorting these times as text works only because every one has the same layout, in UTC, ending in `Z`. Times with different offsets would sort wrongly as text, which is one more reason to normalize to UTC first.

Then copy the arrivals, add a retried laptop12 event and a new dc01 event, and run the duplicate check on the copy:

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-pipeline
# Copy the arrivals
cp arrivals.jsonl arrivals-v2.jsonl
# Append two more arrivals to the copy (>> appends)
cat >> arrivals-v2.jsonl <<'EOF'
{"source": "laptop12", "event_time": "2026-11-05T07:02:10Z", "ingest_time": "2026-11-05T09:17:05Z", "msg": "sysmon 1 setup.exe"}
{"source": "dc01", "event_time": "2026-11-05T09:14:30Z", "ingest_time": "2026-11-05T09:17:05Z", "msg": "4625 jlee 198.51.100.23"}
EOF
# Check the new set
python3 timecheck.py arrivals-v2.jsonl
```

```text
dc01     2026-11-05T09:14:09Z  delay      2 s
dc01     2026-11-05T09:14:30Z  delay      2 s
ws07     2026-11-05T09:22:05Z  delay   -422 s  CLOCK AHEAD by about 422 s (event time is after arrival)
ws07     2026-11-05T09:22:41Z  delay   -421 s  CLOCK AHEAD by about 421 s (event time is after arrival)
laptop12 2026-11-05T07:02:10Z  delay   8050 s  LATE by 2.2 h (offline device or a stuck queue)
dc01     2026-11-05T09:14:09Z  DUPLICATE, dropped
dc01     2026-11-05T09:14:30Z  DUPLICATE, dropped
laptop12 2026-11-05T07:02:10Z  DUPLICATE, dropped
dc01     2026-11-05T09:14:30Z  delay    155 s
kept 6 of 9 events
```

Expected: the first list is in the order the events arrived; the second starts with laptop12. In event-time order, ws07's events sit at 09:22, but the normalizer put the firewall's record of the same connection at 09:15:40Z. What must you do before building a timeline from ws07? In the duplicate check, which new line is dropped, and why is the other kept?

If it differs: a `jq` error such as `Cannot index string` means a line in `arrivals.jsonl` is damaged; recreate it by running the delay worked example again. If both new lines are kept, compare the laptop12 line with the original character by character: any change to the source, event time or message changes the hash.

**Part 6: See how your own system stores a syslog message**

Purpose: watch a small pipeline on your own machine: the journal splits the priority into fields, and rsyslog writes a second copy to a file.

Do: without `-n`, `logger` writes to the local system log. `journalctl -t m14test` shows only entries with that tag, `-o json` prints each entry as one JSON object, and `-n 1` shows only the newest; `jq` keeps four fields. `grep -c` counts matching lines in rsyslog's file, `/var/log/syslog`, which only root and members of the `adm` group can read.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/log-pipeline
# Write a test line to your own system log, tag m14test, facility local4, severity notice
logger -t m14test -p local4.notice "pipeline test from the lab"
# Give it a second to land
sleep 1
# Show the newest m14test entry as JSON (-o json -n 1) and keep the tag, facility, priority and message
journalctl -t m14test -o json -n 1 | jq -c '{SYSLOG_IDENTIFIER, SYSLOG_FACILITY, PRIORITY, MESSAGE}'
# Count the copies rsyslog wrote to /var/log/syslog
grep -c 'pipeline test from the lab' /var/log/syslog
```

```text
{"SYSLOG_IDENTIFIER":"m14test","SYSLOG_FACILITY":"20","PRIORITY":"5","MESSAGE":"pipeline test from the lab"}
1
```

Expected: one JSON line with the facility and the severity as separate numbers, then a count of at least 1. Which priority value do those two numbers make? The same message is now stored twice on this machine: if a forwarder shipped both copies, what would the central store see?

If it differs: `No journal files were opened due to insufficient permissions` or `-- No entries --` from `journalctl`, or `Permission denied` from `grep`, means your user can't read those logs, and `groups` shows whether you're in `adm`. Don't change your groups for this exercise; use the answer instead. If `systemctl is-system-running` prints `offline`, systemd isn't running in your WSL2 distribution and there's no journal to read; use the answer. A count of `0` may mean rsyslog hasn't written the line yet: run the `grep` again.

**Part 7: Decide what to do about the health report**

Purpose: practice the analyst's decision, not just the script.

Do: no new command. Reread the `health.py` output from the third worked example (or run `python3 health.py expected.json observed.json` again) and the `timecheck.py` output from the second. Then write a short note that answers four questions:

- (a) Which problem do you deal with first, and why?
- (b) Who needs to hear about it now, and what do you hand them?
- (c) What evidence do you collect next, and from where?
- (d) A colleague says the portal01 alert is noisy and proposes raising its parse-error limit from 5% to 100%. Do you agree?

Expected: four short answers. Compare them with the answer under "Check your answers".

If it differs: there's no single right wording. Check that your note puts the sources in order, names the evidence and where it lives, and says what happens to the threshold.

## Summary

- A log pipeline generates, collects and forwards, parses and normalizes, then stores and indexes events; a log forwarder buffers and sends from the source.
- Syslog (RFC 5424) carries a priority (facility times 8 plus severity), a full timestamp and structured data; RFC 3164 has no year or time zone. Use TLS on TCP 6514 across networks.
- Normalization maps every format to one schema in UTC so one search finds related events from different systems; count parse failures instead of dropping them.
- Event time is when something happened; ingestion time is when it arrived. Negative delay means a fast clock; large delay means a late or stuck source.
- At-least-once delivery prevents loss but causes duplicates; deduplicate on a source event ID or a hash of identifying fields.
- Health monitoring checks last-seen, volume, parse failures and delay for every source, because pipeline failures are silent.
- A cloud SIEM adds two choices: what leaves the host (Sentinel's AMA connector event sets, or a data collection rule with XPath filters) and which tier data lives in, with summary rules and KQL jobs bringing results from cheap tiers into fast tables.

### Key terms

- **Log forwarder:** Software, usually an agent on the source host, that reads local logs and sends them to a central collector, buffering them during outages.
- **Syslog:** The standard protocol and message format for sending event messages to a log collector, defined by RFC 5424.
- **Normalization:** Converting events from different formats into one common schema with the same field names, types and time zone.
- **Event time:** When an event actually happened, according to the clock of the system that recorded it.
- **Ingestion time:** When an event arrived at the central collector.
- **At-least-once delivery:** A delivery guarantee in which each message is resent until acknowledged, so none is lost but some may arrive more than once.
- **Silent source:** A log source that has stopped delivering events for longer than its normal maximum gap while it is expected to be running.
- **Data collection rule:** The Azure Monitor object that says what an agent collects and where it sends it; for Windows events it filters with XPath queries such as Security!*[System[(EventID=4624)]].

## Check your answers

1. **86 = 10 x 8 + 6: facility 10 (`authpriv`), severity 6 (`informational`).** Divide by 8 for the facility and take the remainder for the severity.
2. **It has no year and no time zone,** so the collector must guess both. A wrong zone guess shifts events by hours and reorders the timeline. The normalizer assumed the lab's year (2026) and Northstar's zone, and marked the event `time_assumed: true` so an investigator knows its time is less certain; the real fix is to switch the source to RFC 5424 or another format with full timestamps.
3. **Because a silently skipped line is lost evidence and a hidden health problem.** Counting failures shows that a source changed its format or is misconfigured, so it can be fixed; dropping them makes the logs look complete when they aren't.
4. **The source's clock is about 30 seconds fast** (its events "arrive before they happen"). Fix its time synchronization: point it at the organization's NTP servers and check that it stays in sync. Until then, its event times need correcting before correlation.
5. **Duplicates:** a retried batch could turn 3 real failures into 6 events, crossing the threshold of 5 and creating a false alert. **Late events:** if 3 failures arrive on time and 3 more arrive 20 minutes late, a rule that ran on the 10-minute window by ingestion time saw only 3 and missed it.
6. **Because a retry of the same event arrives at a different ingestion time.** Including it would make every retry look unique. The hash must use only the fields that describe the event itself.
7. **Because sources have very different normal rates.** A domain controller writes constantly, so 10 minutes of silence is alarming; the portal's export log can be quiet for an hour overnight, so the same threshold would alert all night. Thresholds must fit each source's normal behavior.
8. A realistic cause: **the busier of two proxy nodes (or collectors) stopped forwarding, or a changed forwarder filter now drops most events**, so only part of the traffic is logged. An attacker whose traffic happens to go through the silent node, or who disabled its forwarder, would browse and exfiltrate with no proxy record, while the dashboard still shows proxy01 as active.
9. **Detections on normalized fields can't see the portal's events at all**, including export monitoring for B5, so they silently miss activity. The SOC should open a ticket to update the parser, search the raw events for the gap period, and treat the period as reduced visibility until the parser is fixed.

10. **When did a session end?** Without 4634 the SIEM can show a sign-in but not a sign-out, so how long someone stayed on a host is unknown. The host's own Security log may still have it, if it hasn't rolled over, and so may EDR telemetry.
11. **Because the summary is small and on the fast tier.** 603 rows answer an hourly question as well as 48,090 do. The summary has no destinations and no single connections, though: delete the raw rows and you can't say which address the host called at 02:00 or check a new indicator against them later, as the lake job did.

**Try it answers.**

1. The real run printed `parsed 1, failed 0` and `{"time":"2026-11-05T02:14:09Z","host":"dc02","outcome":"success"}`. With offset `+00:00`, `02:14:09` is already UTC, so it isn't shifted, while dc01's `02:14:09` at `-07:00` became `09:14:09Z`. Two machines with the same clock reading are seven hours apart once their offsets are applied, which is why every source must record its offset (or use UTC).
2. The real run printed `PARSE ERROR line 5 (firewall): ValueError` and `parsed 4, failed 1`. Check the device's log output format and its forwarder configuration (a wrong template, a firmware update, or a different device type sending to this input).
3. The real run printed `portal01  ok`. With parse errors back to zero, its volume (38 per hour) and last-seen (28 minutes 45 seconds ago, within the 120-minute limit) are normal.
4. The line starts with `<131>1`, then your own timestamp and host name, then `backup - -`, the `timeQuality` data and `nightly job failed`. `<131>` matches: facility 16 times 8 is 128, plus severity 3 is 131. For the second block, expect no error from `logger` and a count of 0: UDP has no acknowledgment, so `logger` can't know the message was lost. The message is simply gone, which is why plain UDP across networks is a common mistake.
5. The first list is the file's own order, because the events were written in the order they arrived: laptop12's 07:02:10 event comes fifth. The second starts with laptop12 (07:02:10), then the four dc01 lines, then ws07's two events at 09:22. ws07's clock is about seven minutes fast, so its network connection appears about seven minutes after the firewall saw the same connection at 09:15:40Z. Correct ws07's times by about 421 seconds (the negative delay `timecheck.py` measured) before building the timeline, and note the correction. In the duplicate check, the laptop12 line is dropped: its source, event time and message match an earlier line, so the hash matches, and only the ingestion time differs. The new dc01 line is kept because its message names a different address, so it's a different event even in the same second. The script should end with `kept 6 of 9 events`.
6. `SYSLOG_FACILITY` should be `20` (`local4`) and `PRIORITY` `5` (`notice`): the journal stores the facility and the severity as separate fields, a small normalization of its own. Together they make 20 x 8 + 5 = 165, the same priority as the portal line in the first worked example. The count is 1 (more if you ran the part again), because rsyslog wrote a second copy to `/var/log/syslog`. If a forwarder shipped both, every event would arrive twice, in two formats. A hash of the raw text wouldn't match across the two formats, so the fix is to forward from one place per host, not to rely on deduplication.
7. **dc02 comes first.** A domain controller has been silent since 07:41, on a morning with outside failed sign-ins for Jordan and an encoded PowerShell on ws07. That's missing sign-in evidence, and it may be an attacker who stopped the Event Log service (T1685.001).

    **Tell the senior analyst or incident lead on shift now**, with the health output, the times and the Jordan events, and ask dc02's system owner to check whether the server, its Event Log service and its forwarder are running ([Alert triage and the SOC workflow](14-04_alert-triage.md) (Lesson 14.4) covers how a SOC passes work up). **Collect next** dc02's local Security log from 07:41 onward, if it's still on the server, and check whether the log was cleared; meanwhile use dc01 and the firewall for Jordan's activity. Then open tickets for proxy01's forwarding (and note that Jordan's outbound traffic may have no proxy record), portal01's parser and ws07's NTP.

    **Don't raise the portal01 limit.** The alert isn't noise: 37 of 38 events failed, which is a real failure, and a 100% limit would never fire, so the next format change would go unnoticed. Fix the parser and keep the threshold; tune a threshold when it fires on normal behavior, not when it reports a real fault.

## Sources and further reading

Sources and facts checked as of November 5, 2026.

- ASD's ACSC with CISA, NSA and partners, [Best practices for event logging and threat detection](https://www.ic3.gov/CSA/2024/240822.pdf) (August 22, 2024; IC3 copy): "If the generation, collection and ingestion of event logs is delayed," "Time servers should be synchronised and validated throughout all environments," multiple time sources, UTC and year-first (ISO 8601) timestamps, and structured formats such as JSON with a consistent schema.
- IETF, [RFC 5424, The Syslog Protocol](https://www.rfc-editor.org/rfc/rfc5424.html) (March 2009): the header format (PRI, VERSION, TIMESTAMP, HOSTNAME, APP-NAME, PROCID, MSGID, then structured data and the message), the facility and severity tables, and PRI as facility times 8 plus severity; it obsoletes RFC 3164.
- IETF, [RFC 5425, TLS Transport Mapping for Syslog](https://www.rfc-editor.org/rfc/rfc5425.html) (March 2009): TCP port 6514 for syslog over TLS.
- util-linux, `logger(1)` manual page (`man logger`): `-n`, `-P`, `-d`, `--rfc5424`, `--rfc3164`, `-t` and `-p`, as shown by `logger --help`; `--rfc5424` adds the `timeQuality` structured data unless told not to.
- MITRE ATT&CK Enterprise v20.0 data (the `enterprise-attack.json` file from Module 12): T1562.002 is revoked by T1685.001, Disable or Modify Windows Event Log, in the Defense Impairment tactic.
- Further reading: Elastic, [Elastic Common Schema (ECS)](https://www.elastic.co/guide/en/ecs/current/index.html), an open specification of standard field names for event data.
- Elastic, [Event fields](https://www.elastic.co/docs/reference/ecs/ecs-event) (ECS reference): `event.created` as when the event was first read by an agent or pipeline, `event.ingested` as the "Timestamp when an event arrived in the central data store," `@timestamp` as when the event originally occurred, and `event.original` as the "Raw text message of entire event."
- Python Software Foundation, [datetime - Basic date and time types](https://docs.python.org/3.12/library/datetime.html) (Python 3.12): aware and naive objects; `astimezone()` presumes a naive time is in the system time zone; `fromisoformat()` accepts a final `Z` since Python 3.11.
- systemd, [systemd.journal-fields(7)](https://man7.org/linux/man-pages/man7/systemd.journal-fields.7.html): `PRIORITY` and `SYSLOG_FACILITY` as decimal strings, `SYSLOG_IDENTIFIER` as the tag, and `__REALTIME_TIMESTAMP` as the time the journal received the entry.
- Microsoft Learn, [Windows security event sets that can be sent to Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/windows-security-event-id-reference) (updated August 7, 2026; read December 19, 2026): All events, Common, Minimal and Custom, and the `SecurityEvent` table.
- Microsoft Learn, [Collect data from virtual machines: Windows events](https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-windows-events) (updated March 3, 2026; read December 19, 2026): the `LogName!XPathQuery` form, testing with `Get-WinEvent -FilterXPath`, 20 expressions in a DCR and 23 in Get-WinEvent, the unsupported functions and the local disk requirement.
- Microsoft Learn, [Aggregate Microsoft Sentinel data with summary rules](https://learn.microsoft.com/en-us/azure/sentinel/summary-rules) (updated November 10, 2026; read December 19, 2026): what summary rules do, the `_CL` tables on the Analytics plan, the threat intelligence example and Microsoft Sentinel Contributor.
- Microsoft Learn, [Create KQL jobs in the Microsoft Sentinel data lake](https://learn.microsoft.com/en-us/azure/sentinel/datalake/kql-jobs) (updated July 1, 2026; read December 19, 2026): one-time and scheduled jobs, `_KQL_CL` tables, the 12-year range, the one-hour limit, the schedule options, 100 jobs and 5 at once, and the uses.

---

Previous: [What to log and why](14-01_log-sources.md) (Lesson 14.1)

[Module 14 overview](00_Module_overview.md)

Next: [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3)

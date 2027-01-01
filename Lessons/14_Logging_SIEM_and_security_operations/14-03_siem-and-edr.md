# Lesson 14.3: SIEM, EDR, NDR and XDR

Module 14: Logging, SIEM and security operations · about 355 minutes · status: reviewed · facts checked 2026-11-14

## Why this matters

Security teams buy tools by acronym: SIEM, EDR, NDR, XDR. Vendors blur the lines on purpose, because each wants to be the one product you need. The result is common and expensive: an organization with an excellent endpoint tool that can't see the identity provider, or a SIEM full of firewall logs and nothing from laptops, or three consoles that each show one third of an attack and nobody who looks at all three.

The real question isn't which acronym to buy. It's what each kind of tool can see, what it can't, and how their views are joined so an analyst sees the whole intrusion. This lesson answers that with one made-up intrusion at Northstar, seen through three sensors. Then it shows what a SIEM actually does with events, and how to stand one up in your own lab with free software.

## Before you start

This lesson builds on these:

- Normalized events, event time and source health, from [The collection pipeline](14-02_log-pipeline.md) (Lesson 14.2), and log sources and the coverage matrix, from [What to log and why](14-01_log-sources.md) (Lesson 14.1).
- Managed devices, from [Trust zones and management paths](../13_Security_architecture_and_resilience/13-02_trust-zones.md) (Lesson 13.2), where EDR was first mentioned and this lesson was promised.
- IDS and IPS, Suricata alerts and alert fatigue, from [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6).
- Sysmon and Microsoft Defender Antivirus, from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5) and [Endpoint protection and application control](../07_Windows/07-06_endpoint-protection.md) (Lesson 7.6).
- DHCP leases, which map IP addresses to machines, from [DHCP, ICMP and NTP](../05_Core_network_services/05-02_dhcp-icmp-ntp.md) (Lesson 5.2), and beacons, from [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6).
- The SACL rule for event 4662, from [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7), and the lab domain controller from Mission 11 Part 2, which the identity section reads.
- Your terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. The worked examples need `python3` and `jq`. If `jq --version` fails, install jq first (about 64 kB); it's the same tool as in [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3). The Wazuh server near the end is the one exception: it runs in its own lab VM, as that section explains, and Try it Parts 6 to 9 need a computer with 24 GB of memory; 16 GB is tight. Parts 7 and 8 reuse the recordings in `~/m14lab/process-tree` from [What to log and why](14-01_log-sources.md) (Lesson 14.1). The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3, jq 1.7.1) in November 2026.

This installs software and changes your system: run it only in WSL2 or the lab guest.

**Linux**
```
# Install jq
sudo apt install jq
```

## What you'll be able to do

- Explain what a SIEM, EDR, NDR and XDR each collect, what they can do, and what each can't see.
- Show, for one intrusion, which steps each sensor recorded and how a combined timeline tells the whole story.
- Explain how a SIEM rule engine turns events into alerts with severity levels.
- Stand up a Wazuh server in a lab VM, enroll an agent, and work its alert queue: find planted events, tune a noisy rule and save your searches.
- Explain what an identity threat detection sensor such as Microsoft Defender for Identity reads on a domain controller, and check whether a domain controller writes the events and audit entries it needs.

## SIEM, EDR, NDR and XDR

### The problem

No single vantage point sees everything. An endpoint agent sees processes but not other machines. A network sensor sees traffic but not which program sent it, and often can't read encrypted content. The identity provider sees sign-ins but nothing that happens afterward. Each tool category exists because it sees something the others can't.

### Four tool categories

A **security information and event management (SIEM)** system is an application that collects security data from many sources, normalizes and stores it, and lets analysts search, correlate and alert on it in one place. NIST's glossary describes a SIEM tool as an application that gathers security data from information system components and presents it as actionable information through a single interface. Everything in [What to log and why](14-01_log-sources.md) (Lesson 14.1) and [The collection pipeline](14-02_log-pipeline.md) (Lesson 14.2) (sources, forwarders, normalization, hot storage, health) feeds a SIEM. Its strength is breadth: it can hold identity, endpoint, network, cloud and application logs side by side. Its weakness is that it only knows what it's sent, and what it's sent is often summarized.

**Endpoint detection and response (EDR)** is security software on each endpoint that records detailed activity (processes, command lines, file, registry and network events), detects suspicious behavior, sends it to a central console, and lets responders act remotely, for example by isolating the device from the network or stopping a process. It goes further than the antivirus from [Endpoint protection and application control](../07_Windows/07-06_endpoint-protection.md) (Lesson 7.6), which mainly blocks known-bad files: EDR keeps a record and gives you remote hands. It only sees devices it's installed on, so unmanaged laptops, printers, appliances and many servers are blind spots, and an attacker with administrator rights may try to disable it.

**Network detection and response (NDR)** is a system that analyzes network traffic, usually from taps or mirrored switch ports, to detect suspicious activity such as beaconing, unusual protocols and large transfers, and to support investigation with flow records (one summary line per connection: addresses, ports, start and end time, bytes each way) and sometimes full packets. Suricata and Zeek, from Module 6, are the open-source building blocks. NDR sees every device whose traffic passes its sensors, including ones with no agent (traffic between two machines that never crosses a monitored link stays invisible to it), but it usually sees an IP address, not a user or a program, and encryption hides content (though not timing, size and destination).

**Extended detection and response (XDR)** is a product approach that combines detection and response across several layers (typically endpoint, identity, email and cloud, and sometimes network) from one vendor or a tightly integrated set, with correlation into incidents and response actions built in. In practice XDR is less a new sensor than a SIEM-like correlation layer sold together with the vendor's own sensors. Its strength is integration out of the box; its trade-off is that sources outside the vendor's family are second-class.

None of these replaces the others. A typical mature design is EDR on every managed endpoint, NDR at key network points, identity and cloud logs, and a SIEM (or an XDR plus a SIEM) where it all meets.

### Worked example: one intrusion, three sensors

Here is a made-up intrusion at Northstar, written as what each sensor recorded. The attacker phished Jordan Lee's (`jlee`) password and triggered a push MFA prompt, which Jordan approved. Jordan then opened a malicious attachment on ws07, and later the attacker copied project files out. Each event has a `step` number so you can see which sensor recorded which part. Two names may be new: `powershell.exe -enc` runs a command passed in Base64, a common way to hide what it does, and `rclone.exe` is a legitimate tool for copying files to cloud storage that attackers often use to move stolen files out.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m14lab/siem-and-edr && cd ~/m14lab/siem-and-edr
# Write identity.jsonl: what the identity sensor saw of the intrusion (sample data)
cat > identity.jsonl <<'EOF'
{"time": "2026-11-05T09:14:09Z", "sensor": "identity", "step": 1, "host": "dc01", "user": "jlee", "what": "2 failed sign-ins from 203.0.113.50"}
{"time": "2026-11-05T09:14:40Z", "sensor": "identity", "step": 2, "host": "idp", "user": "jlee", "what": "sign-in succeeded from 203.0.113.50 after a push approval"}
EOF
# Write edr.jsonl: what the endpoint (EDR) sensor saw (sample data)
cat > edr.jsonl <<'EOF'
{"time": "2026-11-05T09:15:03Z", "sensor": "edr", "step": 3, "host": "ws07", "user": "jlee", "what": "outlook.exe started powershell.exe -enc ..."}
{"time": "2026-11-05T09:15:40Z", "sensor": "edr", "step": 4, "host": "ws07", "user": "jlee", "what": "powershell.exe connected to 198.51.100.77:443"}
{"time": "2026-11-05T09:52:10Z", "sensor": "edr", "step": 6, "host": "ws07", "user": "jlee", "what": "rclone.exe read 412 files from \\\\fs01\\arctic"}
EOF
# Write ndr.jsonl: what the network (NDR) sensor saw (sample data)
cat > ndr.jsonl <<'EOF'
{"time": "2026-11-05T09:15:40Z", "sensor": "ndr", "step": 4, "host": "10.20.30.71", "user": null, "what": "TLS to 198.51.100.77:443, SNI cdn-update.example, first time seen"}
{"time": "2026-11-05T09:45:41Z", "sensor": "ndr", "step": 5, "host": "10.20.30.71", "user": null, "what": "connections to 198.51.100.77 every 300 s (7 so far)"}
{"time": "2026-11-05T09:52:30Z", "sensor": "ndr", "step": 6, "host": "10.20.30.71", "user": null, "what": "1.9 GB uploaded to 198.51.100.77"}
EOF
# For each sensor's file, print which intrusion steps it sees
for f in identity edr ndr; do printf '%-9s sees steps %s\n' $f "$(jq -s -r '[.[].step] | unique | map(tostring) | join(",")' $f.jsonl)"; done
# Merge all three files in time order, one line each: time, sensor, host, what happened
jq -s -r 'sort_by(.time)[] | "\(.time[11:19])  \(.sensor | ascii_upcase | .[0:3])  \(.host)  \(.what)"' identity.jsonl edr.jsonl ndr.jsonl
```

```text
identity  sees steps 1,2
edr       sees steps 3,4,6
ndr       sees steps 4,5,6
09:14:09  IDE  dc01  2 failed sign-ins from 203.0.113.50
09:14:40  IDE  idp  sign-in succeeded from 203.0.113.50 after a push approval
09:15:03  EDR  ws07  outlook.exe started powershell.exe -enc ...
09:15:40  EDR  ws07  powershell.exe connected to 198.51.100.77:443
09:15:40  NDR  10.20.30.71  TLS to 198.51.100.77:443, SNI cdn-update.example, first time seen
09:45:41  NDR  10.20.30.71  connections to 198.51.100.77 every 300 s (7 so far)
09:52:10  EDR  ws07  rclone.exe read 412 files from \\fs01\arctic
09:52:30  NDR  10.20.30.71  1.9 GB uploaded to 198.51.100.77
```

How the two commands work. The `for` loop runs once per file name. `printf '%-9s ...'` prints the name padded to 9 characters so the columns line up, and `$(...)` inserts what the `jq` command prints. That `jq` uses `-s` to read every line of the file into one array, `[.[].step]` to collect the `step` numbers, `unique` to sort them and drop repeats, `map(tostring)` to turn each number into text, and `join(",")` to glue them with commas; `-r` prints the result without quotes. The second `jq` reads all three files into one array, `sort_by(.time)` orders the events, `[]` hands them on one at a time, and the string in double quotes builds each line: `\(...)` inserts a value, `.time[11:19]` takes characters 11 to 18 of the time, counting from 0 (the clock part, such as `09:14:09`), and `ascii_upcase | .[0:3]` turns the sensor name into three capitals.

The picture sets the three sensors' views side by side: one row per sensor, one column per step of the intrusion.

![Which of the six intrusion steps each sensor recorded. Identity saw steps 1 and 2, the failed sign-ins and the push-approved sign-in. EDR saw steps 3, 4 and 6: Outlook starting encoded PowerShell, PowerShell connecting to 198.51.100.77, and rclone reading 412 files. NDR saw steps 4, 5 and 6: the first TLS connection, the 300-second beacon and the 1.9 GB upload, but only as 10.20.30.71. Step 4 is the one both EDR and NDR saw, which is how a SIEM joins them.](assets/14-03-sensor-steps.svg)

The first three lines show each sensor's view on its own (`IDE` is the first three letters of "identity"):

- **Identity** saw how the attacker got in (steps 1 and 2: the failed sign-ins on the domain controller `dc01`, then the push sign-in at the identity provider, `idp`) and nothing after.
- **EDR** saw what ran on ws07 (steps 3, 4 and 6), including the program and the files. It didn't report the five-minute beacon pattern (step 5), which only shows up across many connections over time. Many EDR products, and Sysmon's network connection event (Event ID 3, off by default), can record every connection a process makes, so the raw material may be on the endpoint too; whether anything spots the rhythm depends on the product. In this example the EDR reported only the first connection, and NDR is the sensor built to analyze timing across all of them.
- **NDR** saw the traffic (steps 4, 5 and 6), including the beacon and the 1.9 GB upload, but only as `10.20.30.71`, with no user and no program.

The merged timeline, sorted by time, tells the whole story in eight lines: phished sign-in, malicious attachment, command channel, beacon, theft. Notice that step 4 appears twice, once from each side, which is how a SIEM joins the two views: the same destination at the same time. Real sensors' clocks rarely agree to the second (the clock offset from [DHCP, ICMP and NTP](../05_Core_network_services/05-02_dhcp-icmp-ntp.md) (Lesson 5.2)), so a real join allows a short window rather than demanding identical timestamps. Notice also the join an analyst still has to make by hand: NDR's `10.20.30.71` is EDR's `ws07`, which you'd confirm from the DHCP lease log from [DHCP, ICMP and NTP](../05_Core_network_services/05-02_dhcp-icmp-ntp.md) (Lesson 5.2). Adding that mapping automatically is called enrichment, and good SIEMs do it at ingestion.

### Check your understanding

1. Which sensor in the example could have been switched off by the attacker most easily once they had administrator rights on ws07, and which one would still have recorded the upload?
2. A vendor tells your manager their XDR replaces the SIEM. Explain what you'd ask about Northstar's firewall, portal export log and backup server, and why.
3. Explain to a colleague why the network sensor was the only tool that saw step 5, the beacon.

## Running a SIEM in the lab

### The problem

You can't learn a SIEM from slides. Analysts spend their shifts in one: searching, reading alerts, tuning noise. The free, open-source options are real products that companies run in production, but they're heavy, and installing one on the wrong machine (your only laptop, a VM with 2 GB of RAM) ends in frustration.

### What a SIEM does with each event

Underneath the dashboards, every SIEM runs the same loop on each incoming event:

1. **Decode** it: split the raw text into fields (the normalization from [The collection pipeline](14-02_log-pipeline.md) (Lesson 14.2)). The part of the SIEM that does this for one log format is called a decoder: it knows, for example, where the user name and source address sit in an SSH log line.
2. **Match** it against rules: conditions on fields, sometimes across several events.
3. **Assign a level** to each match: how important it is. Wazuh, for example, uses rule levels from 0 to 16, where level 0 means ignore.
4. **Store and index** the event and any alert, so analysts can search them. An **indexer** is the component that stores events and builds the search indexes that make queries fast; in Wazuh it's the Wazuh indexer.
5. **Show and notify:** dashboards, alert queues, and messages for the highest levels.

Rules aren't the only way a SIEM finds trouble. A rule is fixed logic someone wrote in advance; a correlation rule is a rule that joins several events within a time window, such as "failed sign-ins, then a success, from the same address within five minutes". Analytics are the other family: the system learns what's normal for a user, host or network and flags what stands out, such as a destination never seen before or connections at a suspiciously regular interval. Rules are easy to explain and test but only catch what someone thought of; analytics can catch the unexpected but raise more false positives and are harder to explain to whoever has to act on them. Module 15 teaches rule writing with Sigma.

### Worked example: a teaching rule engine

This teaching tool does steps 2 and 3 of that loop: it matches each event's `what` field against a short list of rules and writes an alert with the rule's level, in the style of a Wazuh alert. The five rules and their IDs are made up for this lesson.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/siem-and-edr
# Write rules.json: five detection rules, each a level and a pattern to look for (sample rules)
cat > rules.json <<'EOF'
[
 {"id": 100100, "level": 5,  "description": "Failed sign-ins",                    "field": "what", "match": "failed sign-in"},
 {"id": 100110, "level": 10, "description": "Office app started PowerShell",       "field": "what", "match": "(outlook|winword|excel)\\.exe started powershell"},
 {"id": 100120, "level": 8,  "description": "Regular connections to one address",  "field": "what", "match": "every \\d+ s"},
 {"id": 100130, "level": 12, "description": "Large upload to an outside address",  "field": "what", "match": "[0-9.]+ GB uploaded"},
 {"id": 100140, "level": 3,  "description": "TLS to a destination seen for the first time", "field": "what", "match": "first time seen"}
]
EOF
# Write minisiem.py: matches every event against every rule and writes one alert per match
cat > minisiem.py <<'EOF'
#!/usr/bin/env python3
"""A teaching SIEM rule engine: match events against rules and write alerts with a level
(0 to 16, as in Wazuh). Usage: minisiem.py RULES.json EVENTS.jsonl [EVENTS.jsonl ...]"""
import json, re, sys

rules = json.load(open(sys.argv[1]))
events = [json.loads(l) for f in sys.argv[2:] for l in open(f)]
for e in sorted(events, key=lambda e: e['time']):
    for r in rules:
        if re.search(r['match'], str(e.get(r['field'], '')), re.I):
            print(json.dumps({'time': e['time'], 'rule': r['id'], 'level': r['level'],
                              'description': r['description'], 'host': e['host'], 'sensor': e['sensor']}))
EOF
# Run the rules over all three sensors and save the alerts
python3 minisiem.py rules.json identity.jsonl edr.jsonl ndr.jsonl > alerts.jsonl
# Print each alert: time, level, rule, host, description
jq -r '"\(.time[11:19])  level \(.level | tostring | (" " * (2 - length)) + .)  \(.rule)  \(.host)  \(.description)"' alerts.jsonl
# Count the alerts at level 10 and above, and below
jq -s -r 'group_by(.level >= 10)[] | "\(if .[0].level >= 10 then "level 10 and above" else "below level 10" end): \(length)"' alerts.jsonl
```

```text
09:14:09  level  5  100100  dc01  Failed sign-ins
09:15:03  level 10  100110  ws07  Office app started PowerShell
09:15:40  level  3  100140  10.20.30.71  TLS to a destination seen for the first time
09:45:41  level  8  100120  10.20.30.71  Regular connections to one address
09:52:30  level 12  100130  10.20.30.71  Large upload to an outside address
below level 10: 3
level 10 and above: 2
```

Eight events produced five alerts. Two reached level 10 or higher, the kind a SOC usually pages someone for: Office starting PowerShell at 09:15, and the 1.9 GB upload at 09:52. Three things are worth noticing, because they're what [Alert triage and the SOC workflow](14-04_alert-triage.md) (Lesson 14.4) and Module 15 are about:

- **The 09:15 alert was the moment to act.** It came 37 minutes before the upload. A SOC that triaged it promptly could have isolated ws07 with EDR before the project files left (the command channel was already open by 09:15:40).
- **The successful sign-in after the failures raised no alert at all.** No rule looks at the *sequence* "failures, then success, from the same outside address." That's a correlation rule, and it's exactly what [Searching and correlating events](../15_Detection_engineering/15-01_event-search.md) (Lesson 15.1) teaches.
- **The alerts name `ws07` and `10.20.30.71` separately.** An analyst sees what looks like two hosts unless the SIEM enriches IP addresses with hostnames.

How the code works.

- `sys.argv` is the list of command-line arguments, so `sys.argv[1]` is the rules file and `sys.argv[2:]` is every events file after it.
- `json.load(open(sys.argv[1]))` reads the whole rules file as one JSON array.
- The next line is a list comprehension with two `for` parts: for each events file, for each line in it, `json.loads` turns that one line into a dictionary.
- `sorted(events, key=lambda e: e['time'])` orders the events by their `time` text, which works because every time is written the same way, in UTC.
- For each event, every rule is tried: `e.get(r['field'], '')` fetches the field, and `re.search(pattern, text, re.I)` looks for the rule's regular expression anywhere in that text, ignoring case. Each match prints one alert with `json.dumps`.
- In `rules.json` the patterns have doubled backslashes (`\\.`, `\\d`) because JSON uses the backslash for its own escapes; after JSON is read, Python's `re` sees `\.` (a literal dot) and `\d` (a digit).
- In the first `jq` command, `(" " * (2 - length)) + .` pads one-digit levels with a space so the columns line up.
- The second uses `-s` to read all alerts into one array, `group_by(.level >= 10)` to split them into the group where that test is false and the group where it's true, and `length` to count each group.

Where this teaching engine differs from a real SIEM matters, so don't carry these shortcuts over:

- **It matches text, not fields.** It runs a regular expression over `what`, a sentence the sensor already wrote, and some of those sentences are already summaries ("2 failed sign-ins"). A real SIEM first decodes the raw log into fields such as user, source address and program, and its rules test those fields. Wazuh rules, for example, compare a regular expression with a field a decoder extracted.
- **It has no memory between events.** Each event is judged alone, so it can't count. Real rule languages can: in Wazuh, the `frequency` and `timeframe` options make a rule fire only after a match has happened a set number of times within a set number of seconds, and `same_srcip` adds that the source address must be the same. That's how a real SIEM writes "many failures, then a success, from one address".
- **It prints every match, whatever the level.** In Wazuh a level 0 rule raises no alert, and by default levels below 3 aren't written as alerts either (the `log_alert_level` setting is 3). The teaching engine prints level 0 matches too, so you filter them out yourself, as part 3 of Try it does.

### A real SIEM in your lab: Wazuh

Wazuh is a free, open-source security platform with a SIEM and endpoint agents. It has three central components: the Wazuh indexer (storage and search), the Wazuh server (decoders, rules and agent management; its main service is called the manager) and the Wazuh dashboard (the web interface). Agents are installed separately on the machines you want to monitor, and each agent sends its host's logs to the server.

Plan the VM honestly. Wazuh asks for 4 CPU cores, 8 GB of RAM and 50 GB of storage for the central components, whichever way you install them. If your computer has less than 24 GB of memory (16 GB is tight), use the teaching engine above and *Wazuh in depth: detection*'s supplied files. Security Onion (version 3) is the alternative if you prefer network monitoring: its Eval mode, the smallest install that watches live traffic, needs 4 CPU cores, 8 GB of RAM, 200 GB of storage and two network interfaces. Its Import mode, which only analyzes capture files you upload, needs 2 CPU cores, 4 GB of RAM, 100 GB and one interface, and Try it Part 8 of [Alert triage and the SOC workflow](14-04_alert-triage.md) (Lesson 14.4) uses it.

There are two ways to get the central components onto one lab machine. Neither belongs in your WSL2 terminal: Wazuh needs its 8 GB to itself and runs three long-lived services that other machines must reach, while WSL2 shares your PC's memory and sits behind its network.

The first way is the prebuilt virtual machine, and it's the one this course ran. Wazuh publishes an OVA file, a packaged VM that VirtualBox imports with File > Import Appliance. It holds Amazon Linux 2023 with the indexer, server and dashboard already installed. The course ran 4.14.5 and 4.14.10 in VirtualBox 7.2 on a Windows 11 host on November 14, 2026, with the same counts and rule IDs. Download the newest 4.14.x (about 5.6 GB) from [Wazuh's 4.14 virtual machine page](https://documentation.wazuh.com/4.14/deployment-options/virtual-machine/virtual-machine.html), not 5.0, and check the file against the SHA512 checksum published beside it before you import it. Wazuh 5.0, released on December 15, 2026, doesn't load custom rules written for 4.x, so this course's rules won't work there. On a server you already have, `sudo /var/ossec/bin/wazuh-control info` prints the version.

Four facts about the prebuilt VM decide how you run it safely:

- **Its passwords are public.** Every copy ships with the console account `wazuh-user` (password `wazuh`) and the dashboard account `admin` (password `admin`). Wazuh's own page warns about this. Anyone who can reach the VM can sign in.
- **It ships with a bridged network adapter,** which puts it on your home network, where every phone and television can reach that sign-in page. Change it before the first start: in VirtualBox, Settings > Network > Adapter 1 > Attached to: Host-only Adapter. A host-only network exists only between your PC and its VMs. The course's VM sits on VirtualBox's default host-only network, 192.168.56.0/24, at 192.168.56.106, and every command below uses that address. Yours may differ: sign in on the VM's console and run `ip -br a` to read it, then use your address wherever you see 192.168.56.106.
- **A host-only VM has no internet access.** The lab doesn't need any. The server's log may complain that it can't download its vulnerability feed; nothing in this lesson uses the feed. It also can't reach a time server, which matters more: the fresh import's clock was 12 seconds behind the PC's within ten minutes of its first start. Every alert is stamped with the server's clock, so Try it reads the time from the server whenever it needs one.
- **Wazuh's page asks for two VirtualBox settings:** set the Graphics Controller to VMSVGA (other controllers can freeze the VM's window; the fresh import arrived set to VBoxVGA), and enable "Hardware Clock in UTC Time" under Settings > System > Motherboard (the fresh import arrived with it on), because a drifting clock stamps your alerts with the wrong time ([The collection pipeline](14-02_log-pipeline.md) (Lesson 14.2)).

Take a VirtualBox snapshot as soon as the VM has started cleanly once, so that you can return to a working SIEM in a minute.

The second way is Wazuh's installation assistant, a script that installs the same three components on a fresh Ubuntu 22.04 or 24.04 VM. These steps weren't run for this course, so no output is shown; you'll see your own.

This runs a downloaded script as root and installs three services that listen on the network. Run it only in a disposable lab VM after taking a snapshot, never on your own computer or in WSL.

**Linux**

```
# Download the installation assistant
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
# Read the script before you run it (press q to leave)
less wazuh-install.sh
# Install the server, indexer and dashboard on this one machine (-a)
sudo bash ./wazuh-install.sh -a
# Print the passwords the installer generated
sudo tar -O -xvf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt
```

The first command downloads the installation assistant, and `less` lets you read what you are about to run as root before you run it. The third command installs the indexer, server and dashboard on this one machine; it takes several minutes and prints the `admin` password in its summary at the end. The last command prints all generated passwords from the archive the installer created; store them somewhere safe and delete the archive when you're done. This route gives you generated passwords instead of public ones, which is its advantage. To remove Wazuh later, run the installation assistant again with `-u`.

Either way, you then open `https://<the VM's address>` in a browser on your PC, accept the self-signed certificate warning (expected in a lab) and sign in as `admin`.

An agent talks to the server on two TCP ports: 1515 once, to enroll (the server issues the agent a key and an ID), and 1514 from then on, to send events. One rule causes most failed installs: the server must be the same version as the agent or newer. On the day of the course's run the package repository offered agent 4.14.10 while the server was 4.14.5, so the install command had to name the version.

### Worked example: one evening in a Wazuh queue

This is the course's own run on November 14, 2026: the 4.14.5 server described above, with one agent in WSL2 Ubuntu 24.04 (named `nslab-wsl`) and one in the Windows 11 lab VM that already runs Sysmon with the published configuration from [What to log and why](14-01_log-sources.md) (Lesson 14.1) (named `nslab-win`). Try it has you build the Linux half yourself, command by command. Read this first for the four habits it shows: check who is reporting, read the queue by level but trust evidence over level, test a rule before you deploy it, and tune narrowly.

**Who is reporting.** On the Wazuh VM, the server lists its agents:

**Linux**

```bash
# On the Wazuh VM: list the agents the server knows (-l) and keep the server and lab lines
sudo /var/ossec/bin/agent_control -l | grep -E "server|nslab"
```

```text
   ID: 000, Name: wazuh-server (server), IP: 127.0.0.1, Active/Local
   ID: 002, Name: nslab-wsl, IP: any, Active
   ID: 003, Name: nslab-win, IP: any, Disconnected
```

Agent 000 is the server watching itself. The Windows VM had been shut down by then, and the server says so. This is the silent-source check from [The collection pipeline](14-02_log-pipeline.md) (Lesson 14.2) with a real tool: an agent that shows Disconnected sends you nothing, and no alert about its host means nothing at all.

**The queue from a clean Windows machine.** The Windows agent ran for about five minutes on a freshly installed, updated Windows 11 with nothing on it but Sysmon, the Wazuh agent and two harmless test actions. It produced 238 alerts. The server writes every alert as one JSON object per line to `/var/ossec/logs/alerts/alerts.json`; copied to the Linux terminal (Try it shows how), `jq` can count that file the same way the dashboard does. These are the rules at level 5 and above, highest level first:

**Linux**

```bash
# Count the Windows agent's alerts by level, rule and description, highest level first, top 14 (sort -k2,2nr = by level, numeric, descending)
jq -r 'select(.agent.name == "nslab-win") | "\(.rule.level) \(.rule.id) \(.rule.description)"' alerts.json | sort | uniq -c | sort -k2,2nr -k1,1nr | head -14
```

```text
     11 15 92213 Executable file dropped in folder commonly used by malware
     11 12 61618 Sysmon - Suspicious Process - svchost.exe
      2 12 92057 Powershell.exe spawned a powershell process which executed a base64 encoded command
      1 12 61634 Sysmon - Suspicious Process - taskhost.exe
      1 12 61638 Sysmon - Suspicious Process - dllhost.exe
      1 12 92058 Application Compatibility Database launched
      3 10 61110 Multiple System error events
      2 8 60109 User account enabled or created
      1 8 60110 User account changed
      1 8 60111 User account disabled or deleted
     64 6 92217 Executable dropped in Windows root folder
      2 6 92200 Scripting file created under Windows Temp or User folder
     27 5 61102 Windows System error event
      2 5 60160 Domain Users Group Changed
```

The columns are count, level, rule ID and description. Level 15 is one step from the top of Wazuh's scale, and Wazuh's own rules classification describes it as a severe attack with "No chances of false positives". There are eleven of them on a machine nobody attacked. Reading the events under the alerts settles it: all eleven are `powershell.exe` writing a file named like `__PSScriptPolicyTest_XXXXXXXX.XXX.ps1` into the signed-in user's `AppData\Local\Temp` folder. PowerShell creates and deletes such a file by itself when it starts, to test which application control policy applies to scripts. The rule matched "a script appeared in Temp", which malware also does, so the rule is reasonable and these eleven alerts are false positives. The 64 alerts for rule 92217 are the same story: 62 of them are `UpdatePlatform.exe`, Microsoft Defender's own updater, unpacking Defender's files under `C:\Windows\SystemTemp`.

The two test actions are in the queue as well, lower down than the noise. Rule 92057 fired twice at level 12 for a PowerShell started with `-EncodedCommand` (the encoded text was `Write-Output 'northstar-seed'`), and rule 60109 fired at level 8 for a local account named `nslab-seed`, created and deleted two seconds later. An analyst who worked this queue strictly from the top would spend the first half hour on Defender and PowerShell housekeeping. A rule's level is its author's guess about how bad a match usually is. It isn't a verdict on your event. *Alert triage and the SOC workflow* turns that into a triage method.

**Test a rule before you deploy it.** Wazuh's own rules live in `/var/ossec/ruleset/rules/` and are replaced on every upgrade, so your rules go in `/var/ossec/etc/rules/local_rules.xml`, with IDs from 100000 to 120000, the range Wazuh reserves for custom rules. The recordings from [What to log and why](14-01_log-sources.md) (Lesson 14.1) are Sysmon events stored as JSON, and Wazuh's JSON decoder turns every key into a field, so a rule can test `Channel`, `EventID` or `TargetObject` directly. This rule looks for the registry change that [What to log and why](14-01_log-sources.md) (Lesson 14.1)'s `tree.py` mapped to ATT&CK T1685.001, the Event Log service being set to Disabled:

```xml
<group name="nslab,replay,sysmon,">

  <rule id="100200" level="3">
    <decoded_as>json</decoded_as>
    <field name="Channel">^Microsoft-Windows-Sysmon/Operational$</field>
    <description>Replayed Sysmon event $(EventID) on $(Hostname)</description>
  </rule>

  <rule id="100201" level="12">
    <if_sid>100200</if_sid>
    <field name="EventID">^13$</field>
    <field name="TargetObject" type="pcre2">(?i)\\Services\\EventLog\\Start$</field>
    <field name="Details">0x00000004</field>
    <description>Event Log service start type set to Disabled by $(Image)</description>
  </rule>

</group>
```

Rule 100200 is the parent: any JSON event whose `Channel` is the Sysmon log becomes a level 3 alert, which makes every replayed event searchable. Rule 100201 is its child: `<if_sid>` means "only look at events that already matched rule 100200", and all three `<field>` tests must then be true. `$(Image)` copies a field's value into the alert's description. The tool `wazuh-logtest` runs one log line through the decoders and rules and shows each phase, without creating an alert and without a restart. Given one event from the recording, it printed this (the long event line and some decoded fields are cut here):

```text
**Phase 2: Completed decoding.
	name: 'json'
	Channel: 'Microsoft-Windows-Sysmon/Operational'
	Details: 'DWORD (0x00000004)'
	EventID: '13'
	Hostname: 'Pedro01'
	Image: 'C:\Users\IT01-Pedro\Downloads\payload.exe'
	TargetObject: 'HKLM\System\CurrentControlSet\Services\EventLog\Start'
	UtcTime: '2022-08-04 14:51:04.726'
**Phase 3: Completed filtering (rules).
	id: '100201'
	level: '12'
	description: 'Event Log service start type set to Disabled by C:\Users\IT01-Pedro\Downloads\payload.exe'
	groups: '['nslab', 'replay', 'sysmon']'
	firedtimes: '1'
	mail: 'True'
**Alert to be generated.
```

Phase 2 is the decode step and phase 3 the match step from the loop above. The same session was given a second Event 13 from the recording, in which `svchost.exe` sets a different value that also ends in `\Start`. That one stopped at rule 100200, level 3, which is the proof that the child rule is narrow enough. The first draft of rule 100201 also carried a `<mitre>` block naming T1685.001, and logtest answered with `WARNING: Mitre Technique ID 'T1685.001' not found in database.` Wazuh 4.14.5 ships an older copy of ATT&CK, from before that ID replaced T1562.002 in April 2026, so the block was removed. A SIEM's built-in mappings age like everything else: check them against the current ATT&CK site before you quote them in a report.

**Tune narrowly.** The WSL2 agent raised this alert a few minutes after it was installed, at level 7:

```text
ossec: output: 'df -P': /dev/sdb             99148     99148          0     100% /usr/src/linux-headers-6.18.58.1-microsoft-standard-WSL2
```

The agent runs `df -P` on a timer, and Wazuh's rule 531 alerts when any line of the output shows a `/dev/` device at 100%. This mount is a small read-only image that WSL2 attaches for kernel headers, and a read-only image is always exactly full. The alert is true and useless, and rule 531 would repeat it every two hours for as long as the agent runs. There are three ways to make it stop, and only one is right. Editing rule 531 in the ruleset folder is lost at the next upgrade. Setting the whole rule to level 0 silences the day a real disk fills, which is the day you wanted it. The third way is a child rule that matches only this mount and assigns level 0:

```xml
<group name="nslab,tuning,">

  <rule id="100210" level="0">
    <if_sid>531</if_sid>
    <match>/usr/src/linux-headers-</match>
    <description>WSL2 kernel headers mount is read-only and always full: not alerted</description>
  </rule>

</group>
```

`<match>` tests the raw log text, where `<field>` tests one decoded field. Logtest then got two lines: the real one above, and a made-up one in which the root filesystem `/` is at 100%. It answered:

```text
	id: '100210'
	level: '0'
	description: 'WSL2 kernel headers mount is read-only and always full: not alerted'
	id: '531'
	level: '7'
	description: 'Partition usage reached 100% (disk space monitor).'
**Alert to be generated.
```

The noisy line now stops at level 0 and raises nothing, and a full root disk still alerts at level 7. Testing both the line you want gone and a line you want kept is what separates tuning from switching a detection off. A new or changed rule takes effect when the manager restarts (`sudo systemctl restart wazuh-manager`); logtest reads the rule files fresh each time it starts, which is why it can test before that.

### Check your understanding

4. In the teaching rule engine, why wasn't the successful sign-in at 09:14:40 alerted, and what kind of rule would catch it?
5. What do the Wazuh indexer, server and dashboard each do?
6. A classmate with an 8 GB laptop wants to install a full SIEM stack this week. Explain the realistic way for them to practice.

## Identity threat detection

### The problem

The attacks on Active Directory from [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7) (Kerberoasting, DCSync, golden tickets) travel as Kerberos, NTLM, LDAP and replication traffic to the domain controllers. An EDR sees the tool on a workstation, a SIEM sees whatever events the domain controllers write, and neither reads the domain controllers' traffic. **Identity threat detection** is the category of tool that does: a sensor on the identity servers that watches authentication and directory activity and alerts on attacks against the directory.

### What Defender for Identity watches

Microsoft's product is **Microsoft Defender for Identity**, which replaced Advanced Threat Analytics (ATA; extended support ended January 13, 2026). Its sensor is installed on every domain controller, and on AD FS, AD CS and Entra Connect servers. On a domain controller it reads the server's own network traffic with deep packet inspection, the Windows events it needs, and Event Tracing for Windows (ETW). Analysis runs in Microsoft's cloud, and alerts land in the Microsoft Defender portal beside endpoint and email alerts.

A few of its alerts, with Microsoft's IDs, map onto Module 11: *Suspected DCSync attack* (2006), *Suspected AS-REP Roasting attack* (2412), *Suspected Golden Ticket usage (encryption downgrade)* (2009), *Suspicious additions to sensitive groups* (2024) and *Honeytoken authentication activity* (2014). Some detections first learn what normal looks like and raise nothing during a **learning period**, a month for at least one reconnaissance detection.

It needs an E5-level or standalone Microsoft license and a cloud tenant, so the course lab can't run it. What the lab can check is what every identity sensor and every SIEM depends on: whether the domain controller writes the events at all.

### What the sensor needs from the domain controller

Microsoft's page "Configure audit policies for Windows event logs" asks for these advanced audit policy subcategories ([Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5)) on domain controllers, Success and Failure:

| Subcategory | Events the sensor uses |
|---|---|
| Credential Validation | 4776 |
| Computer Account Management | 4741, 4743 |
| Distribution Group Management | 4753, 4763 |
| Security Group Management | 4728, 4729, 4730, 4732, 4733, 4756, 4757, 4758 |
| User Account Management | 4726 |
| Directory Service Changes | 5136 |
| Security System Extension | 4697 |
| Directory Service Access | 4662 |

Only Credential Validation, User Account Management and Directory Service Access have failure events. Event 4662 also needs the domain object's SACL to ask for it, [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7)'s two-part rule: Everyone, Success, write access, one entry for each of six kinds of object below the domain (users, groups, computers, group managed, managed and, with a Windows Server 2025 domain controller, delegated managed service accounts). NTLM details (8004) need three "Restrict NTLM" audit settings. None of this is product-specific: 5136, "A directory service object was modified", and 4697, "A service was installed in the system", are what any SIEM rule needs too.

### Worked example: is the lab domain controller ready?

Both scripts only read. Run them in an elevated Windows PowerShell on the domain controller from Mission 11 Part 2. The run shown was on the course's DC01 (Windows Server 2025), restored from a snapshot, on December 9, 2026. The first block writes `mdicheck.ps1`, which compares the audit policy with the table:

On the domain controller:

**Windows PowerShell**

```powershell
# On the domain controller: make this lesson's folder in your profile and work in it
New-Item -ItemType Directory -Force "$HOME\m14-identity" | Out-Null; Set-Location "$HOME\m14-identity"
# Write mdicheck.ps1: compares this DC's audit policy with what Defender for Identity's audit page asks for
@'
# What the page asks for: subcategory, the events it gives the sensor, and whether Failure is wanted as well
$need = @(
  @('Credential Validation',         '4776',                                    $true),
  @('Computer Account Management',   '4741 4743',                               $false),
  @('Distribution Group Management', '4753 4763',                               $false),
  @('Security Group Management',     '4728 4729 4730 4732 4733 4756 4757 4758', $false),
  @('User Account Management',       '4726',                                    $true),
  @('Directory Service Changes',     '5136',                                    $false),
  @('Security System Extension',     '4697',                                    $false),
  @('Directory Service Access',      '4662',                                    $true)
)
# Read every subcategory's setting once, as CSV (/r), into a table keyed by its name
$now = @{}
auditpol /get /category:* /r | ConvertFrom-Csv | ForEach-Object { $now[$_.Subcategory] = $_.'Inclusion Setting' }
foreach ($n in $need) {
  $set = $now[$n[0]]
  # GAP: no Success at all; PART: Success, but Failure is wanted too; OK: everything asked for
  if ($set -notmatch 'Success') { $v = 'GAP' } elseif ($n[2] -and $set -ne 'Success and Failure') { $v = 'PART' } else { $v = 'OK' }
  '{0,-4} {1,-30} {2,-20} {3}' -f $v, $n[0], $set, $n[1]
}
'@ | Set-Content -Encoding ASCII mdicheck.ps1
```

`auditpol /get /category:* /r` prints every setting as CSV, and `ConvertFrom-Csv` turns each line into an object, so `$_.'Inclusion Setting'` is the setting. GAP means no Success; PART means Success where failure events also exist (`$n[2]`). Run it:

**Windows PowerShell**

```powershell
# Run it
.\mdicheck.ps1
```

Output:

```text
PART Credential Validation          Success              4776
OK   Computer Account Management    Success              4741 4743
GAP  Distribution Group Management  No Auditing          4753 4763
OK   Security Group Management      Success              4728 4729 4730 4732 4733 4756 4757 4758
PART User Account Management        Success              4726
GAP  Directory Service Changes      No Auditing          5136
GAP  Security System Extension      No Auditing          4697
PART Directory Service Access       Success              4662
```

Three subcategories write nothing: no distribution group changes, no 5136 record of what changed in an object, no 4697 for a service installed on the domain controller. The PART lines lose failures, such as failed credential validations from password guessing.

The second script reads the domain object's SACL. An audit entry names its object class by GUID, so it maps every class in the schema to its name first. `InheritanceType` `None` means the domain object only; `All` means everything below it too:

**Windows PowerShell**

```powershell
# Write saclcheck.ps1: lists the domain object's audit entries (its SACL) and checks the six object types the page names
@'
# The domain's distinguished name and the schema's, to look up the six classes
$dn = (Get-ADDomain).DistinguishedName
$schema = (Get-ADRootDSE).schemaNamingContext
$classes = 'user', 'group', 'computer', 'msDS-GroupManagedServiceAccount', 'msDS-ManagedServiceAccount', 'msDS-DelegatedManagedServiceAccount'
# Every class in this forest's schema, its schemaIDGUID mapped to its name (audit entries name classes by GUID)
$name = @{}
Get-ADObject -SearchBase $schema -LDAPFilter '(objectClass=classSchema)' -Properties lDAPDisplayName, schemaIDGUID |
  ForEach-Object { $name[([guid]$_.schemaIDGUID).ToString()] = $_.lDAPDisplayName }
# The domain object's audit entries (-Audit), read through the AD: drive
$rules = @((Get-Acl -Audit -Path "AD:\$dn").Audit)
"audit entries on the domain object: $($rules.Count)"
$all = '00000000-0000-0000-0000-000000000000'
foreach ($r in $rules) {
  # The all-zero GUID means the entry is for every object type
  $t = $r.InheritedObjectType.ToString()
  $for = if ($t -eq $all) { '(all)' } elseif ($name[$t]) { $name[$t] } else { $t }
  '{0,-22} {1,-8} {2,-5} {3,-20} {4}' -f $r.IdentityReference, $r.AuditFlags, $r.InheritanceType, $for, $r.ActiveDirectoryRights
}
# The page's test: an Everyone, Success entry that reaches child objects of that class and audits a write
foreach ($c in $classes) {
  $hit = $rules | Where-Object { "$($_.IdentityReference)" -eq 'Everyone' -and "$($_.AuditFlags)" -match 'Success' -and
    "$($_.InheritanceType)" -ne 'None' -and "$($_.ActiveDirectoryRights)" -match 'Write|GenericAll' -and
    ($name[$_.InheritedObjectType.ToString()] -eq $c -or $_.InheritedObjectType.ToString() -eq $all) }
  '{0,-36} {1}' -f $c, $(if ($hit) { 'covered' } else { 'NOT covered' })
}
'@ | Set-Content -Encoding ASCII saclcheck.ps1
```

Run it:

**Windows PowerShell**

```powershell
# Run it
.\saclcheck.ps1
```

Output:

```text
audit entries on the domain object: 5
Everyone               Success  None  (all)                WriteProperty, WriteDacl, WriteOwner
BUILTIN\Administrators Success  None  (all)                ExtendedRight
NSLAB\Domain Users     Success  None  (all)                ExtendedRight
Everyone               Success  All   organizationalUnit   WriteProperty
Everyone               Success  All   organizationalUnit   WriteProperty
user                                 NOT covered
group                                NOT covered
computer                             NOT covered
msDS-GroupManagedServiceAccount      NOT covered
msDS-ManagedServiceAccount           NOT covered
msDS-DelegatedManagedServiceAccount  NOT covered
```

Three entries apply only to the domain object, among them the extended-rights entries a DCSync detection needs ([Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7)). Two reach down, but only to organizational units. Nothing audits writes to users, groups, computers or service accounts, so even with Directory Service Access on, changing an account writes no 4662. Fixing both is a Tier 0 change, not a read: an audit policy GPO on the Domain Controllers OU and six SACL entries, as Microsoft's page describes; then rerun the scripts.

### Check your understanding

7. Defender for Identity's sensor uses three kinds of data on a domain controller. Which one can no audit policy setting give a SIEM?
8. On the lab domain controller Directory Service Access was set to Success, yet a change to a user's attributes writes no 4662. Why?
9. Why does a GAP on Directory Service Changes matter even to an organization that will never buy Defender for Identity?

## Common mistakes

**Buying by acronym instead of by visibility.** EDR, NDR, a SIEM and XDR each see different things. Map them against your coverage matrix from [What to log and why](14-01_log-sources.md) (Lesson 14.1) and buy for the gaps.

**Assuming EDR covers every machine.** EDR only sees devices it's installed on and running on. Track agent coverage and health, and use network and identity sources for what agents can't reach. Check that the domain controllers write the identity events too: the lab's wrote no 5136 or 4697.

**Sending everything to the SIEM with no rules or owners.** A SIEM full of unread events is an expensive archive. Start from questions and a few high-value detections, give alerts levels, and make sure someone works the queue.

**Leaving IPs and hostnames unjoined.** Network tools report addresses; endpoint tools report hostnames; identity tools report users. Enrich events at ingestion (DHCP leases, asset inventory, directory) so one search finds all three.

**Silencing a whole rule to quiet one source.** Setting a noisy rule to level 0 also hides the day it matters. Add a narrow child rule for the one benign pattern, and test both a line you want gone and a line you want kept.

## Try it

Parts 1 to 5 take about 45 minutes, run as your ordinary user in WSL2 or the lab guest and change nothing outside the lab folder. Parts 6 to 9 are the required Wazuh lab: three to four hours, a lab VM for the server, and `sudo` in WSL2 for the agent. Part 10 adds a Windows agent if you have the Windows lab VM from [What to log and why](14-01_log-sources.md) (Lesson 14.1).

**Before you start.** Work in the lab folder and check that the worked-example files are there.

**Linux**

```bash
# Move into the lab folder and list its files
cd ~/m14lab/siem-and-edr && ls
```

```text
alerts.jsonl
edr.jsonl
identity.jsonl
minisiem.py
ndr.jsonl
rules.json
```

You need `identity.jsonl`, `edr.jsonl`, `ndr.jsonl`, `rules.json` and `minisiem.py`. If `cd` fails or a file is missing, run the two worked-example blocks again, in order: "one intrusion, three sensors" first (it creates the folder and the three event files), then "a teaching rule engine" (it writes the rules and the script). If `jq` isn't found, install it as shown in "Before you start". The lab guest and WSL2 behave the same here.

**Part 1: Only identity logs**

Purpose: see what a SOC misses when its SIEM holds one source.

Do:

**Linux**

```bash
# Run the rules over the identity events only and print each alert's description
python3 minisiem.py rules.json identity.jsonl | jq -r '.description'
```

Expected: one line per alert, each the description of a rule that matched. Write down which alerts the SOC would have seen and which steps of the intrusion it would have missed.

If it differs: `No such file or directory` means you aren't in the lab folder or a file is missing (see "Before you start" above). A `JSONDecodeError` traceback means an events file was damaged when you copied it: run the first worked-example block again.

**Part 2: Identity and network, no EDR**

Purpose: see what an analyst can and can't name without an endpoint sensor.

Do: `map(.host) | unique | join(" ")` collects the `host` of every alert, drops repeats and joins them with spaces.

**Linux**

```bash
# Run them over identity and network events only and list the distinct hosts in the alerts
python3 minisiem.py rules.json identity.jsonl ndr.jsonl | jq -s -r 'map(.host) | unique | join(" ")'
```

Expected: one line of host names and addresses. Note which hosts appear, and what the analyst would need to name the machine and the program.

If it differs: if you see `ws07`, you included `edr.jsonl` by mistake; run the command exactly as shown.

**Part 3: Tune a noisy rule**

Purpose: practice tuning and see what a quieter queue costs.

Do: the first command writes a copy of the rules, `rules-v2.json`, in which rule 100140 has level 0; your original `rules.json` stays as it was. The second keeps only alerts above level 0 and counts them. You need that filter because the teaching engine, unlike Wazuh, still prints matches of a level 0 rule.

**Linux**

```bash
# Copy the rules with rule 100140's level set to 0 (switched off)
jq '(.[] | select(.id == 100140) | .level) = 0' rules.json > rules-v2.json
# Run the new rules and count the alerts above level 0
python3 minisiem.py rules-v2.json identity.jsonl edr.jsonl ndr.jsonl | jq -s 'map(select(.level > 0)) | length'
```

Expected: a single number. Compare it with the five alerts from the worked example, and write one sentence on what you gain and one on what you lose.

If it differs: if you still get 5, show the changed rule with `jq '.[] | select(.id == 100140)' rules-v2.json`; its `level` should be 0. If it isn't, run the first command again from the lab folder.

**Part 4: Make the analyst's decision**

Purpose: practice what an analyst does with an alert: decide whether it's real, how urgent it is, what to collect next and what to tune. *Alert triage and the SOC workflow* covers this workflow in depth.

Do: it's 09:16 on November 5, and the level 10 alert for ws07 (Office started PowerShell, 09:15:03) has just reached your queue. Pull everything known so far about Jordan, ws07 and the address PowerShell connected to. `--arg now` passes a fixed "current time" into jq as `$now`; `select` keeps only events where its test is true; comparing the time strings works because they all have the same format; `contains` is true when the text includes the given piece.

**Linux**

```bash
# List, in time order, everything up to 09:16 that involves jlee, ws07 or 198.51.100.77
jq -s -r --arg now "2026-11-05T09:16:00Z" 'sort_by(.time)[] | select(.time <= $now) | select(.user == "jlee" or .host == "ws07" or (.what | contains("198.51.100.77"))) | "\(.time[11:19])  \(.sensor)  \(.host)  \(.what)"' identity.jsonl edr.jsonl ndr.jsonl
```

```text
09:14:09  identity  dc01  2 failed sign-ins from 203.0.113.50
09:14:40  identity  idp  sign-in succeeded from 203.0.113.50 after a push approval
09:15:03  edr  ws07  outlook.exe started powershell.exe -enc ...
09:15:40  edr  ws07  powershell.exe connected to 198.51.100.77:443
09:15:40  ndr  10.20.30.71  TLS to 198.51.100.77:443, SNI cdn-update.example, first time seen
```

- Then write four short answers: (a) Is this a real problem or a false alarm, and how sure are you? (b) Do you hand it to a senior analyst or incident responder now, or keep watching? (c) Name three things you'd collect or check next. (d) Name one rule you'd add or change so this is caught sooner next time.

Expected: only events up to 09:16, in time order, followed by your four written answers.

If it differs: if events after 09:16 appear, check that `--arg now` and its value are typed as shown. If nothing prints, check the quoting: the whole filter is inside single quotes, and the strings inside it use double quotes.

**Part 5: Enrich addresses with host names**

Purpose: let the machine make the join you made by hand, and see its limit.

Do: `leases.json` is a made-up, simplified lease table: address to machine name. `--argjson leases "$(cat leases.json)"` hands the table to jq as the variable `$leases`. `$leases[.host]` looks up the event's host in it, and `//` means "if that gave nothing, use what's on the right", so an address with no entry stays as it was. `-c` writes each event back on one line, so the output is still one JSON object per line.

**Linux**

```bash
# Write leases.json: which host had which IP address (sample DHCP leases)
cat > leases.json <<'EOF'
{"10.20.30.71": "ws07", "10.20.30.72": "ws08"}
EOF
# Replace each network event's IP address with its host name from the leases (// keeps the IP if none)
jq -c --argjson leases "$(cat leases.json)" '.host = ($leases[.host] // .host)' ndr.jsonl > ndr-enriched.jsonl
# Run the rules with the enriched network events and list the distinct hosts
python3 minisiem.py rules.json identity.jsonl edr.jsonl ndr-enriched.jsonl | jq -s -r 'map(.host) | unique | join(" ")'
```

```text
dc01 ws07
```

Expected: one line of hosts. Compare it with the hosts in the worked example's alerts, and say what changed for the analyst.

If it differs: if `10.20.30.71` still appears, show the table with `jq . leases.json` and check the address is spelled the same in both files. This table is a teaching shortcut: a real DHCP lease ties an address to a machine only for the lease period ([DHCP, ICMP and NTP](../05_Core_network_services/05-02_dhcp-icmp-ntp.md) (Lesson 5.2)), so real enrichment must use the lease that was valid at the event's time.

**Part 6: Stand up Wazuh and enroll your Linux terminal as an agent**

Purpose: have a real SIEM running in your lab, with one machine reporting to it. Parts 6 to 9 are required; together they take three to four hours, most of it the first time through Part 6.

Do: first write your plan in five lines: your host machine's RAM, CPU cores and free disk; what you'll give the Wazuh VM (4 CPU cores, 8 GB, 50 GB); what else will be running at the same time; when you take the snapshot; and which machines get agents. Then follow "A real SIEM in your lab: Wazuh": download the OVA and check its SHA512, import it, change Adapter 1 to Host-only Adapter, set the two VirtualBox settings, start it, sign in on its console as `wazuh-user`, read its address with `ip -br a`, and take a snapshot. Everything below uses 192.168.56.106, the address of the course's VM; put your VM's address in its place. From your WSL2 terminal, check that the three ports answer:

**Linux**

```bash
# Check whether each lab port on the Wazuh VM accepts a TCP connection (bash's /dev/tcp, 4-second limit)
for p in 1514 1515 443; do timeout 4 bash -c "echo > /dev/tcp/192.168.56.106/$p" 2>/dev/null && echo "port $p open" || echo "port $p closed"; done
```

```text
port 1514 open
port 1515 open
port 443 open
```

  Now install the agent in WSL2. This adds a package repository and installs a service that runs as root and reads your system's logs: run it only in WSL2 or a lab guest. The fifth command lists the versions on offer; in the sixth, name the version of your server (the dashboard shows it, and so does `sudo /var/ossec/bin/wazuh-control info` on the VM), never a newer one.

**Linux**

```bash
# Download Wazuh's signing key and import it into a keyring file apt will trust for this repository
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
# Make the keyring readable
sudo chmod 644 /usr/share/keyrings/wazuh.gpg
# Add Wazuh's package repository, signed by that key (sudo tee writes the file as root)
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
# Refresh the package lists
sudo apt-get update
# List the agent versions on offer
apt-cache madison wazuh-agent | head -8
# Install the agent at your server's version (4.14.5 in the course's run; use your server's number, never a newer one), telling it the server address and the name to list (-y = no prompt)
sudo WAZUH_MANAGER="192.168.56.106" WAZUH_AGENT_NAME="nslab-wsl" apt-get install -y wazuh-agent=4.14.5-1
# Make systemd read the new service file
sudo systemctl daemon-reload
# Start the agent at every boot
sudo systemctl enable wazuh-agent
# Start it now
sudo systemctl start wazuh-agent
# Comment out the repository line so an ordinary apt upgrade can't move the agent past the server's version
sudo sed -i "s/^deb /#deb /" /etc/apt/sources.list.d/wazuh.list
```

```text
wazuh-agent |  4.14.10-1 | https://packages.wazuh.com/4.x/apt stable/main amd64 Packages
wazuh-agent |   4.14.9-1 | https://packages.wazuh.com/4.x/apt stable/main amd64 Packages
wazuh-agent |   4.14.8-1 | https://packages.wazuh.com/4.x/apt stable/main amd64 Packages
wazuh-agent |   4.14.7-1 | https://packages.wazuh.com/4.x/apt stable/main amd64 Packages
wazuh-agent |   4.14.6-1 | https://packages.wazuh.com/4.x/apt stable/main amd64 Packages
wazuh-agent |   4.14.5-1 | https://packages.wazuh.com/4.x/apt stable/main amd64 Packages
wazuh-agent |   4.14.4-1 | https://packages.wazuh.com/4.x/apt stable/main amd64 Packages
wazuh-agent |   4.14.3-1 | https://packages.wazuh.com/4.x/apt stable/main amd64 Packages
```

  `WAZUH_MANAGER` tells the installer where the server is, and `WAZUH_AGENT_NAME` sets the name the server will list; without it the agent takes your computer's name, which you may not want in screenshots. The last command comments out the repository line so that an ordinary `apt upgrade` can't move the agent past your server's version. Then list the agents on the Wazuh VM, as the worked example did.

Expected: your plan; three open ports; and on the VM a line like `ID: 002, Name: nslab-wsl, IP: any, Active` (your ID may be 001). The course's run (as root in WSL2, with the server at 4.14.5) printed the outputs above.

If it differs: if a port shows closed, the VM isn't on a network your PC can reach: check Adapter 1 and the address. If the agent stays `Never connected`, read the agent's own log with `sudo tail /var/ossec/logs/ossec.log` in WSL2: a version message means the agent is newer than the server. If `systemctl` says systemd isn't running, your WSL2 distribution predates systemd support; start the agent with `sudo /var/ossec/bin/wazuh-control start` instead. If your computer can't give a VM 4 cores, 8 GB and 50 GB, stop at the plan, read the remaining parts and their answers, and say so in your notes: that's the realistic choice, not a failure. *Wazuh in depth: detection* has a data pack with a real server's alerts, and the last section of Mission 14 says what to hand in instead.

**Part 7: Ingest, write two rules, plant five events and find them**

Purpose: take a SIEM from "installed" to "answering questions": give the agent sources, add your own detection, and find five planted events in a queue of thousands.

Do: first, tell the agent what to read. This creates a folder under `/opt`, backs up the agent's configuration and appends one block to it: two files the agent will follow (one for JSON events, one for syslog lines, which Mission 14 uses) and one folder whose files it will watch for changes.

**Linux**

```bash
# Make the folder the agent will watch for file changes
sudo mkdir -p /opt/nslab/watched
# Create the two files the agent will follow
sudo touch /opt/nslab/replay.json /opt/nslab/replay.log
# Make you the owner of /opt/nslab and everything in it (-R)
sudo chown -R "$USER": /opt/nslab
# Back up the agent's configuration, keeping its permissions and times (-p)
sudo cp -p /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.orig
# Append one block to the agent's configuration: two files to follow and one folder to watch (> /dev/null hides tee's copy)
sudo tee -a /var/ossec/etc/ossec.conf > /dev/null <<'XML'

<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/opt/nslab/replay.json</location>
  </localfile>
  <localfile>
    <log_format>syslog</log_format>
    <location>/opt/nslab/replay.log</location>
  </localfile>
  <syscheck>
    <directories realtime="yes">/opt/nslab/watched</directories>
  </syscheck>
</ossec_config>
XML
# Restart the agent so it reads the new configuration
sudo systemctl restart wazuh-agent
# Show the last three lines of the agent's log that mention nslab
sudo grep nslab /var/ossec/logs/ossec.log | tail -3
```

```text
2026/11/14 21:44:41 wazuh-syscheckd: INFO: (6016): Directory set for real time monitoring: '/opt/nslab/watched'.
2026/11/14 21:44:41 wazuh-logcollector: INFO: (1950): Analyzing file: '/opt/nslab/replay.json'.
2026/11/14 21:44:41 wazuh-logcollector: INFO: (1950): Analyzing file: '/opt/nslab/replay.log'.
```

  Second, on the Wazuh VM, back up `local_rules.xml` and replace its content with the `nslab,replay,sysmon` group from the worked example (rules 100200 and 100201). `nano` is a simple editor: paste, then Ctrl+O, Enter, Ctrl+X.

**Linux**

```bash
# On the Wazuh VM: back up local_rules.xml
sudo cp -p /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.orig
# Open it in nano to replace its content with the rule group
sudo nano /var/ossec/etc/rules/local_rules.xml
```

  Third, test before you deploy. In WSL2, cut one real event out of the recording:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m14lab/wazuh && cd ~/m14lab/wazuh
# Cut out the first Sysmon Event ID 13 from the reg.exe recording whose registry path ends in Services\EventLog\Start
jq -c 'select(.Channel == "Microsoft-Windows-Sysmon/Operational" and .EventID == 13 and (.TargetObject | test("Services.EventLog.Start$")))' ~/m14lab/process-tree/evt-reg.json | head -1 > line13.json
# Print that event's program, registry path and value
jq -r '.Image + " | " + .TargetObject + " | " + .Details' line13.json
```

```text
C:\Users\IT01-Pedro\Downloads\payload.exe | HKLM\System\CurrentControlSet\Services\EventLog\Start | DWORD (0x00000004)
```

  Print the line with `cat line13.json`, copy it, start `sudo /var/ossec/bin/wazuh-logtest` on the Wazuh VM, paste the line and press Enter. Leave logtest with Ctrl+C. When phase 3 shows rule 100201, restart the manager so the rules go live:

**Linux**

```bash
# On the Wazuh VM: restart the manager so the new rules go live
sudo systemctl restart wazuh-manager
```

  Fourth, plant the events. Save this as `seed.sh` in `~/m14lab/wazuh` and read it: it writes nine text lines to the system journal with `logger`, creates and deletes one local account, creates and edits one file, and appends the Sysmon events of one recording to the file the agent follows. It attacks nothing and contacts nothing.

**Linux**

```bash
#!/bin/bash
# seed.sh: plants harmless events for the Wazuh lab in Lesson 14.3. Nothing here attacks anything.
# 1. Nine log lines written in sshd's format. No login is attempted: logger only writes text to the journal.
for i in 1 2 3 4 5 6 7 8 9; do
  # Write one sshd-style failure line to the journal (tag sshd, auth.info); no login is attempted
  logger -t sshd -p auth.info "Failed password for invalid user admin$i from 203.0.113.77 port $((51000 + i)) ssh2"
done
# 2. A local account that exists for a moment.
sudo useradd --no-create-home nslab-seed
# Delete it again
sudo userdel nslab-seed
# 3. A new file in the watched folder, then a change to it.
echo "quarter 4 draft" > /opt/nslab/watched/payroll-q4.txt
# Wait 5 seconds
sleep 5
# Change the file (>> appends)
echo "edited" >> /opt/nslab/watched/payroll-q4.txt
# 4. The Sysmon events from one OTRF recording (Lesson 14.1), appended to the file the agent reads.
jq -c 'select(.Channel == "Microsoft-Windows-Sysmon/Operational")' ~/m14lab/process-tree/evt-reg.json >> /opt/nslab/replay.json
# Say the script finished
echo "seeded"
```

  Wait until the agent shows Active again after the manager's restart (about half a minute). Then note the server's time, run the script, give Wazuh a minute, and copy the server's alert file to your terminal. The first line asks the server for its own clock, because alerts carry the server's time and your PC's may differ by several seconds. `ssh` asks whether you trust the VM's key the first time (answer yes) and then, each time, for the `wazuh-user` password.

**Linux**

```bash
# Save the Wazuh server's current UTC time, the start of this test
ssh wazuh-user@192.168.56.106 "date -u +%Y-%m-%dT%H:%M:%S" > /opt/nslab/T0
# Plant the events
bash seed.sh
# Give Wazuh a minute
sleep 60
# Copy the server's alerts file here
ssh wazuh-user@192.168.56.106 "sudo cat /var/ossec/logs/alerts/alerts.json" > alerts.json
# Read the start time into T0
T0=$(cat /opt/nslab/T0)
# Count this agent's alerts since T0 by level, rule and description, highest level first, top 12
jq -r --arg t "$T0" 'select(.timestamp >= $t and .agent.name == "nslab-wsl") | "\(.rule.level) \(.rule.id) \(.rule.description)"' alerts.json | sort | uniq -c | sort -k2,2nr -k1,1nr | head -12
```

```text
      1 12 100201 Event Log service start type set to Disabled by C:\Users\IT01-Pedro\Downloads\payload.exe
      1 10 5712 sshd: brute force trying to get access to the system. Non existent user.
      1 9 19011 CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0.: Ensure a nftables table exists.: Status changed from passed to failed
      1 8 5901 New group added to the system.
      1 8 5902 New user added to the system.
      1 7 19004 SCA summary: CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0.: Score less than 50% (49)
      1 7 550 Integrity checksum changed.
      8 5 5710 sshd: Attempt to login using a non-existent user
      1 5 554 File added to the system.
   2322 3 100200 Replayed Sysmon event 10 on Pedro01
    644 3 100200 Replayed Sysmon event 12 on Pedro01
    493 3 100200 Replayed Sysmon event 7 on Pedro01
```

  That is the queue: 3,711 alerts in the course's run, 3,687 of them from the replay. Fifth, find the five planted events in the dashboard. Open the menu (the three-line button at the top left), choose Threat intelligence, then Threat Hunting, click the Events tab, set the time picker to the last 15 minutes, and type each search in the bar. The label DQL at the right end of the bar names the query language: `field:value`, joined with `and`, `or`, `not`. The page lists each alert's timestamp, agent name, rule description, level and rule ID. These names were checked on the 4.14.10 dashboard on November 15, 2026. For each event, open the alert and write down its time, rule ID, level, and the one field that proves what happened.

| Planted event | A search that finds it |
| --- | --- |
| A password-guessing run from one address | `rule.id:5712` |
| A new local account | `rule.id:5902 and data.dstuser:nslab-seed` |
| A file created, then changed | `syscheck.path:"/opt/nslab/watched/payroll-q4.txt"` |
| The Event Log service disabled, in the recording | `rule.id:100201` |
| Everything of level 7 or higher from this agent | `agent.name:nslab-wsl and rule.level >= 7` |

  Then confirm from the terminal:

**Linux**

```bash
# Print the five planted alerts since T0 with only their useful fields (with_entries drops the empty ones)
jq -c --arg t "$T0" 'select(.timestamp >= $t and .agent.name == "nslab-wsl" and (.rule.id == "5712" or .rule.id == "5902" or .rule.id == "554" or .rule.id == "550" or .rule.id == "100201")) | {time: .timestamp, level: .rule.level, id: .rule.id, srcip: .data.srcip, user: .data.dstuser, path: .syscheck.path, image: .data.Image, eventtime: .data.UtcTime} | with_entries(select(.value != null))' alerts.json
```

```text
{"time":"2026-11-15T05:06:06.116+0000","level":5,"id":"554","path":"/opt/nslab/watched/payroll-q4.txt"}
{"time":"2026-11-15T05:06:07.504+0000","level":10,"id":"5712","srcip":"203.0.113.77"}
{"time":"2026-11-15T05:06:07.525+0000","level":8,"id":"5902","user":"nslab-seed"}
{"time":"2026-11-15T05:06:11.100+0000","level":7,"id":"550","path":"/opt/nslab/watched/payroll-q4.txt"}
{"time":"2026-11-15T05:06:17.548+0000","level":12,"id":"100201","image":"C:\\Users\\IT01-Pedro\\Downloads\\payload.exe","eventtime":"2022-08-04 14:51:04.726"}
```

Expected: the same five rule IDs and levels, with your own times. Your counts for rule 100200 match the course's exactly, because the recording is the same file. Your other lines differ: rules 19004 and 19011 come from the agent's configuration assessment of your system, and your own `sudo` commands add level 3 alerts (rule 5402).

If it differs:

- If rule 100200 is missing, the agent isn't reading the file (repeat the `grep nslab` check) or the manager wasn't restarted.
- If its count is short, look in the agent's `ossec.log` for a message about its buffer: the agent queues 5,000 events and sends 500 a second, and this recording was chosen to fit.
- If rule 5712 is missing but rule 5710 shows nine times, your journal lines arrived more than two minutes apart.
- If the replay and the file alerts are there but rules 5710, 5712 and 5902 are all missing, the agent had only just started: WSL2 shuts itself down when its last terminal closes, the agent starts again with it, and journal lines written in its first seconds are not read. This happened in one of the course's runs. Keep a terminal open, wait a minute after the agent starts, and run `seed.sh` again.
- If your counts are far too low and the alerts exist in the file with earlier times, your T0 came from your PC's clock, not the server's.
- If `ssh` is refused, check that you used the VM's console account, not the dashboard's.

**Part 8: Tune one noisy rule**

Purpose: cut the noise your own rule made, prove what you kept, and say what you gave up.

Do: look at the last three lines of Part 7's output. Sysmon Event ID 10 is ProcessAccess, one event every time a process opens a handle to another, and it is 2,322 of your 3,687 replay alerts. On the Wazuh VM, add these two rules inside your `nslab,replay,sysmon` group, after rule 100201:

```xml
  <rule id="100202" level="0">
    <if_sid>100200</if_sid>
    <field name="EventID">^10$</field>
    <description>Replayed Sysmon event 10 (process access): tuned out, not alerted</description>
  </rule>

  <rule id="100203" level="8">
    <if_sid>100202</if_sid>
    <field name="TargetImage" type="pcre2">(?i)\\lsass\.exe$</field>
    <description>Process access to LSASS by $(SourceImage), rights $(GrantedAccess)</description>
  </rule>
```

  Rule 100202 sends every Event 10 to level 0. Rule 100203 is a child of that silenced rule and brings one case back: a handle opened to `lsass.exe`, the process that holds Windows sign-in secrets, which is the Event 10 an analyst most wants to see. On your own Windows VM this rule can only fire if Sysmon records Event ID 10 for LSASS at all: the published configuration from [What to log and why](14-01_log-sources.md) (Lesson 14.1) records none until you add the one include rule shown there. Test both before the restart. In WSL2, cut out one Event 10 as you did for Event 13 (`.EventID == 10`, saved as `line10.json`), paste it into `wazuh-logtest` on the VM and read phase 3. Restart the manager, wait for the agent to show Active, and replay the same recording:

**Linux**

```bash
# Save the Wazuh server's current UTC time again
ssh wazuh-user@192.168.56.106 "date -u +%Y-%m-%dT%H:%M:%S" > /opt/nslab/T1
# Append the recording's Sysmon events to the file the agent reads, once more
jq -c 'select(.Channel == "Microsoft-Windows-Sysmon/Operational")' ~/m14lab/process-tree/evt-reg.json >> /opt/nslab/replay.json
# Give Wazuh a minute
sleep 60
# Copy the server's alerts file here
ssh wazuh-user@192.168.56.106 "sudo cat /var/ossec/logs/alerts/alerts.json" > alerts.json
# Read the start time into T1
T1=$(cat /opt/nslab/T1)
# Count this agent's alerts since T1 by level, rule and description, top 6
jq -r --arg t "$T1" 'select(.timestamp >= $t and .agent.name == "nslab-wsl") | "\(.rule.level) \(.rule.id) \(.rule.description)"' alerts.json | sort | uniq -c | sort -k2,2nr -k1,1nr | head -6
```

```text
      1 12 100201 Event Log service start type set to Disabled by C:\Users\IT01-Pedro\Downloads\payload.exe
     18 8 100203 Process access to LSASS by C:\Windows\System32\VBoxService.exe, rights 0x1400
      1 8 100203 Process access to LSASS by C:\Windows\system32\svchost.exe, rights 0x1000
    644 3 100200 Replayed Sysmon event 12 on Pedro01
    493 3 100200 Replayed Sysmon event 7 on Pedro01
    167 3 100200 Replayed Sysmon event 13 on Pedro01
```

  Write three lines for your notes: the replay's alert count before and after, what an analyst can no longer see in the queue, and whether rule 100203 is finished.

Expected: logtest shows your Event 10 line ending at rule 100202, level 0, with no "Alert to be generated" line (the first Event 10 in the recording is `svchost.exe` opening `Explorer.EXE`). After the replay: the same recording now raises 1,384 alerts instead of 3,687, and rule 100201 still fires once.

If it differs: if Event 10 still alerts at level 3, the manager wasn't restarted or the new rules sit outside the `<group>` element. If the manager won't start, your XML is broken: `sudo tail /var/ossec/logs/ossec.log` on the VM names the line, and your `.orig` backup gets you running again.

**Part 9: Save the queries**

Purpose: leave the searches where the next analyst, or you next month, can run them again. A search that lives only in your head has to be reinvented during the next incident.

Do: in the dashboard, run each of the five searches from Part 7 again and save it under a name that says what it finds (the disk icon at the left end of the search bar opens a Saved Queries panel with a "Save current query" button). Add a sixth, `rule.groups:replay and data.EventID:10`, named for what it shows about your tuning. Then write the same six into a plain file, `queries.txt`, in `~/m14lab/wazuh`: one line of description, one line of query, and the count it returned for the fifteen minutes after your seed. Keep `queries.txt`, your two rule groups and your three lines from Part 8; Mission 14 asks for them.

Expected: six saved queries in the dashboard and six entries in `queries.txt`. On the course's run, between the seed and the tuned replay, the six returned 1, 1, 2, 1, 7 and 2,322 alerts; after tuning, the sixth returned 19 for the second replay.

If it differs: if a search returns nothing, widen the time picker first; it's the most common reason. When you type `rule.level >= 7`, the dashboard may pop up a "Lucene syntax warning"; the course's run got that warning and the search still worked in DQL, returning the right alerts, so dismiss it. If the search is rejected outright, the bar is set to Lucene instead of DQL; switch it, or write `rule.level:>=7`. Saved queries live in the dashboard's own storage on the VM, so restoring a snapshot from before you saved them removes them: that's the reason for the file.

**Part 10: Add the Windows lab VM (if you have one)**

Purpose: see what a SIEM receives from a Windows endpoint with Sysmon, and practice separating two planted events from a noisy queue.

Do: this part needs the Windows lab VM on which you installed Sysmon in [What to log and why](14-01_log-sources.md) (Lesson 14.1), and enough memory to run it beside the Wazuh VM (give it 4 GB). Skip it otherwise and read its answer. In an Administrator PowerShell window on that VM, check that it can reach the server, download the agent that matches your server's version, check its signature, install it, add the Sysmon log to what it collects, and start it. This installs a service that runs as SYSTEM: run it only on the lab VM.

**Windows PowerShell**

```powershell
# Check that this VM can reach the Wazuh server on TCP 1514 (prints True or False)
(Test-NetConnection 192.168.56.106 -Port 1514 -WarningAction SilentlyContinue).TcpTestSucceeded
# Work in the lab folder
Set-Location C:\NorthstarLab
# Download the Wazuh agent installer at your server's version (4.14.5 in the course's run: change every 4.14.5 in this block to your server's number, never a newer one)
Invoke-WebRequest https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.5-1.msi -OutFile wazuh-agent-4.14.5-1.msi -UseBasicParsing
# Check the installer's digital signature: status and signer
Get-AuthenticodeSignature .\wazuh-agent-4.14.5-1.msi | Select-Object Status, @{n="Signer";e={$_.SignerCertificate.Subject}} | Format-List
# Install it silently (/q) with the server address and agent name, wait for it (-Wait) and keep the process (-PassThru)
$p = Start-Process msiexec.exe -ArgumentList '/i','C:\NorthstarLab\wazuh-agent-4.14.5-1.msi','/q','WAZUH_MANAGER=192.168.56.106','WAZUH_AGENT_NAME=nslab-win' -Wait -PassThru
# Print the installer's exit code (0 = success)
"msiexec exit code: $($p.ExitCode)"
# Append a block to the agent's configuration so it reads the Sysmon log
Add-Content -Path 'C:\Program Files (x86)\ossec-agent\ossec.conf' -Encoding UTF8 -Value @'

<ossec_config>
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
</ossec_config>
'@
# Start the Wazuh agent service
NET START WazuhSvc
```

  The course's run printed `True`, then `Status : Valid` with a signer beginning `CN="Wazuh, Inc"`, then `msiexec exit code: 0`, then `The Wazuh service was started successfully.` As shipped, the Windows agent collects the Application, Security and System logs; the block you added is what brings Sysmon in. Now plant two harmless events: an account that exists for two seconds (its password is random, never shown and gone with the account), and a PowerShell started with an encoded command that only prints a word.

**Windows PowerShell**

```powershell
# Make a random throwaway password: 10 characters of a new GUID plus aA1! for the complexity rules
$pw = [guid]::NewGuid().ToString('N').Substring(0,10) + 'aA1!'
# Create a local account with it
net user nslab-seed $pw /add
# Wait 2 seconds
Start-Sleep 2
# Delete the account
net user nslab-seed /delete
# Encode a harmless command as Base64 of its UTF-16 text, the form -EncodedCommand expects
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'northstar-seed'"))
# Run it as an encoded command
powershell.exe -NoProfile -EncodedCommand $enc
```

  Find both in the dashboard (choose the agent `nslab-win`), then pull `alerts.json` again in WSL2 and print your Windows queue with the command from the worked example. For the three rules at the top of your own list, open one alert each and decide: true positive, false positive, or can't tell yet, with the field that decided it.

Expected: `net user` answers `The command completed successfully.` twice and PowerShell prints `northstar-seed`. In the course's run the account raised rule 60109 at level 8 (Windows events 4720 and 4722) and the encoded command raised rule 92057 at level 12. Your noisy rules will resemble the worked example's, with different counts.

If it differs: if `Test-NetConnection` prints `False`, the Windows VM can't reach the host-only network; a VM on VirtualBox's NAT adapter reached it in the course's run, and one on an internal network won't. If no Sysmon rule fires, check the `<localfile>` block and that the Sysmon64 service is running. If `net user` asks whether to continue because the password is longer than 14 characters, answer N and shorten the password; the first version of this script hung on that question.

## Summary

- No sensor sees everything: identity logs show access, EDR shows what ran on managed endpoints, NDR shows traffic from every device but rarely the user or program; an identity sensor such as Defender for Identity reads the domain controllers' own traffic, and every tool needs them to write the events it uses.
- A SIEM collects and normalizes events from many sources and lets analysts search, correlate and alert in one place; it only knows what it's sent.
- EDR records detailed endpoint activity and gives responders remote actions such as isolation; NDR analyzes traffic for patterns like beacons and large transfers; XDR packages detection and response across a vendor's layers.
- A combined timeline joins the views; enrichment maps IP addresses to hosts and users.
- A SIEM decodes, matches rules, assigns levels, indexes and notifies; Wazuh uses levels 0 to 16.
- Wazuh's indexer, server and dashboard fit on one dedicated lab VM (4 CPU cores, 8 GB, 50 GB), not WSL; keep the prebuilt VM on a host-only network, because its passwords are public.
- A rule's level is its author's guess, not a verdict: a clean Windows machine raised eleven level 15 alerts, all false positives, in five minutes.
- Test a rule with `wazuh-logtest` before deploying it, and tune with a narrow child rule; one such rule cut a 3,687-alert replay to 1,384 and kept the one alert that mattered.

### Key terms

- **Security information and event management (SIEM):** A system that collects security data from many sources, normalizes and stores it, and lets analysts search, correlate and alert on it in one place.
- **Endpoint detection and response (EDR):** Security software on each endpoint that records detailed activity, detects suspicious behavior, reports centrally and lets responders act remotely.
- **Network detection and response (NDR):** A system that analyzes network traffic to detect suspicious activity and support investigation with flow records and sometimes packets.
- **Extended detection and response (XDR):** A product approach that combines detection and response across endpoint, identity, email, cloud and sometimes network, with built-in correlation.
- **Indexer:** The SIEM component that stores events and builds the search indexes that make queries fast.
- **Identity threat detection:** Tools that watch authentication and directory activity on the identity servers themselves and alert on attacks against the directory.
- **Learning period:** The time after deployment during which a detection builds its picture of normal activity and raises no alerts.

## Check your answers

1. **EDR on ws07**, because it runs on the machine the attacker controlled; an attacker with administrator rights may try to stop or tamper with it. **NDR** would still have recorded the 1.9 GB upload, because it watches the network, not the host.
2. **"How will your XDR collect, store and alert on sources outside your product family, and for how long?"** Northstar's firewall, portal export log (requirement B5) and backup server aren't endpoint, email or identity data from that vendor; if XDR can't ingest and retain them, Northstar still needs a SIEM or a log store for them.
3. **Because a beacon is a pattern across many connections over time,** not a single event. A network sensor sees every connection and can notice the regular 300-second rhythm; this EDR reported only the first connection, and a sign-in log doesn't see connections at all. An EDR that records every connection could hold the same pattern, but finding it means analyzing timing across many records, which is what NDR is built to do.
4. **Because no rule matches a single successful sign-in, and the meaning is in the sequence:** failures, then a success, from the same outside address within a short window. That needs a correlation rule across several events, the subject of *Searching and correlating events*.
5. **The indexer** stores events and alerts and makes them searchable; **the server** receives agent data, decodes it, applies rules and manages agents; **the dashboard** is the web interface for searching, viewing alerts and managing the deployment.
6. **Use the teaching rule engine, and the alerts of a real Wazuh server that *Wazuh in depth: detection* supplies,** or a hosted lab if one is available to you, rather than squeezing an 8 GB SIEM into an 8 GB laptop. Return to Wazuh when you have a computer with 24 GB; 16 GB is tight.
7. **Its network traffic.** The sensor reads the domain controller's own Kerberos, NTLM, LDAP and replication traffic with deep packet inspection, and ETW as well. Audit policies decide which events Windows writes; they don't copy network traffic into any log, so a SIEM fed only from event logs never sees it.
8. **Because the SACL decides which objects are audited.** Directory Service Access only switches the subcategory on; a 4662 is written for an object only when an entry in its SACL asks for it, and the lab domain object's SACL had no entry for writes to users, groups or computers.
9. **Because 5136 is the record of what changed in a directory object,** and any SIEM rule for a changed attribute, such as a new SPN or new SID history, depends on it. With Directory Service Changes off, the domain controller never writes it (and, like 4662, it also needs a SACL entry on the object), so no product can alert on the change.

**Try it answers.**

1. The real run printed only `Failed sign-ins`. The SOC would have seen a level-5 alert about failed sign-ins and nothing about the malicious attachment, the beacon or the 1.9 GB upload.
2. The real run printed `10.20.30.71 dc01`. The analyst sees an address, not `ws07`, and no program or user for the network activity; they'd need the DHCP lease log to name the machine and EDR (or host forensics) to find `powershell.exe` and `rclone.exe`.
3. The real run printed `4` (down from 5). You gain a quieter queue; you lose the earliest network hint, at 09:15:40, that ws07 was talking to a new destination. In a busy network that rule may still be worth keeping at a low level for searching, rather than alerting. Remember the teaching engine still printed the level 0 match; your `jq` filter removed it, which Wazuh does for you.
4. Up to 09:16 the events show failed sign-ins and then a push-approved sign-in for Jordan from 203.0.113.50, Outlook starting an encoded PowerShell on ws07, and that PowerShell connecting to 198.51.100.77, which NDR also saw as a first-time TLS destination.

    - (a) **A real problem, with high confidence:** Office starting encoded PowerShell that connects straight out to a new destination is rarely innocent, and it follows a suspicious sign-in for the same user a minute earlier.
    - (b) **Hand it on now;** waiting is what let the files leave at 09:52. Isolating ws07 with EDR is the responder's call under the organization's procedure, which *Alert triage and the SOC workflow* covers.
    - (c) Any three of: the decoded PowerShell command and the process tree from EDR; proxy and DNS logs for `cdn-update.example` and 198.51.100.77, including whether other machines talk to it; Jordan's recent sign-ins and sessions at the identity provider; the email that carried the attachment and who else received it.
    - (d) A correlation rule for failed sign-ins followed by a success from the same outside address within a short window, which would have flagged 09:14:40; or a rule that raises the level when an endpoint alert follows a suspicious sign-in by the same user.
5. The alerts should now name `ws07` where they named `10.20.30.71`, so the endpoint and network alerts point at one machine and one search finds both; compare with your captured output. The limit: a static table ignores lease times, so after an address moves to another machine it would pin alerts on the wrong one.
6. A sound plan gives the Wazuh VM 4 CPU cores, 8 GB of RAM and 50 GB, still leaves the host enough memory for itself and one small agent VM, never runs every VM at full size at once, and takes the snapshot after the first clean start. On the course's 32 GB host the Wazuh VM (8 GB), WSL2 and a 4 GB Windows VM ran together with about 7 GB to spare. The course's server listed the agent as `ID: 002, Name: nslab-wsl, IP: any, Active`. The version pin mattered: the repository offered 4.14.10 and the server was 4.14.5. On an 8 GB laptop the plan is where you stop, and Parts 1 to 5 and the supplied files are your practice.
7. The five planted events, as the course's run found them: rule 554, level 5, file added, `/opt/nslab/watched/payroll-q4.txt`; rule 5712, level 10, source address 203.0.113.77; rule 5902, level 8, user `nslab-seed`; rule 550, level 7, the same file changed; rule 100201, level 12, `payload.exe` setting the Event Log service's start type.

    Three things are worth noticing.

    - Rule 5712 is a counting rule: the first seven journal lines each raised rule 5710 at level 5, the eighth raised 5712 instead, and the ninth was a 5710 again, which is `frequency`, `timeframe` and same source address doing what the teaching engine couldn't.
    - The alert for rule 100201 carries two times: Wazuh's `timestamp` is when the server received the event (November 2026), and `data.UtcTime` is when it happened on the recorded machine (August 4, 2022). That is ingestion time and event time from [The collection pipeline](14-02_log-pipeline.md) (Lesson 14.2), and a search by the dashboard's time picker uses the first.
    - And the nine sshd lines were never logins: any local user can write a line that looks like sshd's with `logger`, so a single log line is evidence that something wrote it, not proof of what happened.
8. Before: 3,687 alerts from the replay, 2,322 of them Event 10. After: 1,384, of which 19 are rule 100203 and 1 is rule 100201. What you gave up: process-access events no longer appear as alerts at all, so a handle opened to any process other than `lsass.exe` is invisible in the queue. That's acceptable for a queue; if you needed those events for an investigation you would keep them searchable some other way and still not alert on them. Rule 100203 is not finished: all 19 of its alerts are `VBoxService.exe` (18, rights `0x1400`) and `svchost.exe` (1, rights `0x1000`), both ordinary on this recorded VM, and both rights values only allow querying information about the process. A next version would exclude those sources or alert only on rights that allow reading memory. Tuning is a loop: each pass leaves a smaller, better question.
9. Six queries, each with a name, the query and a count. The course's counts for the window between the seed and the tuned replay were 1, 1, 2, 1, 7 and 2,322. Good names say what the search finds ("Password guessing run, rule 5712"), not how it's written. Your `queries.txt` is the copy that survives a snapshot restore.
10. The course's run: rule 60109, level 8, for events 4720 (account created) and 4722 (account enabled), user `nslab-seed`; rule 60111 for its deletion; rule 92057, level 12, for the encoded command, whose `commandLine` field ends in the Base64 text. Decoding that text is how you'd learn it only printed a word. For the top of the queue, sound verdicts on the course's VM were: rule 92213 (level 15) false positive, because every file was PowerShell's own `__PSScriptPolicyTest` file; rule 61618 (level 12) can't tell from the rule alone, because it fires on `svchost.exe` started with ordinary service arguments and needs the parent process and command line read each time; rule 92057 (level 12) true positive for the rule, benign in fact, because you ran it. A true positive that is benign is still a different thing from a false positive, and *Alert triage and the SOC workflow* gives the two their own names.

## Sources and further reading

Sources and facts checked as of November 14, 2026.

- NIST CSRC Glossary, [security information and event management (SIEM) tool](https://csrc.nist.gov/glossary/term/security_information_and_event_management_tool), from NIST SP 800-128: an application that gathers security data from information system components and presents it as actionable information.
- Wazuh, [Quickstart](https://documentation.wazuh.com/4.14/quickstart.html) (version 4.14): the all-in-one install command, the indexer, server and dashboard on one host, hardware for 1 to 25 agents (4 vCPU, 8 GiB, 50 GB for 90 days), supported Ubuntu versions, the passwords file and uninstall with `-u`.
- Wazuh, [Virtual Machine (OVA)](https://documentation.wazuh.com/4.14/deployment-options/virtual-machine/virtual-machine.html) (4.14.10 on November 14, 2026): Amazon Linux 2023 with 4 CPU cores, 8 GB of RAM and 50 GB; the SHA512 checksum; the default accounts `wazuh-user` and `admin` and the warning that every copy shares them; the bridged adapter; the VMSVGA and "Hardware Clock in UTC Time" settings.
- Wazuh, [Installing Wazuh agents on Linux endpoints](https://documentation.wazuh.com/4.14/installation-guide/wazuh-agent/wazuh-agent-package-linux.html): the signing key and APT repository, `WAZUH_MANAGER`, the rule that the server must be the same version as the agent or newer, and disabling the repository after the install.
- Wazuh, [Custom rules](https://documentation.wazuh.com/4.14/user-manual/ruleset/rules/custom.html): `local_rules.xml`, IDs 100000 to 120000 for custom rules, rules in the ruleset folder being overwritten on upgrade, `wazuh-logtest`, and restarting the manager.
- OTRF, [Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT license): the recording replayed in Try it, described in [What to log and why](14-01_log-sources.md) (Lesson 14.1).
- Wazuh, [Wazuh agent installation](https://documentation.wazuh.com/4.14/installation-guide/wazuh-agent/index.html): in the dashboard, Agents management > Summary, then "Deploy new agent", walks you through installing and enrolling an agent.
- Wazuh, [Rules classification](https://documentation.wazuh.com/4.14/user-manual/ruleset/rules/rules-classification.html): rule levels from 0 to 16; level 0 is ignored; level 15, "Severe attack", is described as having "No chances of false positives"; the default alert threshold is `log_alert_level` 3.
- Wazuh, [Rules (ruleset XML syntax)](https://documentation.wazuh.com/4.14/user-manual/ruleset/ruleset-xml-syntax/rules.html): rules compare decoded fields; `frequency`, `timeframe` and `same_srcip` for rules that count matches over time.
- Microsoft Learn, [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon): Event ID 3, network connection, logs TCP and UDP connections linked to a process and is disabled by default.
- NIST, [SP 800-94, Guide to Intrusion Detection and Prevention Systems (IDPS)](https://csrc.nist.gov/pubs/sp/800/94/final): network-based sensors and where they're placed.
- Security Onion, [Hardware](https://docs.securityonion.net/en/3/main/hardware/) (version 3 documentation, checked November 8, 2026): minimum specs for Eval mode are 4 CPU cores, 8 GB RAM, 200 GB storage and 2 NICs, and for Import mode 2 CPU cores, 4 GB RAM, 100 GB storage and 1 NIC, "the absolute bare minimum requirements"; Eval runs the minimal processes to sniff live traffic, Import the minimal processes to import PCAP or EVTX files (rechecked December 13, 2026 in the documentation source, branch 3/main, commit 3cbd599).
- Microsoft Learn, [Deploy Microsoft Defender for Identity](https://learn.microsoft.com/en-us/defender-for-identity/deploy/deploy-defender-identity) and [Microsoft Defender for Identity frequently asked questions](https://learn.microsoft.com/en-us/defender-for-identity/technical-faq) (last updated October 14, 2026; read December 21, 2026): the sensor on domain controllers and AD FS, AD CS and Entra Connect servers, deep packet inspection, Windows events, ETW, a sensor for every domain controller, ATA's final release and end of support on January 13, 2026, EMS E5 or a standalone license.
- Microsoft Learn, [Deploy Microsoft Defender for Identity](https://learn.microsoft.com/en-us/defender-for-identity/deploy-defender-identity) and [Prerequisites](https://learn.microsoft.com/en-us/defender-for-identity/prerequisites): sensors on every domain controller including read-only ones, and on AD FS, AD CS and Entra Connect servers; the licenses that cover it.
- Microsoft Learn, [Configure audit policies for Windows event logs](https://learn.microsoft.com/en-us/defender-for-identity/configure-windows-event-collection) and [Event collection with Microsoft Defender for Identity](https://learn.microsoft.com/en-us/defender-for-identity/deploy/event-collection-overview) (both last updated November 11, 2026): the subcategory table, Success and Failure, the domain object auditing entries for six object types, the three NTLM settings for 8004, automatic auditing with the v3 sensor once a day, and `auditpol.exe /get /category:*`.
- Microsoft Learn, [Microsoft Defender for Identity classic alerts](https://learn.microsoft.com/en-us/defender-for-identity/alerts-mdi-classic) (updated November 2026): the phases, the alert names and external IDs quoted, and the one-month learning period of a reconnaissance detection.
- Microsoft Learn, [5136: A directory service object was modified](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136) (the object needs a SACL entry) and [4697: A service was installed in the system](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4697).
- Lab run: `mdicheck.ps1` and `saclcheck.ps1` on the course's lab domain controller DC01 (Windows Server 2025 Standard Evaluation, PowerShell 5.1), restored from a snapshot before the run and after it, December 9, 2026; nothing on the domain controller was changed.

---

Previous: [The collection pipeline](14-02_log-pipeline.md) (Lesson 14.2)

[Module 14 overview](00_Module_overview.md)

Next: [Alert triage and the SOC workflow](14-04_alert-triage.md) (Lesson 14.4)

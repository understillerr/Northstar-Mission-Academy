# Lesson 14.7: Wazuh in depth: detection

Module 14: Logging, SIEM and security operations · about 150 minutes · status: reviewed · facts checked 2026-12-03

## Why this matters

[SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3) stood up a Wazuh server, enrolled two agents and worked the queue they produced. That queue was made entirely of decisions somebody else wrote: Wazuh's own decoders and rules, applied to the log sources an agent collects out of the box. A real SOC soon needs more. Northstar's staff portal writes a log format no vendor has ever seen. The auditors want proof that someone would notice a changed configuration file, and who changed it. A scanner shows up in the web logs, and the network sensor sees it too, but its alerts all arrive at the same low level, mixed in with a thousand others.

This lesson goes inside the detection half of Wazuh: how a log line becomes an alert, how to write a decoder and rules for a log of your own and test them before they go live, and how Wazuh watches hosts through file integrity, configuration checks and software inventory. It then brings in three outside sources, Suricata, a web server's access log and Windows Defender, and tests every detection with real traffic: a scripted web scan, injection strings and an antivirus test file. Response (blocking, isolating hosts, threat intelligence lookups) is the subject of the next lesson.

## Before you start

This lesson builds on:

- The Wazuh lab from [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3), a Wazuh 4.14.x server, not 5.0: the server VM at 192.168.56.106 (use your own address), the WSL2 agent `nslab-wsl` following `/opt/nslab/replay.log`, and, for the Windows parts, the Windows 11 lab VM with Sysmon and the agent `nslab-win`. Its worked example also taught `local_rules.xml`, `<if_sid>`, `<field>`, `<match>`, rule levels and `wazuh-logtest`; they aren't taught again here.
- Reading an alert critically, and why a rule's level isn't a verdict, from [Alert triage and the SOC workflow](14-04_alert-triage.md) (Lesson 14.4).
- Suricata, its Emerging Threats rules and EVE JSON alerts, from [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6).
- Sysmon and the Windows event channels, from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5); Microsoft Defender and the harmless EICAR test file, from [Endpoint protection and application control](../07_Windows/07-06_endpoint-protection.md) (Lesson 7.6); CIS Benchmarks, from [Security baselines and hardening](../07_Windows/07-07_windows-baselines.md) (Lesson 7.7).
- Running Apache as your own account, from [Storage, kernel, network and services](../03_Linux_fundamentals/03-08_linux-system.md) (Lesson 3.8).

**No Wazuh server?** Go to "No Wazuh server? Use the supplied files" below before you install anything. After the block there, run only the blocks whose first command is `cd ~/m14files` or a folder in it, and skip all the others. You need the installs below only to make your own scan in Try it Part 3.

Every Linux block runs in the WSL2 terminal as your ordinary account. Commands for the Wazuh server go over SSH as `wazuh-user`, the way [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3)'s Try it did. Each `ssh` line asks for that account's password, as it did there. To type it less often, set up a key login the way Mission 5 did (`ssh-keygen`, then `ssh-copy-id`). Three blocks need `sudo` in WSL2 (changing the agent's configuration and capturing packets) and two run in an Administrator PowerShell on the Windows VM; each says so. Suricata and jq are already there from [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6) and earlier lessons in this module. The web scan needs two more programs: Apache, the web server you scan, and **nmap**, a program that finds open ports and identifies the services behind them. Install them once. If you already have Apache from [Storage, kernel, network and services](../03_Linux_fundamentals/03-08_linux-system.md) (Lesson 3.8), run both blocks anyway: they do no harm. They change the system, need your sudo password and are for WSL2 only; the first also needs internet.

**Linux**
```
# Install Apache, the web server this lesson scans on 127.0.0.1
sudo apt install -y apache2
# Install nmap, used once in this lesson to scan that web server
sudo apt install -y nmap
```

Installing `apache2` also starts it as a system service. This lesson runs its own copy as your account, on 127.0.0.1 only, so stop and disable the system one:

**Linux**
```
# Stop the system's Apache now and keep it from starting at boot
sudo systemctl disable --now apache2
```

The course's run was on December 2 and 3, 2026: Wazuh 4.14.10 on its prebuilt VM (2 CPU cores, 8 GB of RAM, host-only, with a temporary second network adapter for the vulnerability feed, explained in concept 2), the WSL2 agent 4.14.10 on Ubuntu 24.04, and the Windows 11 VM's agent 4.14.5. Alert counts, times and IDs differ on every run; the rule IDs and what fires don't.

**If you have not read one of these, this is enough to start:**

- [Storage, kernel, network and services](../03_Linux_fundamentals/03-08_linux-system.md) (Lesson 3.8): Apache is a web server: it serves files over HTTP and logs every request. Here a private copy runs as your own account, reachable only from your machine. `-f` names its configuration file and `-k start` starts it.

### No Wazuh server? Use the supplied files

If your computer can't hold the Wazuh VM, you can still do this lesson, and the same files serve the next lesson and Mission 14. They come from real runs of the lessons' Linux blocks on January 1, 2027, in Docker containers with Wazuh 4.14.10. What could not be run that way is not in the files: the Windows agent, vulnerability detection, VirusTotal and osquery. Each worked example and each Try it part says what it needs. **Lab** is the Wazuh server and its agents. **File to use** is the route without them.

Get the data pack [14-07-wazuh-data.zip](../../Lab_Toolkit/Module14/14-07-wazuh-data.zip). Reading online? Download the kit and use the path of your download below. In the course folder it's in `Lab_Toolkit`, `Module14`. This block extracts it into `~/m14files`:

**Linux**
```bash
# Run the block in a subshell: its settings and cd end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Find 14-07-wazuh-data.zip in File Explorer, right-click it (in Windows 10, hold Shift while you right-click) and choose
# Copy as path. Paste it between the single quotes; the double quotes around it may stay. Example:
# KIT_WIN='"C:\Users\you\Downloads\14-07-wazuh-data.zip"'
KIT_WIN='<full path of the zip>'
# Take the double quotes out of the path
KIT_WIN="${KIT_WIN//\"/}"
# Take away spaces and line ends before and after it
KIT_WIN="$(printf '%s' "$KIT_WIN" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
# Put the Linux path in KIT: wslpath turns a Windows path into one WSL can open; a path that starts with / stays as it is
case "$KIT_WIN" in /*) KIT="$KIT_WIN" ;; *) KIT="$(wslpath "$KIT_WIN")" ;; esac
# Make the folder for the supplied files
mkdir -p ~/m14files
# Extract the pack into it with Python's zip tool
python3 -m zipfile -e "$KIT" ~/m14files
# List what arrived
ls ~/m14files
)
```

```text
14-07
14-08
README.txt
SHA256SUMS
mission-14
```

Spaces in the path are fine. If it holds an apostrophe, copy the zip to `C:\Users\Public\Documents` first. In an Ubuntu VM, also on a Mac, copy the zip into the VM and use its full Linux path, such as `/home/you/Downloads/14-07-wazuh-data.zip`. If `wslpath` says `Invalid argument`, the block got no full path: put yours between the single quotes and run it again. If Python stops with `FileNotFoundError`, the path is wrong: copy it again. Running the block again puts the files back as they were. `README.txt` says what each file is and how the run differed from the VM. You need only `python3` and `jq`. From here on, run only the blocks whose first command is `cd ~/m14files` or a folder in it, and skip all the others.

## What you'll be able to do

- Trace a log line through Wazuh's pre-decoding, decoding and rule phases, and write and test a decoder and rules, with frequency, ATT&CK and compliance tags, for a log Wazuh doesn't know.
- Configure file integrity in real time and with who-data, and read who changed a file and what changed.
- Read a security configuration assessment and the vulnerability inventory, fix one failed check, and watch the status change.
- Bring Suricata, web access logs and Windows Defender into Wazuh, test each with harmless attack traffic, and grade what each source caught and missed.

## Decoders and rules you write

### The problem

Northstar's staff portal writes one line per sign-in and per administrative action. Wazuh has thousands of rules, none for this log. Sent to the agent as it is, every line is decoded only as far as its syslog header and then dropped, because no rule above level 0 matches it. A password-guessing run against the portal would be on disk and invisible in the SIEM.

### How a line becomes an alert

The server's analysis engine handles every event in three phases, the same three `wazuh-logtest` prints. **Pre-decoding** reads the standard header if the line has one: for a syslog line, the time, the host name and the program name. Decoding then runs the decoders. A **decoder** is an XML block that recognizes a kind of log line and pulls named fields out of it. A parent decoder usually selects lines by `<program_name>`; its children use `<prematch>` to pick a message shape and `<regex>` with `<order>` to name the captured fields. Wazuh has fixed field names it understands everywhere, such as `srcip`, `srcuser`, `status` and `action`, and any other name becomes a dynamic field of your own. The rule phase finally walks the rule tree: a rule is tried only if its parent matched, and the deepest rule that matches decides the alert. The server's `log_alert_level` is 3, so a match below level 3 is decoded and checked but never becomes an alert.

Your files never go in the ruleset folder, which every upgrade replaces. Custom decoders go in `/var/ossec/etc/decoders/` and custom rules in `/var/ossec/etc/rules/`, owned by `wazuh:wazuh` with permissions 660; IDs from 100000 to 120000 are yours.

Three rule features turn single matches into detections. A **child rule** (`<if_sid>`) refines a parent. A **frequency rule** uses `frequency` and `timeframe` with `<if_matched_sid>` to fire when another rule matched that many times within that many seconds, and `<same_srcip />` makes the count per source address. A rule can also carry a `<mitre>` block of ATT&CK technique IDs, and a **compliance tag** for each framework requirement it supports: a group named after the framework and requirement, such as `pci_dss_10.2.4` or `nist_800_53_AC.7`. Wazuh's own rules carry them by the hundred, which is how its dashboards can show "PCI DSS requirement 10.2.4" without anyone mapping events by hand.

The daemons that do this are visible on the server:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m14depth && cd ~/m14depth
# On the Wazuh VM (over SSH): list the server's daemons and whether each is running (it exits 1 when any is stopped; || true carries on)
ssh wazuh-user@192.168.56.106 "sudo /var/ossec/bin/wazuh-control status" || true
```

```text
wazuh-clusterd not running...
wazuh-modulesd is running...
wazuh-monitord is running...
wazuh-logcollector is running...
wazuh-remoted is running...
wazuh-syscheckd is running...
wazuh-analysisd is running...
wazuh-maild not running...
wazuh-execd is running...
wazuh-db is running...
wazuh-authd is running...
wazuh-agentlessd not running...
wazuh-integratord not running...
wazuh-csyslogd not running...
wazuh-apid is running...
```

`wazuh-remoted` receives agent traffic on port 1514, `wazuh-authd` enrolls agents on 1515, `wazuh-analysisd` runs decoders and rules, `wazuh-db` keeps each agent's file, configuration and inventory databases, `wazuh-modulesd` runs modules such as vulnerability detection, and `wazuh-apid` is the API on 55000 that the dashboard calls. The ones marked "not running" (clustering, email, integrations) aren't configured in a one-machine lab.

![A log line passes through Wazuh's three phases: pre-decoding reads the header, decoders (a parent by program name, children by prematch and regex) pull out named fields, and the rule tree is walked from the top, where a child rule is tried only if its parent matched. The deepest matching rule decides the alert, and only level 3 or above is written.](assets/14-07-line-to-alert.svg)

### Worked example: a decoder and rules for the portal

**Lab:** the Wazuh server and your WSL2 agent. **File to use:** the block at the end of this example, on `nsportal_rules.xml`, `test.log` and `alerts.json`.

The portal's lines look like this, after the syslog header: `auth result=fail user=jlee src=198.51.100.77 method=password` for a sign-in, and `admin action=export_users user=jlee src=198.51.100.77 rows=4812` for an administrative action. The block writes a parent decoder, two children and five rules, copies them to the server and runs nine test lines through `wazuh-logtest`. Rule 100304 deliberately has a mistake in it.

**Linux**

```bash
# Work in the lab folder
cd ~/m14depth
# Write the decoders: a parent that selects nsportal lines by program name, and two children that pull out fields
cat > nsportal_decoders.xml <<'XML'
<decoder name="nsportal">
  <program_name>^nsportal$</program_name>
</decoder>

<decoder name="nsportal-auth">
  <parent>nsportal</parent>
  <prematch>^auth </prematch>
  <regex offset="after_prematch">^result=(\S+) user=(\S+) src=(\S+) method=(\S+)</regex>
  <order>status, srcuser, srcip, method</order>
</decoder>

<decoder name="nsportal-admin">
  <parent>nsportal</parent>
  <prematch>^admin </prematch>
  <regex offset="after_prematch">^action=(\S+) user=(\S+) src=(\S+) rows=(\d+)</regex>
  <order>action, srcuser, srcip, rows</order>
</decoder>
XML
# Write the rules: a level 0 parent, failed and successful sign-ins, six failures from one address in 2 minutes, a big export
cat > nsportal_rules.xml <<'XML'
<group name="nslab,nsportal,">

  <rule id="100300" level="0">
    <decoded_as>nsportal</decoded_as>
    <description>nsportal messages grouped</description>
  </rule>

  <rule id="100301" level="5">
    <if_sid>100300</if_sid>
    <status>^fail$</status>
    <description>nsportal: failed sign-in for $(srcuser) from $(srcip)</description>
    <mitre>
      <id>T1110.001</id>
    </mitre>
    <group>authentication_failed,pci_dss_10.2.4,pci_dss_10.2.5,nist_800_53_AC.7,</group>
  </rule>

  <rule id="100302" level="3">
    <if_sid>100300</if_sid>
    <status>^ok$</status>
    <description>nsportal: sign-in for $(srcuser) from $(srcip)</description>
    <group>authentication_success,pci_dss_10.2.5,</group>
  </rule>

  <rule id="100303" level="10" frequency="6" timeframe="120">
    <if_matched_sid>100301</if_matched_sid>
    <same_srcip />
    <description>nsportal: 6 failed sign-ins from $(srcip) within 2 minutes</description>
    <mitre>
      <id>T1110.001</id>
    </mitre>
    <group>authentication_failures,pci_dss_10.2.4,pci_dss_11.4,nist_800_53_SI.4,</group>
  </rule>

  <rule id="100304" level="10">
    <if_sid>100300</if_sid>
    <action>^export_users$</action>
    <field name="rows">^\d\d\d\d+$</field>
    <description>nsportal: $(srcuser) exported $(rows) user records</description>
    <mitre>
      <id>T1213</id>
    </mitre>
    <group>pci_dss_10.2.2,nist_800_53_AU.6,</group>
  </rule>

</group>
XML
# Copy the decoders to the server's custom folder (sudo tee writes the file as root; > /dev/null hides tee's copy)
ssh wazuh-user@192.168.56.106 "sudo tee /var/ossec/etc/decoders/nsportal_decoders.xml" < nsportal_decoders.xml > /dev/null
# Copy the rules the same way
ssh wazuh-user@192.168.56.106 "sudo tee /var/ossec/etc/rules/nsportal_rules.xml" < nsportal_rules.xml > /dev/null
# Give both files the owner and permissions the manager expects
ssh wazuh-user@192.168.56.106 "sudo chown wazuh:wazuh /var/ossec/etc/decoders/nsportal_decoders.xml /var/ossec/etc/rules/nsportal_rules.xml && sudo chmod 660 /var/ossec/etc/decoders/nsportal_decoders.xml /var/ossec/etc/rules/nsportal_rules.xml"
# Write nine test lines: six failures and one success from one address, then two exports (4,812 rows and 12 rows)
for s in 01 02 03 04 05 06; do echo "Dec  3 06:30:$s portal01 nsportal[2211]: auth result=fail user=jlee src=198.51.100.77 method=password"; done > test.log
# Add the successful sign-in
echo "Dec  3 06:30:09 portal01 nsportal[2211]: auth result=ok user=jlee src=198.51.100.77 method=password" >> test.log
# Add the two exports
printf '%s\n' "Dec  3 06:31:15 portal01 nsportal[2211]: admin action=export_users user=jlee src=198.51.100.77 rows=4812" "Dec  3 06:31:20 portal01 nsportal[2211]: admin action=export_users user=mpark src=10.20.4.15 rows=12" >> test.log
# Run the first line through wazuh-logtest on the server and show all three phases (head stops before the second line's result)
head -n 1 test.log | ssh wazuh-user@192.168.56.106 "sudo /var/ossec/bin/wazuh-logtest" 2>&1 | sed -n '/Phase 1/,/Alert to be/p'
# Run all nine lines and print each one's rule, level and description
ssh wazuh-user@192.168.56.106 "sudo /var/ossec/bin/wazuh-logtest" < test.log 2>&1 | grep -E "^\s+(id|level|description): " | paste - - -
```

```text
**Phase 1: Completed pre-decoding.
	full event: 'Dec  3 06:30:01 portal01 nsportal[2211]: auth result=fail user=jlee src=198.51.100.77 method=password'
	timestamp: 'Dec  3 06:30:01'
	hostname: 'portal01'
	program_name: 'nsportal'

**Phase 2: Completed decoding.
	name: 'nsportal'
	parent: 'nsportal'
	method: 'password'
	srcip: '198.51.100.77'
	srcuser: 'jlee'
	status: 'fail'

**Phase 3: Completed filtering (rules).
	id: '100301'
	level: '5'
	description: 'nsportal: failed sign-in for jlee from 198.51.100.77'
	groups: '['nslab', 'nsportal', 'authentication_failed']'
	firedtimes: '1'
	mail: 'False'
	mitre.id: '['T1110.001']'
	mitre.tactic: '['Credential Access']'

	mitre.technique: '['Password Guessing']'
	nist_800_53: '['AC.7']'
	pci_dss: '['10.2.4', '10.2.5']'
**Alert to be generated.
	id: '100301'		level: '5'		description: 'nsportal: failed sign-in for jlee from 198.51.100.77'
	id: '100301'		level: '5'		description: 'nsportal: failed sign-in for jlee from 198.51.100.77'
	id: '100301'		level: '5'		description: 'nsportal: failed sign-in for jlee from 198.51.100.77'
	id: '100301'		level: '5'		description: 'nsportal: failed sign-in for jlee from 198.51.100.77'
	id: '100301'		level: '5'		description: 'nsportal: failed sign-in for jlee from 198.51.100.77'
	id: '100303'		level: '10'		description: 'nsportal: 6 failed sign-ins from 198.51.100.77 within 2 minutes'
	id: '100302'		level: '3'		description: 'nsportal: sign-in for jlee from 198.51.100.77'
	id: '100300'		level: '0'		description: 'nsportal messages grouped'
	id: '100300'		level: '0'		description: 'nsportal messages grouped'
```

Phase 1 found the syslog header, so `program_name` is `nsportal` and the parent decoder applies; phase 2 shows the child's four fields, `status` and `srcuser` among the fixed names and `method` as a dynamic one. Phase 3 shows what the tags buy: logtest looked `T1110.001` up in Wazuh's copy of ATT&CK and printed its tactic and name, and split the groups into `pci_dss` and `nist_800_53` lists. The nine-line run shows the frequency rule working: the sixth failure from 198.51.100.77 isn't reported as one more 100301 but as 100303 at level 10, the alert a SOC would want. A child rule's match replaces its parent's, so you get the stronger alert instead of both.

The last two lines are the mistake. Both exports stopped at 100300, level 0: the 4,812-row export raised nothing. The decoder had done its job: logtest showed `action: 'export_users'`. The rule hadn't. `<status>^fail$</status>` worked as a regular expression a few lines up, but `<action>^export_users$</action>` didn't: in this Wazuh version the anchored pattern never matched, and the plain string `export_users` does, as the next block shows. When an option's matching behavior is in doubt, test it rather than assume it works like its neighbor. Two characters made a detection silently dead, and only a test line that should fire could show it.

**Linux**

```bash
# Work in the lab folder
cd ~/m14depth
# Replace the regular expression in <action> with the plain string the option compares
sed -i 's#<action>^export_users$</action>#<action>export_users</action>#' nsportal_rules.xml
# Copy the fixed rules over the old file (tee keeps the file's owner and permissions)
ssh wazuh-user@192.168.56.106 "sudo tee /var/ossec/etc/rules/nsportal_rules.xml" < nsportal_rules.xml > /dev/null
# Run the two export lines through logtest again
tail -n 2 test.log | ssh wazuh-user@192.168.56.106 "sudo /var/ossec/bin/wazuh-logtest" 2>&1 | grep -E "^\s+(id|level|description|mitre.technique): "
```

```text
	id: '100304'
	level: '10'
	description: 'nsportal: jlee exported 4812 user records'
	mitre.technique: '['Data from Information Repositories']'
	id: '100300'
	level: '0'
	description: 'nsportal messages grouped'
```

The big export now raises 100304 at level 10 and the 12-row one still stops at level 0: the `<field>` test `^\d\d\d\d+$` accepts four or more digits. Logtest reads the rule files fresh each time, so none of this needed a restart. The live server does:

**Linux**

```bash
# Work in the lab folder
cd ~/m14depth
# Check that the whole ruleset loads (-t tests the configuration and exits)
ssh wazuh-user@192.168.56.106 "sudo /var/ossec/bin/wazuh-analysisd -t && echo ruleset OK"
# Restart the manager so the new decoder and rules go live
ssh wazuh-user@192.168.56.106 "sudo systemctl restart wazuh-manager"
# Give the manager 40 seconds to come back
sleep 40
# Save the server's UTC time as the start of this test
ssh wazuh-user@192.168.56.106 "date -u +%Y-%m-%dT%H:%M:%S" > T0
# Append the nine lines, with the current local time in the syslog header, to the file your agent follows
sed "s/^Dec  3 [0-9:]* /$(date '+%b %e %H:%M:%S') /" test.log >> /opt/nslab/replay.log
# Give Wazuh a minute
sleep 60
# Copy the server's alerts file here
ssh wazuh-user@192.168.56.106 "sudo cat /var/ossec/logs/alerts/alerts.json" > alerts.json
# Drop the last line if the server was still writing it (a cut-off line stops jq)
sed -i '$ { /}$/!d }' alerts.json
# Print the nsportal alerts since T0: rule, level, ATT&CK IDs and PCI DSS requirements
jq -r --arg t "$(cat T0)" 'select(.timestamp >= $t and ((.rule.groups // []) | index("nsportal"))) | "\(.rule.id) \(.rule.level) \(.rule.mitre.id // []) pci=\(.rule.pci_dss // [])"' alerts.json
```

```text
ruleset OK
100301 5 ["T1110.001"] pci=["10.2.4","10.2.5"]
100301 5 ["T1110.001"] pci=["10.2.4","10.2.5"]
100301 5 ["T1110.001"] pci=["10.2.4","10.2.5"]
100301 5 ["T1110.001"] pci=["10.2.4","10.2.5"]
100301 5 ["T1110.001"] pci=["10.2.4","10.2.5"]
100303 10 ["T1110.001"] pci=["10.2.4","11.4"]
100302 3 [] pci=["10.2.5"]
100304 10 ["T1213"] pci=["10.2.2"]
```

`wazuh-analysisd -t` is worth the habit: a broken XML file stops the manager from starting, and `-t` finds it while the old rules are still running. In the live queue the 12-row export and the parent group never appear, because nothing below level 3 is alerted.

If you count six 100301 and no 100303, send the nine lines again after two minutes. The server analyzes several lines at a time, and six lines written in the same second can be counted out of step. With two or four analysis threads that happened in 1 of 10 tries on January 1, 2027; with one thread, never in 10.

**With the supplied files.** `nsportal_rules.xml` is in the pack as first written, mistake included, and `try_rules.py` tries it on the nine lines without a server:

**Linux**

```bash
# Work in the supplied files
cd ~/m14files/14-07
# Put the first version's mistake back, in case you ran this block before
sed -i 's#<action>export_users</action>#<action>^export_users$</action>#' nsportal_rules.xml
# Try the decoders and rules on the nine lines: line 8, the big export, stops at level 0
python3 try_rules.py nsportal_decoders.xml nsportal_rules.xml test.log
# Make the same repair as above
sed -i 's#<action>^export_users$</action>#<action>export_users</action>#' nsportal_rules.xml
# Try the two export lines again
python3 try_rules.py nsportal_decoders.xml nsportal_rules.xml test.log | tail -n 2
# Now the real server's alerts for these lines: rule, level, ATT&CK IDs and PCI DSS requirements
jq -r --arg t "$(cat T0)" 'select(.timestamp >= $t and ((.rule.groups // []) | index("nsportal"))) | "\(.rule.id) \(.rule.level) \(.rule.mitre.id // []) pci=\(.rule.pci_dss // [])"' alerts.json
```

```text
 1  100301  level 5  nsportal: failed sign-in for jlee from 198.51.100.77
 2  100301  level 5  nsportal: failed sign-in for jlee from 198.51.100.77
 3  100301  level 5  nsportal: failed sign-in for jlee from 198.51.100.77
 4  100301  level 5  nsportal: failed sign-in for jlee from 198.51.100.77
 5  100301  level 5  nsportal: failed sign-in for jlee from 198.51.100.77
 6  100303  level 10  nsportal: 6 failed sign-ins from 198.51.100.77 within 2 minutes
 7  100302  level 3  nsportal: sign-in for jlee from 198.51.100.77
 8  100300  level 0  nsportal messages grouped
 9  100300  level 0  nsportal messages grouped
 8  100304  level 10  nsportal: jlee exported 4812 user records
 9  100300  level 0  nsportal messages grouped
100301 5 ["T1110.001"] pci=["10.2.4","10.2.5"]
100301 5 ["T1110.001"] pci=["10.2.4","10.2.5"]
100301 5 ["T1110.001"] pci=["10.2.4","10.2.5"]
100301 5 ["T1110.001"] pci=["10.2.4","10.2.5"]
100301 5 ["T1110.001"] pci=["10.2.4","10.2.5"]
100303 10 ["T1110.001"] pci=["10.2.4","11.4"]
100302 3 [] pci=["10.2.5"]
100304 10 ["T1213"] pci=["10.2.2"]
```

`try_rules.py` is a small, strict model of the features this example uses, not Wazuh. We asked `wazuh-logtest` 4.14.10 93 combinations of rules, decoders and log lines. The script gave the same rules, levels and descriptions in 45 of them and stopped with a message in the other 48. It stops at any tag, attribute or value it doesn't know, also at many that Wazuh accepts. Change a rule and try it. Two things to know: it counts a frequency rule's two minutes by the times in the log, while `wazuh-logtest` counts from when each line arrives, in a window that was up to two seconds longer. Where those two seconds decide, the script stops. And it can't tell you whether a server loads your files, or which of Wazuh's own rules would match too. Only `wazuh-logtest` and `wazuh-analysisd -t` on a server can. The server's answers for the nine lines are in `logtest-test-before.txt` and `logtest-test-after.txt`.

### Check your understanding

1. In which phase does Wazuh learn a line's program name, and why does the parent decoder depend on it?
2. A rule with `<action>^blocked$</action>` never fires, although logtest shows `action: 'blocked'`. Why?
3. Six failed sign-ins from one address raised five alerts of rule 100301 and one of 100303. Why not six of 100301 and one of 100303?

## Watching hosts: files, configuration and vulnerabilities

### The problem

Logs record what a program chose to write. Some of the most important evidence on a host is a state, not a message: a configuration file that now allows every network, an audit setting someone turned off, a library three versions behind its security fix. An agent can check these itself, without waiting for anything to log them. Wazuh does it with three modules: file integrity, security configuration assessment and vulnerability detection.

### File integrity: scheduled, real-time and who-data

[Python in depth: building a tested tool](../08_Scripting_automation_and_version_control/08-09_python-depth.md) (Lesson 8.9)'s fimcheck showed file integrity monitoring from the inside: hash a folder, keep a baseline, compare. Wazuh's agent does the same with its own database on the endpoint and sends differences to the server, which keeps a copy per agent. It has three modes. A scheduled scan runs every 43,200 seconds (12 hours) by default. **Real-time monitoring** (`realtime="yes"`, folders only) reports a change within seconds, using inotify on Linux. **Who-data** (`whodata="yes"`) adds who did it: on Windows the agent sets the folder's audit list (SACL) and the File System and Handle Manipulation audit policy itself and reads the resulting audit events; on Linux it uses the audit daemon (or eBPF, the other provider Wazuh documents). Real-time mode can't tell you the user, only who-data can. `report_changes="yes"` adds the lines that changed, for text files.

Wazuh's FIM rules are 554 (added, level 5), 550 (changed, level 7) and 553 (deleted, level 7). Their tags are worth reading: 550 carries ATT&CK T1565.001 (stored data manipulation) and every FIM rule carries PCI DSS 11.5, the requirement for change detection on critical files.

### Worked example: a changed file, on both agents

**Lab:** the Wazuh server, your WSL2 agent and, for the second half, the Windows agent. **File to use:** `alerts.json`, for the Linux half only. The Windows half has no file; read its output.

First the WSL2 agent gets one block of configuration for the rest of this lesson: Suricata's alerts, a web server's access log, and real-time FIM with diffs on a folder of configuration files. This needs `sudo`.

**Linux**

```bash
# Make the folders for Suricata's alerts, the web log and the watched configuration, and make you their owner
sudo mkdir -p /opt/nslab/suricata /opt/nslab/web /opt/nslab/config && sudo chown "$USER": /opt/nslab/suricata /opt/nslab/web /opt/nslab/config
# Back up the agent's configuration, unless the backup is already there, keeping its permissions (-p)
sudo test -e /var/ossec/etc/ossec.conf.m14depth || sudo cp -p /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.m14depth
# Append one block: Suricata's alerts (JSON), an Apache access log, and real-time FIM with diffs on /opt/nslab/config
sudo tee -a /var/ossec/etc/ossec.conf > /dev/null <<'XML'

<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/opt/nslab/suricata/eve.json</location>
  </localfile>
  <localfile>
    <log_format>apache</log_format>
    <location>/opt/nslab/web/access.log</location>
  </localfile>
  <syscheck>
    <directories realtime="yes" report_changes="yes">/opt/nslab/config</directories>
  </syscheck>
</ossec_config>
XML
# Restart the agent so it reads the new configuration
sudo systemctl restart wazuh-agent
# Show the agent's log lines about /opt/nslab
sudo grep "opt/nslab" /var/ossec/logs/ossec.log | tail -n 6
```

Real output:

```text
2026/12/02 23:58:29 wazuh-logcollector: INFO: (1950): Analyzing file: '/opt/nslab/replay.json'.
2026/12/02 23:58:29 wazuh-logcollector: INFO: (1950): Analyzing file: '/opt/nslab/replay.log'.
2026/12/02 23:58:29 wazuh-logcollector: ERROR: (1103): Could not open file '/opt/nslab/suricata/eve.json' due to [(2)-(No such file or directory)].
2026/12/02 23:58:29 wazuh-logcollector: INFO: (1950): Analyzing file: '/opt/nslab/suricata/eve.json'.
2026/12/02 23:58:29 wazuh-logcollector: ERROR: (1103): Could not open file '/opt/nslab/web/access.log' due to [(2)-(No such file or directory)].
2026/12/02 23:58:29 wazuh-logcollector: INFO: (1950): Analyzing file: '/opt/nslab/web/access.log'.
```

The two errors are expected: neither file exists yet, and the agent keeps checking for them. The `apache` format covers Apache access and error logs. Now change a file in the watched folder: create it, open it up to every network, then delete it.

**Linux**

```bash
# Work in the lab folder
cd ~/m14depth
# Save the server's UTC time as the start of this test
ssh wazuh-user@192.168.56.106 "date -u +%Y-%m-%dT%H:%M:%S" > T1
# Create a configuration file that allows one admin network, and wait 15 seconds
echo 'admin_networks = 10.20.4.0/24' > /opt/nslab/config/portal.conf; sleep 15
# Add a line that allows every address, and wait
echo 'admin_networks = 0.0.0.0/0' >> /opt/nslab/config/portal.conf; sleep 15
# Delete the file, and give Wazuh time to report it
rm /opt/nslab/config/portal.conf; sleep 30
# Copy the server's alerts file here
ssh wazuh-user@192.168.56.106 "sudo cat /var/ossec/logs/alerts/alerts.json" > alerts.json
# Drop the last line if the server was still writing it (a cut-off line stops jq)
sed -i '$ { /}$/!d }' alerts.json
# Print this agent's FIM alerts since T1: rule, level, event, mode, path, and the diff (@json shows its line breaks as \n)
jq -r --arg t "$(cat T1)" 'select(.timestamp >= $t and .agent.name == "nslab-wsl" and .syscheck != null) | "\(.rule.id) \(.rule.level) \(.syscheck.event) \(.syscheck.mode) \(.syscheck.path) diff=\(.syscheck.diff // "" | @json)"' alerts.json
```

```text
554 5 added realtime /opt/nslab/config/portal.conf diff=""
550 7 modified realtime /opt/nslab/config/portal.conf diff="1a2\n> admin_networks = 0.0.0.0/0\n"
553 7 deleted realtime /opt/nslab/config/portal.conf diff=""
```

The diff is in the `diff` command's own notation: `1a2` means "after line 1, line 2 was added", and `>` marks the new line. A reviewer sees the change itself without opening the server. What the alert can't say is who did it: the mode is `realtime`, and there's no user anywhere in the alert.

**With the supplied files:**

**Linux**

```bash
# Work in the supplied files
cd ~/m14files/14-07
# Print the agent's FIM alerts since T1: rule, level, event, mode, path and the diff
jq -r --arg t "$(cat T1)" 'select(.timestamp >= $t and .agent.name == "nslab-wsl" and .syscheck != null) | "\(.rule.id) \(.rule.level) \(.syscheck.event) \(.syscheck.mode) \(.syscheck.path) diff=\(.syscheck.diff // "" | @json)"' alerts.json
# Is there a user in any of them? Count the alerts that carry who-data
jq -r --arg t "$(cat T1)" 'select(.timestamp >= $t and .syscheck.audit != null) | .rule.id' alerts.json | wc -l
```

```text
554 5 added realtime /opt/nslab/config/portal.conf diff=""
550 7 modified realtime /opt/nslab/config/portal.conf diff="1a2\n> admin_networks = 0.0.0.0/0\n"
553 7 deleted realtime /opt/nslab/config/portal.conf diff=""
0
```

On Windows the same test can name the person. In an Administrator PowerShell on the Windows VM, add a folder with `whodata="yes"` to the agent, together with Defender's event channel, which concept 3 uses. An **event channel** is one of Windows' named logs, read by the agent with `log_format` `eventchannel`.

**Windows PowerShell**

```powershell
# Make the folder to watch
New-Item -ItemType Directory -Force -Path C:\NorthstarLab\watched-who | Out-Null
# Back up the agent's configuration, unless the backup is already there
if (-not (Test-Path 'C:\Program Files (x86)\ossec-agent\ossec.conf.m14depth')) { Copy-Item 'C:\Program Files (x86)\ossec-agent\ossec.conf' 'C:\Program Files (x86)\ossec-agent\ossec.conf.m14depth' }
# Append one block: Defender's Operational log, and who-data FIM with diffs on the folder
Add-Content -Path 'C:\Program Files (x86)\ossec-agent\ossec.conf' -Encoding UTF8 -Value @'

<ossec_config>
  <localfile>
    <location>Microsoft-Windows-Windows Defender/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <syscheck>
    <directories whodata="yes" report_changes="yes">C:\NorthstarLab\watched-who</directories>
  </syscheck>
</ossec_config>
'@
# Restart the agent service
Restart-Service WazuhSvc
# After about three minutes, show the agent's log lines about the folder and the who-data engine
Get-Content 'C:\Program Files (x86)\ossec-agent\ossec.log' | Select-String -Pattern 'watched-who|Whodata engine'
```

The course's run printed these, among others (the date and times are the VM's local time):

```text
2026/12/03 11:54:06 wazuh-agent: INFO: (6003): Monitoring path: 'c:\northstarlab\watched-who', with options 'size | permissions | owner | group | mtime | inode | hash_md5 | hash_sha1 | hash_sha256 | attributes | report_changes | whodata'.
2026/12/03 11:56:22 wazuh-agent: INFO: (6019): File integrity monitoring real-time Whodata engine started.
```

Notice the gap. The who-data engine started 2 minutes 16 seconds after the agent, when the first full FIM scan had finished (the log shows scan end at 11:56:19 on a 1-core VM). The course's first test changed a file at 11:55, inside that gap, and produced no FIM alert at all. Wait for the `(6019)` line before you test. Then:

**Windows PowerShell**

```powershell
# Create a text file in the watched folder, and wait 20 seconds
Set-Content -Path C:\NorthstarLab\watched-who\rates.txt -Value 'rate_jlee=31.50'; Start-Sleep 20
# Add a line, and wait
Add-Content -Path C:\NorthstarLab\watched-who\rates.txt -Value 'rate_jlee=95.00'; Start-Sleep 20
# Delete the file
Remove-Item C:\NorthstarLab\watched-who\rates.txt
```

Back in WSL2, read the three alerts:

**Linux**

```bash
# Work in the lab folder
cd ~/m14depth
# Copy the server's alerts file here
ssh wazuh-user@192.168.56.106 "sudo cat /var/ossec/logs/alerts/alerts.json" > alerts.json
# Drop the last line if the server was still writing it (a cut-off line stops jq)
sed -i '$ { /}$/!d }' alerts.json
# Print the Windows agent's FIM alerts for rates.txt: rule, event, user, process, diff
jq -r 'select(.agent.name == "nslab-win" and (.syscheck.path // "" | endswith("rates.txt"))) | "\(.rule.id) \(.syscheck.event) user=\(.syscheck.audit.user.name) process=\(.syscheck.audit.process.name) diff=\(.syscheck.diff // "" | @json)"' alerts.json
```

```text
554 added user=Administrator process=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe diff=""
550 modified user=Administrator process=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe diff="---\n> rate_jlee=95.00\n"
553 deleted user=Administrator process=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe diff=""
```

Every line names the account and the program. Who-data still has limits worth stating in a report: it names the account the process ran as, so a shared admin account or a stolen session shows up as that account; and if another tool changes the audit policy, Wazuh's documentation says FIM falls back to real-time mode for those folders.

### Security configuration assessment

**Security configuration assessment** is the agent module that checks a host against a policy file of hardening checks, usually a CIS Benchmark ([Baselines, updates and server roles](../07_Windows/07-07_windows-baselines.md) (Lesson 7.7)), and reports each check as passed, failed or not applicable. Policies are YAML files: each check has an ID, a title, a rationale and a remediation, compliance mappings, and a `condition` (`all`, `any` or `none`) over `rules`. A rule names what to look at with a letter: `f:` a file, `d:` a directory, `p:` a process, `c:` a command's output, `r:` a Windows registry key. The agent scans at start and every 12 hours, sends only what changed, and the server raises an alert when a check changes status. Each agent loads the policy that matches its system; here the Windows agent's was `cis_win11_enterprise.yml`, CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0, and the WSL2 agent got CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0. This is the check the next example fixes, as written in that policy:

```text
  - id: 26144
    title: "Ensure 'Audit Process Creation' is set to include 'Success'."
    condition: all
    rules:
      - 'c:auditpol.exe /get /subcategory:"Process Creation" -> r:Success'
```

The rule runs `auditpol` and passes if its output contains `Success`. Don't confuse this module with software composition analysis ([Security testing tools: SAST, DAST and SCA](../20_Secure_development_and_supply_chain/20-03_sast-dast-sca.md) (Lesson 20.3)), which also shortens to SCA: one checks a host's settings, the other a program's dependencies.

### Worked example: a 26% score, and one check fixed

**Lab:** the Wazuh server and both agents. **File to use:** `sca.json` and `sca-alerts.json`, from the Ubuntu agent only. The Windows result has no file; read its output.

The Wazuh server's API answers the same questions as the dashboard's Configuration Assessment page. The prebuilt VM ships with the API account `wazuh` (password `wazuh`), public like its other passwords, so this works only on the host-only network. In the block, `003` and `005` are the course's WSL2 and Windows agents. Yours probably have other numbers: list them on the VM with `sudo /var/ossec/bin/agent_control -l`, as in [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3), and put your two IDs in the `for` list.

**Linux**

```bash
# Work in the lab folder
cd ~/m14depth
# On the Wazuh VM: get an API token, then print each agent's policy summary
ssh wazuh-user@192.168.56.106 'T=$(curl -sk -u wazuh:wazuh -X POST "https://127.0.0.1:55000/security/user/authenticate?raw=true"); for a in 003 005; do curl -sk -H "Authorization: Bearer $T" "https://127.0.0.1:55000/sca/$a"; echo; done' > sca.json
# Print policy, passed, failed, not applicable and score
jq -r '.data.affected_items[] | "\(.policy_id): pass \(.pass), fail \(.fail), not applicable \(.invalid), score \(.score)%"' sca.json
```

```text
cis_ubuntu24-04: pass 105, fail 109, not applicable 65, score 49%
cis_win11_enterprise: pass 123, fail 347, not applicable 12, score 26%
```

The score is passed divided by passed plus failed. This Windows 11 evaluation VM, with nothing but the lab's changes on it, scores about a quarter, which isn't a sign the lab is broken: CIS Level 1 is far stricter than Windows' defaults, and a real organization applies it through Group Policy ([Baselines, updates and server roles](../07_Windows/07-07_windows-baselines.md) (Lesson 7.7)), then accepts a list of documented exceptions. The score is a starting point for that list, not a grade.

Check 26144 is a good one to fix because it matters to the SOC: Process Creation auditing is what makes Windows log event 4688, "a new process has been created", which Wazuh's rule 67027 alerts on. In the Administrator PowerShell:

**Windows PowerShell**

```powershell
# Show the current setting
auditpol.exe /get /subcategory:"Process Creation"
# Turn on success auditing for process creation
auditpol.exe /set /subcategory:"Process Creation" /success:enable
# Restart the agent so the configuration assessment runs again now, not in 12 hours
Restart-Service WazuhSvc
```

```text
System audit policy
Category/Subcategory                      Setting
Detailed Tracking
  Process Creation                        No Auditing
The command was successfully executed.
```

**Linux**

```bash
# Work in the lab folder
cd ~/m14depth
# Copy the server's alerts file here
ssh wazuh-user@192.168.56.106 "sudo cat /var/ossec/logs/alerts/alerts.json" > alerts.json
# Drop the last line if the server was still writing it (a cut-off line stops jq)
sed -i '$ { /}$/!d }' alerts.json
# Print the status change for check 26144
jq -r 'select(.agent.name == "nslab-win" and .rule.id == "19010") | "\(.timestamp[0:19]) \(.rule.id) \(.rule.level) \(.rule.description)"' alerts.json | grep "Process Creation"
# Print the Windows audit policy change alerts (event 4719) from the same minutes: who changed what
jq -r 'select(.agent.name == "nslab-win" and .rule.id == "60112" and .timestamp >= "2026-12-03T19:54" and .timestamp < "2026-12-03T20:04") | .data.win.eventdata | "60112 by \(.subjectUserName): subcategory \(.subcategoryId) \(.auditPolicyChanges)"' alerts.json
# Count the Windows process-creation events (rule 67027, event 4688) in the first ten minutes after the change
jq -r 'select(.agent.name == "nslab-win" and .rule.id == "67027" and .timestamp >= "2026-12-03T19:54" and .timestamp < "2026-12-03T20:04") | .rule.id' alerts.json | wc -l
```

```text
2026-12-03T19:56:53 19010 3 CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0: Ensure 'Audit Process Creation' is set to include 'Success'.: Status changed from failed to passed
60112 by STUDENT$: subcategory %%12800 Success added
60112 by STUDENT$: subcategory %%12807 Success added
201
```

Rule 19010 is the assessment noticing the fix. The 60112 alerts are a lesson in reading before concluding: both are Windows event 4719, "audit policy changed", but the account is `STUDENT$`, the computer itself, and the subcategories `%%12800` and `%%12807` are File System and Handle Manipulation, the two the who-data engine switched on at the minute it started. The change made with `auditpol` raised no 4719 alert at all in this run; an alert you'd expect and didn't get is something to investigate, not to assume. The last number is the side effect: a setting that was silent became a steady stream of new events in ten minutes on one idle VM. Fixing a configuration check can change your SIEM's volume, which is why hardening changes go through change control ([Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6)). If you're comparing with your own run, put your own times in the last command.

**With the supplied files.** The pack holds the result of its own Ubuntu agent, a container, so the numbers differ from the ones above. It comes from a separate run, for which the module and this policy were set up by hand. The check repaired between the two files is 35594: `/etc/crontab` was made readable by root alone.

**Linux**

```bash
# Work in the supplied files
cd ~/m14files/14-07
# Print policy, passed, failed, not applicable and score
jq -r '.data.affected_items[] | "\(.policy_id): pass \(.pass), fail \(.fail), not applicable \(.invalid), score \(.score)%"' sca.json
# Print the status changes after the repair
jq -r '"\(.rule.id) \(.rule.level) \(.rule.description)"' sca-alerts.json
```

```text
cis_ubuntu24-04: pass 97, fail 112, not applicable 70, score 46%
19010 3 CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0.: Ensure permissions on /etc/crontab are configured.: Status changed from failed to passed
```

### Vulnerability detection

**Syscollector** is the agent module that inventories a host: operating system, hardware, network settings, open ports, processes and installed packages. **Vulnerability detection** is the server module that compares each agent's package inventory with Wazuh's vulnerability feed and marks a package vulnerable when its version falls in a CVE's affected range. The feed comes from Wazuh's threat intelligence service at cti.wazuh.com and the prebuilt VM's configuration refreshes it every 60 minutes (`<feed-update-interval>60m`), which means the server needs the internet. The course's host-only server got it through a second VirtualBox network adapter set to NAT, added after a snapshot and removed at the end: NAT lets the VM reach out but nothing on your home network can reach in. Results land in the indexer as state, one document per finding; Wazuh raises alerts only when a vulnerability appears or is solved after the first scan, not during it.

### Worked example: a finding, checked

**Lab:** the Wazuh server with the temporary network adapter. **File to use:** none. The pack's run had no vulnerability feed; read the output.

**Linux**

```bash
# Work in the lab folder
cd ~/m14depth
# On the Wazuh VM: count findings per agent and severity in the indexer's vulnerability index (dashboard account admin, public on the prebuilt VM)
ssh wazuh-user@192.168.56.106 "curl -sk -u admin:admin 'https://127.0.0.1:9200/wazuh-states-vulnerabilities-*/_search' -H 'Content-Type: application/json' -d '{\"size\":0,\"aggs\":{\"a\":{\"terms\":{\"field\":\"agent.name\"},\"aggs\":{\"s\":{\"terms\":{\"field\":\"vulnerability.severity\"}}}}}}'" > vd.json
# Print each agent's total and its severities
jq -r '.aggregations.a.buckets[] | "\(.key) \(.doc_count): \([.s.buckets[] | "\(.key) \(.doc_count)"] | join(", "))"' vd.json
# Ask for the WSL2 agent's critical findings: package, version, CVE and score
ssh wazuh-user@192.168.56.106 "curl -sk -u admin:admin 'https://127.0.0.1:9200/wazuh-states-vulnerabilities-*/_search' -H 'Content-Type: application/json' -d '{\"size\":10,\"query\":{\"bool\":{\"filter\":[{\"term\":{\"agent.name\":\"nslab-wsl\"}},{\"term\":{\"vulnerability.severity\":\"Critical\"}}]}}}'" > crit.json
# Print them, sorted by package name
jq -r '.hits.hits[]._source | "\(.package.name) \(.package.version) \(.vulnerability.id) \(.vulnerability.score.base)"' crit.json | sort
# Check what Ubuntu offers for the first package on your own machine
apt-cache policy libcjson1 | head -n 4
```

```text
nslab-wsl 29: High 11, Medium 8, Critical 6, Low 3, - 1
nslab-win 2: High 1, Medium 1
libcjson1 1.7.17-1 CVE-2025-57052 9.8
libmosquitto1 2.0.18-1build3 CVE-2024-10525 9.8
libwebsockets19t64 4.3.3-1.1build3 CVE-2026-19773 9.8
mosquitto 2.0.18-1build3 CVE-2024-10525 9.8
mosquitto-clients 2.0.18-1build3 CVE-2024-10525 9.8
python3-git 3.1.37-3 CVE-2026-44243 9.1
libcjson1:
  Installed: 1.7.17-1
  Candidate: 1.7.17-1
  Version table:
```

A finding is a lead, not a verdict. The inventory is right about the version installed; whether that version is actually vulnerable depends on the feed's affected range, and Linux distributions often fix a CVE in their own package without changing the upstream version number. `apt-cache policy` shows whether Ubuntu offers anything newer: if the candidate equals the installed version, there's no update to apply, and the next step is the distribution's own security tracker for that CVE, not a ticket to "patch now". The point here is that the SIEM now holds an inventory and a vulnerability state for every agent, which an analyst can join to an alert ("is the host this alert came from vulnerable to what the alert describes?").

### Check your understanding

4. A configuration file in a real-time FIM folder was changed. What does the alert tell you, and what can't it tell you?
5. You add a who-data folder, restart the agent, change a file at once, and get no alert. What's the likely reason, and what log line do you wait for?
6. Your Windows hosts score 26% on the CIS policy. Is that an incident? What do you do with the score?

## Network, web and Windows sources

### The problem

An agent's own modules see one host. A SOC also needs the network sensor's view, the web server's view of its own requests, and the endpoint protection product's verdicts, in the same queue, at levels that mean something. Bringing a source in takes one `<localfile>` block. Making its alerts useful takes testing it with traffic you know the answer to.

### Three sources in one configuration

Suricata writes EVE JSON, one object per line, and Wazuh's JSON decoder turns every key into a field. Wazuh's rule 86600 (level 0) groups every Suricata event and its child 86601 raises each `event_type` `alert` at level 3 with the signature in the description. The other event types (`http`, `flow`, `fileinfo` and so on) stay at level 0. Level 3 for every Suricata alert is a choice you'll want to change, because Suricata's own `severity` field and the signature's category say far more.

Suricata's rules are written with address variables, and **HOME_NET** is the one that defines "your" network; `EXTERNAL_NET` is usually set to everything else. Ubuntu's `/etc/suricata/suricata.yaml` sets HOME_NET to the three private ranges, 192.168.0.0/16, 10.0.0.0/8 and 172.16.0.0/12, which leaves out 127.0.0.0/8. A lab web server on 127.0.0.1 therefore isn't "home" to Suricata, and rules written for traffic into the home network never match it. The worked example sets both variables on the command line, as Wazuh's own Suricata guide does for EXTERNAL_NET.

Web servers write one access-log line per request. Wazuh's rule 31100 groups them; its children look at the URL and the status code: 31101 for a 4xx response, 31103 for SQL injection strings, 31104 for common attack strings such as `../..`, 31105 for cross-site scripting, and 31106 when one of those got a 200. Frequency rules sit on top: 31151 fires on 14 4xx responses from one address within 90 seconds, which is what a content scanner looks like.

Windows Defender writes its verdicts to the event channel you added in concept 2. Event 1116 (malware detected) raises rule 62123 at level 12, and the action Defender took raises 62124.

### Worked example: a scan and three attack strings, seen twice

**Lab:** the Wazuh server and your WSL2 agent. The scan and the Suricata run need only WSL2. **File to use:** the block at the end of this example, on `access.log`, `suri/eve.json` and `alerts.json`.

The web half runs Apache as your account on 127.0.0.1:8080, as [Storage, kernel, network and services](../03_Linux_fundamentals/03-08_linux-system.md) (Lesson 3.8) did, but writing its access log where the agent now reads it, in the combined format so the user agent is logged. The block captures the loopback traffic with `tcpdump` at the same time, which needs `sudo`. `-i lo` matters: capturing on `-i any` writes a "Linux cooked v2" link type that Ubuntu's Suricata 7.0.3 refused to read in the course's run ("pcap file reader thread failed to initialize"). Then it sends three classic attack strings with `curl` and runs `nmap` with service detection and two web scripts, one of them `http-enum`, which requests hundreds of known paths. All of it goes to your own machine.

**Linux**

```bash
# Work in the lab folder
cd ~/m14depth
# Make the web folder and its page
mkdir -p /opt/nslab/web/site && echo '<h1>Northstar portal (lab)</h1>' > /opt/nslab/web/site/index.html
# Write Apache's configuration: 127.0.0.1:8080 only, four modules, the combined log format into /opt/nslab/web/access.log
cat > /opt/nslab/web/httpd.conf <<'EOF'
ServerRoot "/opt/nslab/web"
ServerName localhost
Listen 127.0.0.1:8080
PidFile "/opt/nslab/web/httpd.pid"
LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
LoadModule dir_module /usr/lib/apache2/modules/mod_dir.so
LoadModule mime_module /usr/lib/apache2/modules/mod_mime.so
TypesConfig /etc/mime.types
DocumentRoot "/opt/nslab/web/site"
<Directory "/opt/nslab/web/site">
    Require all granted
</Directory>
DirectoryIndex index.html
ErrorLog "/opt/nslab/web/error.log"
LogFormat "%h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\"" combined
CustomLog "/opt/nslab/web/access.log" combined
EOF
# Start Apache as your account (-k start)
/usr/sbin/apache2 -f /opt/nslab/web/httpd.conf -k start
# Create the file for Suricata's alerts now, still empty, so that the agent opens it during the same wait
touch /opt/nslab/suricata/eve.json
# Give the agent time to find and open both files before anything is written to them
sleep 70
# Save the server's UTC time as the start of this test
ssh wazuh-user@192.168.56.106 "date -u +%Y-%m-%dT%H:%M:%S" > T2
# Ask for your sudo password now, so the background capture can start without asking
sudo -v
# Capture loopback traffic to port 8080 in the background for 60 seconds (sudo: capturing needs root)
sudo timeout 60 tcpdump -i lo -U -w web.pcap 'tcp port 8080' 2> tcpdump.err &
# Give tcpdump two seconds to start
sleep 2
# A SQL injection string, a cross-site scripting string and a path traversal string; print each status code
curl -s -o /dev/null -w '%{http_code} sqli\n' "http://127.0.0.1:8080/login?user=admin'%20union%20select%20null,null--"
# The cross-site scripting string
curl -s -o /dev/null -w '%{http_code} xss\n' "http://127.0.0.1:8080/search?q=%3Cscript%3Ealert(1)%3C/script%3E"
# The traversal string
curl -s -o /dev/null -w '%{http_code} traversal\n' "http://127.0.0.1:8080/files?name=../../../../etc/passwd"
# nmap: connect scan of port 8080, service version detection (-sV) and two web scripts; keep the report's middle lines
nmap -sT -sV -p 8080 --script http-title,http-enum 127.0.0.1 | sed -n '4,8p'
# Wait for the capture to end, then count the access log's lines by status code
wait; awk '{print $9}' /opt/nslab/web/access.log | sort | uniq -c
```

Real output:

```text
404 sqli
404 xss
404 traversal

PORT     STATE SERVICE VERSION
8080/tcp open  http    Apache httpd 2.4.58 ((Ubuntu))
|_http-title: Site doesn't have a title (text/html).
|_http-server-header: Apache/2.4.58 (Ubuntu)
     18 200
      5 400
   2196 404
```

The page doesn't exist at any of those addresses, so every attack string got a 404, and `http-enum` made thousands of requests for paths that aren't there. Now the same traffic, twice: as Wazuh read it from the access log, and as Suricata saw it on the wire.

**Linux**

```bash
# Work in the lab folder
cd ~/m14depth
# Give Wazuh a minute, then copy the server's alerts file here
sleep 60; ssh wazuh-user@192.168.56.106 "sudo cat /var/ossec/logs/alerts/alerts.json" > alerts.json
# Drop the last line if the server was still writing it (a cut-off line stops jq)
sed -i '$ { /}$/!d }' alerts.json
# Count the WSL2 agent's web alerts since T2 by count, level, rule and description, highest level first
jq -r --arg t "$(cat T2)" 'select(.timestamp >= $t and .agent.name == "nslab-wsl" and ((.rule.groups // []) | index("web"))) | "\(.rule.level) \(.rule.id) \(.rule.description)"' alerts.json | sort | uniq -c | sort -k2,2nr -k1,1nr
```

```text
     95 10 31151 Multiple web server 400 error codes from same source ip.
      1 10 31153 Multiple common web attacks from same source ip.
      1 7 31103 SQL injection attempt.
     10 6 31104 Common web attack.
      3 6 31516 Suspicious URL access.
      1 6 31105 XSS (Cross Site Scripting) attempt.
   1231 5 31101 Web server 400 error code.
```

**Linux**

```bash
# Work in the lab folder
cd ~/m14depth
# Run Suricata over the capture as your account (-k none: don't check checksums), with 127.0.0.0/8 counted as home and everything else external
mkdir -p suri && suricata -r web.pcap -l suri -k none --set 'vars.address-groups.HOME_NET=[127.0.0.0/8,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]' --set 'vars.address-groups.EXTERNAL_NET=any' > suri/run.txt 2>&1
# Count Suricata's alerts by signature ID and name
jq -r 'select(.event_type == "alert") | "\(.alert.signature_id) \(.alert.signature)"' suri/eve.json | sort | uniq -c | sort -rn
```

```text
    633 2009358 ET SCAN Nmap Scripting Engine User-Agent Detected (Nmap Scripting Engine)
     13 2024364 ET SCAN Possible Nmap User-Agent Observed
      3 2034567 ET HUNTING curl User-Agent to Dotted Quad
      2 2049400 ET WEB_SERVER /etc/passwd Detected in URI
      2 2033089 ET EXPLOIT Cisco RV320/RV325 Config Disclosure Attempt Inbound (CVE-2019-1653)
      2 2012116 ET WEB_SERVER DD-WRT Information Disclosure Attempt
      1 2009714 ET WEB_SERVER Script tag in URI Possible Cross Site Scripting Attempt
```

Suricata raised 656 alerts from one scan and three requests. The two views overlap and differ. Both saw the scan, the script tag and the request for `passwd`. Only Wazuh's rule 31103 named the SQL injection; Suricata noticed just its curl user agent. Together they cover more than either alone. Wazuh's web rules judged the requests by their URLs and status codes and added frequency alerts for the flood of 404s; Suricata judged them by their content, including the user agent `Nmap Scripting Engine`, which the access log records but no Wazuh web rule looks at. Two of Suricata's signatures are misleading if read by name alone: "Cisco RV320/RV325 Config Disclosure" and "DD-WRT Information Disclosure" fired because `http-enum` asked for those products' well-known paths, not because anything here is a Cisco router. Read the request, not only the signature's name.

Now send Suricata's alerts to Wazuh, then make them mean something. The block appends only the `alert` lines to the file the agent follows, waits, and counts what Wazuh raised. Then it adds rule 100310: a child of 86601 for Suricata's Nmap signatures, at level 8 with ATT&CK T1595.002, and `ignore="120"`, which stops the rule firing again for 120 seconds after it fires. The block sends the same alerts again to see what that does.

**Linux**

```bash
# Work in the lab folder
cd ~/m14depth
# Save the server's UTC time
ssh wazuh-user@192.168.56.106 "date -u +%Y-%m-%dT%H:%M:%S" > T3
# Append Suricata's alert lines, one JSON object per line (-c), to the file the agent follows
jq -c 'select(.event_type == "alert")' suri/eve.json >> /opt/nslab/suricata/eve.json
# Give Wazuh a minute, then copy the alerts file here
sleep 60; ssh wazuh-user@192.168.56.106 "sudo cat /var/ossec/logs/alerts/alerts.json" > alerts.json
# Drop the last line if the server was still writing it (a cut-off line stops jq)
sed -i '$ { /}$/!d }' alerts.json
# Count the Suricata alerts Wazuh raised since T3 by level and rule
jq -r --arg t "$(cat T3)" 'select(.timestamp >= $t and ((.rule.groups // []) | index("suricata"))) | "\(.rule.level) \(.rule.id)"' alerts.json | sort | uniq -c
# Write rule 100310: Suricata's Nmap signatures at level 8 with ATT&CK T1595.002, at most once every 120 seconds
cat > suricata_rules.xml <<'XML'
<group name="nslab,suricata,">

  <rule id="100310" level="8" ignore="120">
    <if_sid>86601</if_sid>
    <field name="alert.signature">^ET SCAN Nmap</field>
    <description>Suricata: Nmap scripted scan from $(src_ip) to port $(dest_port)</description>
    <mitre>
      <id>T1595.002</id>
    </mitre>
    <group>recon,pci_dss_11.4,</group>
  </rule>

</group>
XML
# Copy it to the server, set its owner and permissions, test the ruleset and restart the manager
ssh wazuh-user@192.168.56.106 "sudo tee /var/ossec/etc/rules/suricata_rules.xml > /dev/null && sudo chown wazuh:wazuh /var/ossec/etc/rules/suricata_rules.xml && sudo chmod 660 /var/ossec/etc/rules/suricata_rules.xml && sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager" < suricata_rules.xml
# Give the manager 40 seconds, then save the server's time again
sleep 40; ssh wazuh-user@192.168.56.106 "date -u +%Y-%m-%dT%H:%M:%S" > T4
# Send the same alert lines again
jq -c 'select(.event_type == "alert")' suri/eve.json >> /opt/nslab/suricata/eve.json
# Give Wazuh a minute, then copy the alerts file and count by level and rule since T4
sleep 60; ssh wazuh-user@192.168.56.106 "sudo cat /var/ossec/logs/alerts/alerts.json" > alerts.json
# Drop the last line if the server was still writing it (a cut-off line stops jq)
sed -i '$ { /}$/!d }' alerts.json
# Count again
jq -r --arg t "$(cat T4)" 'select(.timestamp >= $t and ((.rule.groups // []) | index("suricata"))) | "\(.rule.level) \(.rule.id)"' alerts.json | sort | uniq -c
```

```text
    656 3 86601
    655 3 86601
      1 8 100310
```

Before the rule, all 656 Suricata alerts arrived at level 3. After it, the first Nmap signature raised one alert at level 8 with an ATT&CK tag, which is what an analyst needs to notice the scan. The surprise is the other line: 655 alerts still arrived at level 3 under 86601. While rule 100310 is inside its 120-second `ignore` window, a matching event doesn't disappear; it falls back to the parent rule. `ignore` limits how often the stronger alert fires, not how many events reach the queue. Cutting the volume itself is a job for the sensor (Suricata's own `threshold` and `suppress` settings) or for deciding which event types the agent forwards. Tune by grading the signatures you've seen in your own traffic, one narrow child rule at a time, as [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3) tuned rule 531, and check the queue after each change, not just the new rule.

**With the supplied files.** The pack's scan sent the same requests, and Suricata raised the same 656 alerts. Wazuh's web counts differ a little, as they do on every run:

**Linux**

```bash
# Work in the supplied files
cd ~/m14files/14-07
# Count the access log's lines by status code
awk '{print $9}' access.log | sort | uniq -c
# Count the agent's web alerts since T2 by count, level, rule and description, highest level first
jq -r --arg t "$(cat T2)" 'select(.timestamp >= $t and .agent.name == "nslab-wsl" and ((.rule.groups // []) | index("web"))) | "\(.rule.level) \(.rule.id) \(.rule.description)"' alerts.json | sort | uniq -c | sort -k2,2nr -k1,1nr
# Count Suricata's own alerts by signature ID and name
jq -r 'select(.event_type == "alert") | "\(.alert.signature_id) \(.alert.signature)"' suri/eve.json | sort | uniq -c | sort -rn
# Count the Suricata alerts in Wazuh by level and rule: before rule 100310 went live
jq -r --arg t "$(cat T3)" --arg u "$(cat T4)" 'select(.timestamp >= $t and .timestamp < $u and ((.rule.groups // []) | index("suricata"))) | "before: \(.rule.level) \(.rule.id)"' alerts.json | sort | uniq -c
# The same count after it went live
jq -r --arg t "$(cat T4)" 'select(.timestamp >= $t and ((.rule.groups // []) | index("suricata"))) | "after: \(.rule.level) \(.rule.id)"' alerts.json | sort | uniq -c
```

```text
     18 200
      5 400
   2196 404
     94 10 31151 Multiple web server 400 error codes from same source ip.
      1 7 31103 SQL injection attempt.
      8 6 31104 Common web attack.
      1 6 31105 XSS (Cross Site Scripting) attempt.
      1 6 31516 Suspicious URL access.
   1232 5 31101 Web server 400 error code.
    633 2009358 ET SCAN Nmap Scripting Engine User-Agent Detected (Nmap Scripting Engine)
     13 2024364 ET SCAN Possible Nmap User-Agent Observed
      3 2034567 ET HUNTING curl User-Agent to Dotted Quad
      2 2049400 ET WEB_SERVER /etc/passwd Detected in URI
      2 2033089 ET EXPLOIT Cisco RV320/RV325 Config Disclosure Attempt Inbound (CVE-2019-1653)
      2 2012116 ET WEB_SERVER DD-WRT Information Disclosure Attempt
      1 2009714 ET WEB_SERVER Script tag in URI Possible Cross Site Scripting Attempt
    656 before: 3 86601
    655 after: 3 86601
      1 after: 8 100310
```

### Worked example: Defender and the test file

**Lab:** the Wazuh server and the Windows agent. **File to use:** none. The pack's run had no Windows; read the output.

The EICAR test file ([Endpoint protection and application control](../07_Windows/07-06_endpoint-protection.md) (Lesson 7.6)) is a harmless string every antivirus product agrees to detect. In the Administrator PowerShell on the Windows VM, the string is assembled from two halves so the script that writes it isn't itself detected.

**Windows PowerShell**

```powershell
# Assemble the EICAR test string from two halves
$e = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$' + 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
# Write it to a file, and wait 20 seconds
Set-Content -Path C:\NorthstarLab\eicar-test.txt -Value $e; Start-Sleep 20
# Show Defender's latest detection: threat ID, time, whether its action succeeded, and the file (joined into one line)
Get-MpThreatDetection | Sort-Object InitialDetectionTime | Select-Object -Last 1 ThreatID, InitialDetectionTime, ActionSuccess, @{n='Resource';e={$_.Resources -join ';'}} | Format-List
# Show Defender's six newest events: time, ID and level
Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 6 | Select-Object TimeCreated, Id, LevelDisplayName | Format-Table -AutoSize
```

```text
ThreatID             : 2147519003
InitialDetectionTime : 12/3/2026 11:54:36 AM
ActionSuccess        : True
Resource             : file:_C:\NorthstarLab\eicar-test.txt

TimeCreated             Id LevelDisplayName
-----------             -- ----------------
12/3/2026 11:54:36 AM 1116 Warning
12/3/2026 11:52:59 AM 5007 Information
12/3/2026 11:52:59 AM 2001 Error
12/3/2026 11:52:59 AM 2001 Error
12/3/2026 11:52:59 AM 2001 Error
12/3/2026 11:52:59 AM 2001 Error
```

The four 2001 errors are Defender failing to update its definitions (Wazuh's rule 62131, "Antimalware definition update failed", level 5): the course's Windows VM had its internet adapter unplugged for the lab. These four came before the agent collected the channel, so they raised nothing; from now on they would, and they're worth keeping, because an endpoint whose protection can't update is a finding of its own.

**Linux**

```bash
# Work in the lab folder
cd ~/m14depth
# Print the Windows agent's Defender alerts: time, rule, level, description, event ID
jq -r 'select(.agent.name == "nslab-win" and (.rule.id | test("^62(1[0-9][0-9])$")) and .timestamp >= "2026-12-03T19:54") | "\(.timestamp[11:19]) \(.rule.id) \(.rule.level) \(.data.win.system.eventID) \(.rule.description)"' alerts.json | head -n 4
# Show the detection alert's threat name, file, severity and user from Defender's own event fields (their names contain spaces)
jq -r 'select(.agent.name == "nslab-win" and .rule.id == "62123" and .timestamp >= "2026-12-03T19:54") | .data.win.eventdata | "\(.["threat Name"]) | \(.path) | \(.["severity Name"]) | \(.["detection User"])"' alerts.json
```

```text
19:54:36 62123 12 1116 Windows Defender: Antimalware platform detected  potentially unwanted software ()
19:54:50 62154 5 5007 Windows Defender: Antimalware platform feature configuration changed
19:55:08 62124 3 1117 Windows Defender: Antimalware platform performed an action to protect you from potentially unwanted software ()
19:55:15 62154 5 5007 Windows Defender: Antimalware platform feature configuration changed
Virus:DOS/EICAR_Test_File | file:_C:\\NorthstarLab\\eicar-test.txt | Severe | NSLAB\\Administrator
```

Rule 62123's description has empty slots, `detected  potentially unwanted software ()`. The rule fills them from `$(win.eventdata.severityName)` and `$(win.eventdata.processName)`, but this agent sent those fields as `severity Name` and `process Name`, with a space, so the slots stay empty. The evidence is still in the alert, in Defender's own fields: the threat name, the file and the severity. This is the triage habit from [Alert triage and the SOC workflow](14-04_alert-triage.md) (Lesson 14.4) in one line: read the event, not only the description.

### What the tests caught, and what they didn't

Every source in this lesson was tested with something whose answer you knew in advance, and that's the only honest way to claim a detection works. The course's run, in one table:

| Test | What raised alerts | What didn't |
| --- | --- | --- |
| Six portal failures, one export of 4,812 rows | 100303 (level 10), 100304 (level 10) after the fix | 100304 before the fix: a silent, broken rule |
| Configuration file changed on Linux | 554, 550 with the diff, 553 | Who did it: real-time mode has no user |
| File changed on Windows with who-data | 554, 550 with the diff, 553, each with user and process | The first test, made before the who-data engine started |
| Audit policy fixed for CIS check 26144 | 19010, then a stream of 67027 | A 4719 alert for the change itself; the two 60112 alerts were the who-data engine's own changes |
| Three attack strings and an `http-enum` scan | Web rules 31103, 31104, 31105, 31101, frequency rules; Suricata's Nmap, XSS and passwd signatures | A Suricata signature for the SQL injection string: only its curl user agent was noticed. Requests written before the agent had opened the access log, in a first run |
| EICAR test file | 62123 (level 12), 62124 | |
| `nmap -sT` of 200 ports on the Windows VM | Nothing, anywhere | Every port was filtered by Windows Firewall, and no source here logs dropped packets |

The last row is a gap, not a success. Windows Firewall can log dropped packets, and CIS checks 26121, 26128 and 26137 (all failed on this VM) ask for exactly that; until something collects that log, a scan that hits only closed ports leaves no trace in this SIEM. A real exploit needs a deliberately vulnerable target, which this lab doesn't have; Module 15 tests detections with adversary emulation and turns results like these into a coverage map.

### Check your understanding

7. Suricata on your sensor reads traffic to a web server on 10.20.4.15, and rules for inbound web attacks never fire. HOME_NET is `[192.168.0.0/16]`. What's wrong?
8. A scan raised 656 Suricata alerts at level 3. After rule 100310 went live, the same alerts raised one level 8 alert and 655 at level 3. Why weren't the other 645 Nmap alerts dropped?
9. An alert reads "Windows Defender: Antimalware platform detected  potentially unwanted software ()". Where do you look for the threat name?

## Common mistakes

**Deploying a rule you only tested with a line that should fire.** Rule 100304 looked finished. Test every rule with a line that must fire and a line that must not, and add a rule test whenever you change one.

**Editing Wazuh's own ruleset files.** Files under `/var/ossec/ruleset/` are replaced on upgrade. Your decoders and rules go in `/var/ossec/etc/decoders/` and `/var/ossec/etc/rules/`, owned by `wazuh:wazuh`, and you change a built-in rule with a child rule or an overwrite, not an edit.

**Trusting a test made too early.** A new log file is read from when the agent opens it, and who-data starts only after the first FIM scan. In the course's run both swallowed a first test without a word. Check the agent's log for the line that says it's ready before you test.

**Taking a source's default levels as a severity scale.** Every Suricata alert arrives at level 3 and an idle Windows VM produced level 15 false positives in [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3). Grade a new source's alerts with narrow child rules after you've seen its traffic.

**Reading a configuration score or a vulnerability count as a verdict.** 26% and 29 findings are where an investigation of settings and packages starts. Check what each failed check or finding means on that host before you raise it.

## Try it

This exercise takes about 40 minutes, after the worked examples. Parts 1 to 3 run in WSL2 and change nothing on the server; part 4 is written. Each part says whether it needs the lab or a file from the data pack (see "No Wazuh server? Use the supplied files" near the top). If you work with the files, write in your notes that you read a server's answers and didn't run one. Keep a notes file open.

The next lesson uses this lab and ends with "Put the lab back". If you stop here, stop the web server: `/usr/sbin/apache2 -f /opt/nslab/web/httpd.conf -k stop`.

**Part 1: A sprayed password.**

**Lab:** the Wazuh server with the lesson's decoder and rules. **File to use:** `14-07/spray.log` and two saved answers of `wazuh-logtest`.

Purpose: find out what your frequency rule really counts.

Do: password spraying tries one password against many accounts, so each account sees only one failure. Write six failures from one address for six different users, and run them through logtest.

**Linux**

```bash
# Work in the lab folder
cd ~/m14depth
# Six failures from one address, each for a different user
for u in jlee mpark akim rsingh tbrown lgarcia; do echo "Dec  3 07:10:01 portal01 nsportal[2211]: auth result=fail user=$u src=203.0.113.9 method=password"; done > spray.log
# Run them through logtest and print each line's rule and description
ssh wazuh-user@192.168.56.106 "sudo /var/ossec/bin/wazuh-logtest" < spray.log 2>&1 | grep -E "^\s+(id|description): " | paste - -
```

Expected: five lines of 100301 and a last line of 100303. Decide whether that's right for spraying, and say which line in the rule makes it so.

If it differs: if every line stops at 100300, the decoder isn't loaded; run the first worked example's copy commands again.

With the files: first write down what you expect if the rule counts per address, and what if it counts per user. Then count the lines both ways, and read what the real `wazuh-logtest` said with the lesson's rules and with `<same_srcip />` changed to `<same_srcuser />`:

**Linux**

```bash
# Work in the supplied files
cd ~/m14files/14-07
# Count the six failures per address, then per user
grep -o 'src=[^ ]*' spray.log | sort | uniq -c; grep -o 'user=[^ ]*' spray.log | sort | uniq -c
# The server's answers with the lesson's rules
grep -E "^\s+(id|description): " logtest-spray.txt | paste - -
# The server's answers when the rule counts per user
grep -E "^\s+(id|description): " logtest-spray-by-user.txt | paste - -
```

**Part 2: Three failed checks you'd want to pass.**

**Lab:** the Wazuh server and the Windows agent. **File to use:** `14-07/sca-failed.json`, the failed checks of the pack's Ubuntu agent.

Purpose: read failed checks as a list of decisions, not a score.

Do: print the Windows agent's failed checks whose titles mention firewall logging of dropped packets. Replace `005` in the address with your own Windows agent's ID, as in the worked example.

**Linux**

```bash
# Work in the lab folder
cd ~/m14depth
# On the Wazuh VM: get an API token and list agent 005's failed checks in its CIS policy, IDs and titles only
ssh wazuh-user@192.168.56.106 'T=$(curl -sk -u wazuh:wazuh -X POST "https://127.0.0.1:55000/security/user/authenticate?raw=true"); curl -sk -H "Authorization: Bearer $T" "https://127.0.0.1:55000/sca/005/checks/cis_win11_enterprise?result=failed&limit=500&select=id,title"' > failed.json
# Keep the ones about logging dropped packets
jq -r '.data.affected_items[] | select(.title | test("Log dropped packets")) | "\(.id) \(.title)"' failed.json
```

Expected: three checks, one each for the Domain, Private and Public firewall profiles. Write two sentences: what passing them would have added to the last row of the lesson's test table, and what it would cost.

If it differs: an empty list with a token error means the API password isn't the prebuilt VM's default; use yours. An empty list with no token error usually means the wrong agent ID.

With the files: the Windows list isn't in the pack. Its three checks are named in "What the tests caught, and what they didn't", so count them there and write the same two sentences. Then do the exercise on a real list. Print the Ubuntu agent's failed checks about logs and auditing, pick three you'd want to pass, and write for each what it would show an analyst and what it costs:

**Linux**

```bash
# Work in the supplied files
cd ~/m14files/14-07
# Count all failed checks
jq '.data.affected_items | length' sca-failed.json
# Print the failed checks whose titles mention logs or auditing
jq -r '.data.affected_items[] | select(.title | test("\\b(log|logs|logging|audit|auditd|auditing|journald|rsyslog)\\b"; "i")) | "\(.id) \(.title)"' sca-failed.json
```

**Part 3: Behind a misleading signature.**

**Lab:** WSL2 only; no Wazuh server. The files are your own, from the scan and Suricata blocks of "a scan and three attack strings". **File to use:** `14-07/suri/eve.json` and `14-07/access.log`.

Purpose: check what a scary signature name was really triggered by.

Do: find the requests behind Suricata's "Cisco RV320" alert in your capture's alerts and in the access log.

**Linux**

```bash
# Work in the lab folder
cd ~/m14depth
# Print the HTTP request line Suricata recorded for each "Cisco RV320" alert
jq -r 'select(.event_type == "alert" and (.alert.signature | test("RV320"))) | "\(.http.http_method) \(.http.url)"' suri/eve.json | sort -u
# Find the same requests in the access log: status code and user agent
grep -E "cgi-bin/config.exp" /opt/nslab/web/access.log | awk -F'"' '{print $1 $3 $6}' | cut -c1-160 | head -n 4
```

Expected: a request for `/cgi-bin/config.exp`, answered with 404, from a user agent that names the Nmap Scripting Engine. Write one line a triage note would use to close it.

If it differs: if the first command prints nothing, your scan didn't include `http-enum`; rerun the scan block.

With the files:

**Linux**

```bash
# Work in the supplied files
cd ~/m14files/14-07
# Print the HTTP request line Suricata recorded for each "Cisco RV320" alert
jq -r 'select(.event_type == "alert" and (.alert.signature | test("RV320"))) | "\(.http.http_method) \(.http.url)"' suri/eve.json | sort -u
# Find the same requests in the access log: status code and user agent
grep -E "cgi-bin/config.exp" access.log | awk -F'"' '{print $1 $3 $6}' | cut -c1-160 | head -n 4
```

To make your own files without a server, run `mkdir -p ~/m14depth` and the first command of "a changed file, on both agents" (it makes the folders), then the scan block without its `sleep 70` and `ssh` lines, then the Suricata block.

**Part 4: One more test for the table.**

**Lab:** none; this part is written. **File to use:** none needed. `14-07/alerts.json` shows which rules this lab's sources raise.

Purpose: design a detection test before you trust a detection.

Do: pick one technique from this lesson's sources that the test table doesn't cover, for example a new local account on the Windows VM, a changed `/etc/passwd` on a host whose FIM watches `/etc`, or a 200 response to a SQL injection string. Write the test as four lines: the action, the source that should see it, the rule ID you expect and why, and what you'd do if nothing fires.

Expected: a test you could run in this lab, whose expected rule you've found in the ruleset or the lesson.

## Summary

- Wazuh handles each event in three phases: pre-decoding reads the header, decoders pull out named fields, and the rule tree decides the alert; with the default `log_alert_level`, matches below level 3 aren't alerted.
- Custom decoders and rules go in `/var/ossec/etc/decoders/` and `/var/ossec/etc/rules/` with IDs from 100000; test each with `wazuh-logtest`, with a line that must fire and one that must not, then `wazuh-analysisd -t` and a manager restart.
- Frequency rules count matches of another rule in a time window, per source address with `<same_srcip />`; `<mitre>` blocks and compliance tags carry ATT&CK and framework mappings into every alert.
- File integrity works on a schedule, in real time, or with who-data, which adds the user and process; `report_changes` adds the changed lines.
- Security configuration assessment checks hosts against a policy such as a CIS Benchmark and alerts when a check changes status; a low score is a list of decisions, and a fix can change what the SIEM receives.
- Vulnerability detection compares each agent's package inventory with Wazuh's online feed; a finding is a lead to check against the vendor's own fixes.
- Suricata, web access logs and Windows event channels each come in with one `<localfile>` block; grade a new source's alerts with narrow child rules, and read the event's own fields when a description is wrong.
- A detection counts only after a test with a known answer has fired it; record what each test missed as well as what it caught.

### Key terms

- **Pre-decoding:** The first phase of Wazuh's analysis, which reads a standard header such as syslog's time, host name and program name before any decoder runs.
- **Decoder:** An XML block that recognizes a kind of log line and extracts named fields from it, usually as a child of a parent decoder chosen by program name.
- **Child rule:** A Wazuh rule that is tried only on events that matched its parent rule (`<if_sid>`) and, when it matches, replaces the parent's alert.
- **Frequency rule:** A Wazuh rule that fires when another rule has matched a set number of times within a time window, optionally from the same source.
- **Compliance tag:** A rule group named after a framework requirement, such as `pci_dss_10.2.4`, that maps every matching alert to that requirement.
- **Real-time monitoring:** File integrity checking that reports changes to a folder within seconds of them happening, instead of at the next scheduled scan.
- **Who-data:** File integrity checking that also records which user and which process made a change, using the operating system's auditing.
- **Security configuration assessment:** A Wazuh agent module that checks a host's settings against a policy of hardening checks and reports each as passed, failed or not applicable.
- **Syscollector:** The Wazuh agent module that inventories a host's operating system, hardware, network, processes, ports and installed packages.
- **Vulnerability detection:** The Wazuh server module that matches each agent's package inventory against a vulnerability feed and records the packages in an affected version range.
- **HOME_NET:** The Suricata address variable that defines the protected network, which most rules use to tell inbound from outbound traffic.
- **Event channel:** A named Windows log, such as `Microsoft-Windows-Windows Defender/Operational`, read by the Wazuh agent with the `eventchannel` log format.

## Check your answers

1. **In pre-decoding,** which reads the syslog header before any decoder runs. The parent decoder selects lines with `<program_name>`, so without that header it would never apply.
2. **Because the option didn't treat `^` and `$` as anchors.** In the course's run `<action>^export_users$</action>` never matched while the plain string `export_users` did. Write `<action>blocked</action>` and test it with a line that must fire.
3. **Because the sixth match went to the frequency rule.** When a child rule matches, its alert replaces its parent's, so the sixth failure is reported as 100303 instead of a sixth 100301.
4. **It tells you which file changed, when, and the exact lines (with `report_changes`).** It can't tell you which user or process changed it: real-time mode has no who-data.
5. **The who-data engine hadn't started yet:** it starts after the first full FIM scan. Wait for the agent's `(6019) ... Whodata engine started` line, then test.
6. **No.** It means most CIS Level 1 settings aren't applied. Review the failed checks, decide which to apply through policy and which to accept as documented exceptions, and track the score as those decisions are made.
7. **10.20.4.15 isn't in HOME_NET,** so rules written for traffic into the home network don't match it. Add the server's network (or 10.0.0.0/8) to HOME_NET and run the test again.
8. **Because `ignore` only stops rule 100310 itself from firing for 120 seconds.** Matching events in that window fall back to the parent, 86601, at level 3. The rule gives you one graded alert per scan window; reducing the volume needs Suricata's `threshold` or `suppress`, or forwarding fewer events.
9. **In the alert's event data:** `data.win.eventdata` holds Defender's own fields, including the threat name, the file path and the severity. The description's empty slots don't mean the data is missing.

**Try it answers.**

1. Five alerts of 100301, one per user, then 100303 for 203.0.113.9 on the sixth line. That's the right result for spraying: the rule counts failures per address (`<same_srcip />`), not per account, so six accounts with one failure each still add up. A rule that counted per user would miss it: `logtest-spray-by-user.txt` in the data pack shows six alerts of 100301 and no 100303.
2. Checks 26121, 26128 and 26137 (Domain, Private and Public profiles). Passing them would have put the scan's dropped probes into Windows Firewall's log, and once the agent collects that file, the empty last row of the test table would have had a source. The cost is log volume on every host and in the SIEM, which is why it's a decision and not a default. With the files: the Ubuntu agent has 112 failed checks, and 20 of their titles mention logs or auditing. Three worth wanting are auditd installed (35723), auditd enabled (35724) and journald rotation (35708). The first two would record which account ran or changed what, at the cost of log volume and rules to maintain; the third keeps a noisy day from pushing out the lines you need. This agent is a container, where services such as journald don't run, so a full machine fails fewer of them.
3. In the lesson's run, and in the data pack: `GET /cgi-bin/config.exp`, answered with 404, from the user agent `Mozilla/5.0 (compatible; Nmap Scripting Engine; ...)`. A triage note: "Probe for a Cisco RV320 configuration path by an Nmap script; the path doesn't exist on this server (404); recon, not an exploit. Closed as part of the scan from 127.0.0.1."
4. A strong answer names a real action, a source that this lab collects, a rule ID found in the ruleset or this lesson (for example 60109 for a new Windows account, from [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3), or 550 for a changed file in a watched folder), and what you'd check first if it doesn't fire: whether the agent collects that log or watches that path at all.

## Sources and further reading

Sources and facts checked as of December 3, 2026.

- Wazuh documentation (version 4.14, the version this lab runs): [Architecture](https://documentation.wazuh.com/4.14/getting-started/architecture.html) (ports 1514, 1515, 55000, 9200; AES between agent and server; Filebeat to the indexer), [Decoders syntax](https://documentation.wazuh.com/4.14/user-manual/ruleset/ruleset-xml-syntax/decoders.html) (`program_name`, `prematch`, `regex`, `order`, `offset`, static and dynamic fields), [Custom decoders](https://documentation.wazuh.com/4.14/user-manual/ruleset/decoders/custom.html) (`/var/ossec/etc/decoders/`, owner `wazuh:wazuh`, 660, restart), [Rules syntax](https://documentation.wazuh.com/4.14/user-manual/ruleset/ruleset-xml-syntax/rules.html) (levels 0 to 16, `frequency`, `timeframe`, `ignore`, `if_matched_sid`, `same_srcip`, `mitre`, compliance groups), and [wazuh-logtest](https://documentation.wazuh.com/4.14/user-manual/reference/tools/wazuh-logtest.html), accessed December 21, 2026.
- Wazuh documentation: [How FIM works](https://documentation.wazuh.com/4.14/user-manual/capabilities/file-integrity/how-it-works.html), [FIM advanced settings](https://documentation.wazuh.com/4.14/user-manual/capabilities/file-integrity/advanced-settings.html) (who-data on Windows and Linux, the audit fields, the fallback to real-time) and the [syscheck reference](https://documentation.wazuh.com/4.14/user-manual/reference/ossec-conf/syscheck.html) (`realtime`, `whodata`, `report_changes`, 43,200 seconds), accessed December 21, 2026.
- Wazuh documentation: [How SCA works](https://documentation.wazuh.com/4.14/user-manual/capabilities/sec-config-assessment/how-it-works.html), [Creating custom SCA policies](https://documentation.wazuh.com/4.14/user-manual/capabilities/sec-config-assessment/creating-custom-policies.html) and [How vulnerability detection works](https://documentation.wazuh.com/4.14/user-manual/capabilities/vulnerability-detection/how-it-works.html), accessed December 21, 2026.
- Wazuh documentation: [Network IDS integration with Suricata](https://documentation.wazuh.com/4.14/proof-of-concept-guide/integrate-network-ids-suricata.html) and the [localfile reference](https://documentation.wazuh.com/4.14/user-manual/reference/ossec-conf/localfile.html) (`apache`, `json`, `eventchannel`), accessed December 21, 2026.
- MITRE ATT&CK: [T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/), [T1213 Data from Information Repositories](https://attack.mitre.org/techniques/T1213/) and [T1595.002 Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/), accessed December 3, 2026.
- The Wazuh 4.14.10 server's own files, read on December 2 and 3, 2026: `/var/ossec/etc/ossec.conf` (`<syscheck>`, `<sca>` 12 hours, `<vulnerability-detection>` 60 minutes, `<ruleset>`), the ruleset files `0015-ossec_rules.xml` (550, 553, 554), `0245-web_rules.xml` (31100 to 31153), `0475-suricata_rules.xml` (86600 to 86604), `0520-vulnerability-detector_rules.xml`, `0570-sca_rules.xml` (19001 to 19015) and `0600-win-wdefender_rules.xml` (62100 to 62124), the CIS policy `cis_win11_enterprise.yml` (checks 26003 and 26144), `wazuh-logtest -h` and `wazuh-control status`.
- Ubuntu 24.04 in WSL2: `/etc/suricata/suricata.yaml` (HOME_NET, EXTERNAL_NET, rule path) for Suricata 7.0.3, `man tcpdump`, `capinfos` (the "Linux cooked-mode capture v2" encapsulation), Apache 2.4.58 and Nmap 7.94.

---

Previous: [Automation and SOAR](14-06_soar.md) (Lesson 14.6)

[Module 14 overview](00_Module_overview.md)

Next: [Wazuh in depth: response and integrations](14-08_wazuh-response.md) (Lesson 14.8)

# Lesson B.6: Fab and OT security: tools, vendors and Modbus detection

Elective B: Specialist environments · about 225 minutes · status: reviewed · facts checked 2026-11-15

## Why this matters

On the evening of August 3, 2018, a computer virus spread through the factories of Taiwan Semiconductor Manufacturing Company (TSMC). Nobody had broken in. The company's own filing with the U.S. Securities and Exchange Commission, dated August 6, 2018, says the cause was a mistake while installing software for a new piece of production equipment: the equipment was connected to the company network before it had been isolated and confirmed free of viruses. The virus was a variant of WannaCry. It infected production equipment and the automated systems that move wafers between machines, and the infected machines crashed or rebooted over and over. TSMC told investors to expect delayed shipments, a hit of up to two percent of that quarter's revenue, and about one percentage point of gross margin.

That one evening explains most of what is different about security in a chip factory. The machines are computers bought from outside vendors. They arrive with the vendor's operating system and software, and vendor engineers install, service and often remotely support them for years. A factory holds hundreds or thousands of them, and each hour they stand still is expensive. So the questions a security engineer answers there are practical ones: what must a machine prove before it is plugged in, how does a vendor get access without becoming the way in, who can read or change the settings that make the product, and how do you notice a command that should never have been sent.

Elective B is optional for most learners. If you are aiming at a role in a semiconductor factory or any other plant, treat [OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1) and this lesson as required.

## Before you start

- This lesson builds directly on [OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1): the Purdue model, zones and conduits, Modbus function codes, passive monitoring, and that lesson's lab files. You need `server.py`, `client.py`, `ns-run.sh` and `cap1.pcapng` in `~/mBlab/ot`. If you removed that folder, run that lesson's worked examples again, up to and including "a write from the wrong zone", before you start here.
- Recall Suricata, signatures and signature IDs from [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6).
- Recall tactics and techniques in MITRE ATT&CK from [Attack frameworks: kill chain and ATT&CK](../12_Threats_attacks_and_threat_modeling/12-07_attack-frameworks.md) (Lesson 12.7), and jump hosts from [Remote access: SSH and RDP](../05_Core_network_services/05-04_ssh-and-rdp.md) (Lesson 5.4).
- Recall reading Python from [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9).
- Your terminal: WSL2 Ubuntu 24.04 from Module 1, or the Ubuntu lab guest. One block needs `sudo`, to install Suricata and `jq` from Ubuntu's archive. Everything after it runs as an ordinary user. On the Ubuntu lab guest, first turn off Ubuntu's user namespace restriction for the session, as [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1) explains; WSL2 doesn't need this. The outputs shown were captured in WSL2 Ubuntu 24.04 on November 15, 2026, with Suricata 7.0.3 (Ubuntu package 1:7.0.3-1build3), jq 1.7 (what `jq --version` prints; Ubuntu's package is 1.7.1-3ubuntu0.24.04.2), tshark 4.2.2 and python3-pymodbus 3.6.9.

Every site, asset, address and setpoint in the labs is FAKE. The incident, the standards and the tools are real. The simulator runs only on a private loopback. Never point these tools at real industrial equipment.

## What you'll be able to do

- Place the systems of a chip factory on the Purdue levels and say which ones the factory doesn't fully control.
- Say what SEMI E187 and SEMI E188 ask of equipment and of its installation, and turn that into an acceptance checklist.
- Design vendor access and recipe protection so that a service visit can't become an intrusion or a leak.
- Describe a factory incident with ATT&CK for ICS technique IDs.
- Write, run and tune Suricata rules that alert on Modbus write commands by source, function and value.

## Securing a fab

### The problem

[OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1) secured one small site with one controller that Northstar owned. A chip factory breaks three of that lesson's quiet assumptions. The owner doesn't control the software on most of its machines. Outsiders work on those machines every week. And the most valuable thing in the building is information, so confidentiality matters as much as keeping the process running.

### What a fab is, and where its systems sit

A **fab** (short for fabrication plant) is a factory that builds integrated circuits on silicon wafers. A wafer goes through hundreds of process steps over weeks, each inside a machine that deposits, patterns, etches, cleans or measures. The industry calls each of those machines a tool. A **fab tool** is one piece of production equipment, built by an equipment vendor, with its own computers, controllers, sensors and software.

The exact settings a tool uses for one step, such as gas flows, pressures, temperatures, power and timing, are stored as a **recipe**. Recipes are years of engineering work, and a wrong value in one can ruin every wafer that passes through.

The **manufacturing execution system (MES)** is the factory's central software for production: it tracks every lot of wafers, decides which tool each lot goes to next, and tells the tool which recipe to run. The MES and its related servers talk to tools in the industry's own protocol family, **SECS/GEM**: SECS-II (SEMI E5) defines the messages, GEM (SEMI E30) defines how a tool must behave, and HSMS (SEMI E37) carries the messages over TCP/IP. Those standards are sold by SEMI and this course hasn't read them. SEMI's own 2025 proposal for a Secure-HSMS standard (document 7428) says HSMS does not support authentication and has no features for secure communication, so plan as you did for Modbus in [OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1): the network decides who may talk to a tool.

Here is one way to lay a fab on the Purdue levels from [OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1). Real sites differ in detail.

| Level | In a fab | Who usually controls the software |
| --- | --- | --- |
| 4 and 5 | Business systems, email, engineering workstations, customer design data | The company |
| 3.5 | The boundary zone: jump hosts for remote support, file-transfer and scanning stations, patch and antivirus staging | The company |
| 3 | MES, the servers that speak SECS/GEM to tools, recipe management, the controllers for automated wafer transport, process-data historians | The company, with software vendors |
| 2 | The tool's own equipment computer and operator screen; the monitoring screens for facility systems | The tool vendor |
| 1 | Controllers inside the tool; PLCs for facility systems such as chillers, pumps, gas and exhaust | The tool vendor; facility contractors |
| 0 | The process: chambers, valves, pumps, robots, sensors | The tool vendor; facility contractors |

Two things in that table drive the rest of this lesson. First, from level 2 down, most of the software belongs to someone else. The fab can't patch a tool's operating system or install an agent on it without the vendor's agreement, because a change the vendor hasn't qualified can stop the tool or void its support. That is [OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1)'s legacy and vendor constraint, multiplied by every tool on the floor. Second, a fab has two kinds of control network. Tools speak SECS/GEM upward to the factory's servers. The facility side, the plant that supplies cooling water, gases, clean air and exhaust, is classic industrial control, where PLCs and protocols such as Modbus are common. The lab in this lesson works on the facility side, because that is what the course's simulator speaks.

### What SEMI E187 and E188 ask

SEMI is the trade association that publishes the semiconductor equipment industry's standards. After 2018 it produced standards aimed at exactly that incident. The standards are sold, and this course hasn't read them. What follows comes from SEMI's own public summaries, read on November 15, 2026. If your employer works to these standards, read the purchased text and treat this section as orientation.

**SEMI E187**, Specification for Cybersecurity of Fab Equipment, was published in January 2022. It sets baseline security requirements that a tool must meet as designed and delivered. SEMI's summary lists four areas:

- **Operating system support.** A SEMI article on the standard gives the plainest example: the vendor shouldn't ship a tool on an operating system that the system's maker has stopped supporting.
- **Network security.** How the tool's computers connect and what they expose.
- **Endpoint protection.** Protection against malware on the tool's computers.
- **Security monitoring.** The tool keeps and offers records that let the fab see what happened on it.

**SEMI E188**, Specification for Malware Free Equipment Integration, was published in February 2022. E187 is about how the tool is built. E188 is about the moments when a tool is touched. SEMI's summary describes a framework to stop malware entering a factory during equipment delivery and support, with requirements for four things: (1) access to equipment over networks and removable media; (2) installation; (3) upgrade and support work; and (4) restoration work, such as replacing a disk or a computer part. An article on SEMI's site, written by a security vendor, adds that E188 centers on malware scanning, vulnerability scanning and network security checks, with defined tools, procedures and reports, and that it covers existing equipment as well as new.

Two more facts help you date what you read. SEMI E191, published in October 2024, defines how a tool's computers report their own status, starting with operating system maker, name, version and build. And a SEMI article of August 20, 2026 describes a major revision of E187 (SEMI project 7317) that introduces three cumulative security levels, SL1 to SL3; the task force aimed to take it to ballot in 2026. On November 20, 2026 SEMI's standards page still listed only the January 2022 edition, so check the revision's status yourself in Try it.

These standards matter to you because buyers enforce them. TSMC's own sustainability site says the company made E187 part of its equipment purchasing requirements in 2023, with a verification step before new equipment comes in. If you work at a fab, your job includes checking evidence against those requirements at the dock. If you work at an equipment vendor, your job includes producing that evidence.

### Vendor access and service laptops

A tool vendor needs access to its tools: to install them, to fix them at three in the morning, and to pull data when a process drifts. Each form of access is a path in.

The first path is the laptop a field engineer carries from site to site. A device that moves between an outside network and a control network is called a **transient cyber asset**. It connects inside the fab's defenses, behind every firewall, carrying whatever it picked up at the last site. Removable media are the same problem in a smaller package.

The second path is remote support, where the vendor connects from its own offices.

The controls are ordinary ones, applied without exceptions:

- **No direct path.** A tool never connects to the internet or to the vendor. Remote sessions end on a jump host in the level 3.5 zone, and the jump host makes a second, separately allowed connection to one tool.
- **One session, one approval.** Each session is requested, approved by a named fab owner, limited to one tool and a time window, and closed afterward. Vendor accounts are personal, use multi-factor authentication, and are disabled between sessions.
- **Watch and record.** Sessions through the jump host are recorded, and a fab engineer can watch and end them.
- **Closed ports.** Switch ports on the control network are off until someone needs them, or accept only known devices. A visitor's laptop gets one port, for one visit, and the port is closed again afterward.
- **Clean before connect.** Service laptops and removable media are scanned at a station before they go near a tool, or the fab supplies its own service laptop that never leaves. A new or repaired tool is scanned and kept on an isolated network segment until it passes. This is E188's territory.
- **Detect what gets through.** Sensors on the control networks alert on commands from addresses that shouldn't send them. The second half of this lesson builds that.

### Protecting recipes and designs

[OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1) put availability and integrity ahead of confidentiality. In a fab, confidentiality comes back. Recipes are the fab's own trade secrets. Design data, the files that describe a customer's chip, belong to customers who chose this fab partly because they trust it. Process data from tools can reveal both.

Protect them the way you protect any high-value data, with two fab-specific points. One: recipes should reach a tool only from the recipe management system, and a recipe edited at the tool's own screen should be logged and compared against the approved version, because a changed recipe is an integrity failure that shows up as scrapped wafers days later. Two: the tool network needs outbound rules as strict as its inbound ones. A tool or a service laptop that can open connections outward can carry recipes and process data with it.

### ATT&CK for ICS

[Attack frameworks: kill chain and ATT&CK](../12_Threats_attacks_and_threat_modeling/12-07_attack-frameworks.md) (Lesson 12.7) used the Enterprise matrix of MITRE ATT&CK. **ATT&CK for ICS** is the matrix for industrial control systems. On January 1, 2027 the site showed version 20.2, and the ICS matrix had twelve tactics: Initial Access, Execution, Persistence, Privilege Escalation, Evasion, Discovery, Lateral Movement, Collection, Command and Control, Inhibit Response Function, Impair Process Control, and Impact. The two with no Enterprise counterpart are the ones that matter most in a plant: Inhibit Response Function covers attacks on safety and alarm functions, and Impair Process Control covers changing what the process does.

These are the techniques this lesson's subjects map to, with IDs as the matrix listed them that day:

| What happens | Technique |
| --- | --- |
| An infected service laptop is connected to the tool network | T0864 Transient Cyber Asset |
| Malware arrives on a USB drive | T0847 Replication Through Removable Media |
| An attacker uses the vendor's remote support path | T0822 External Remote Services |
| A tool arrives already compromised | T0862 Supply Chain Compromise |
| A stolen vendor account is used | T0859 Valid Accounts |
| A device sends a control command it has no business sending | T1692.001 Unauthorized Message: Command Message |
| A setpoint or other setting is changed | T0836 Modify Parameter |
| Recipes or process data are copied out | T0882 Theft of Operational Information |
| The process is made to do the wrong thing | T0831 Manipulation of Control |
| Production stops or product is scrapped | T0828 Loss of Productivity and Revenue |

IDs change. Older reports and tools call the command technique T0855, Unauthorized Command Message. On the day this lesson was checked, that address redirected to T1692.001. When you cite a technique in a report, give the ID, the name and the ATT&CK version, so a reader can still find it after the next reorganization.

### Worked example: the 2018 outbreak, read three ways

Take only what TSMC's filing states and read it against this section.

**Against the levels.** The filing says the virus infected fab tools, the automated materials handling systems and related computer systems, and that the company's main computer systems, including production information and customer data, were not affected. In the table above, that is levels 2 and 3 on the production side. The business levels held. The control networks didn't contain it.

**Against the standards, which came later.** The stated cause was a new tool connected before it was isolated and confirmed virus-free. That is the installation requirement area of E188 in one sentence. The filing adds that the infected tools and systems ran Windows 7 without patches for their tool automation interface, which is E187's operating system and endpoint territory. Neither standard existed in 2018. Both read like a list of what went wrong.

**Against ATT&CK for ICS.** The effect is T0828, Loss of Productivity and Revenue. The way in is harder to label, and that is the lesson. The filing doesn't say how the tool came to carry the virus. If it arrived infected from its maker, the technique is T0862, Supply Chain Compromise. If it was infected by a laptop or a drive during installation, it is T0864 or T0847. An honest mapping lists the candidates and says what evidence would decide between them. It doesn't pick the one that sounds best.

### Check your understanding

1. A fab's security team wants to install its endpoint agent on every tool's equipment computer this quarter. Give two reasons it can't simply do that, and one thing it can do instead.
2. Which of E187 and E188 does each of these fall under: (a) a tool is delivered running an operating system whose maker ended support last year; (b) a field engineer replaces a failed disk in a tool with one from his own stock?
3. A report says the attacker "used T0855." Explain to its author the two pieces of information that would keep that citation usable a year from now.

## Detecting Modbus writes

### The problem

In [OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1) you listed Modbus writes by hand with tshark and built a relay that refused writes from the office. Both have limits. Nobody reads captures by hand every day, and a relay protects only the conduit it sits on. A service laptop plugged into the control zone itself never passes through the relay. You need a sensor that watches the control network continuously and raises an alert when a write command appears that shouldn't. [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6) introduced the tool for that. This section makes it understand Modbus.

### Suricata's Modbus keyword

The rules in [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6) matched text inside HTTP requests. A Modbus write has no text to match: it is a few binary bytes, and the function code is one of them. Suricata has a parser for Modbus that decodes each request, and a rule keyword, `modbus`, that tests the decoded fields. Suricata 7.0.3 accepted these forms in this lesson's lab:

- `modbus: function 16;` matches one function code by number.
- `modbus: access write;` matches every write function. `access write coils` and `access write holding` narrow it to coil writes or holding-register writes.
- `modbus: access write holding, address 1, value >64936;` matches a write of a value in a range to one register.

A rule that uses the keyword names the protocol in its header, where [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6)'s rules said `http`:

```text
alert modbus any any -> any any (msg:"NSFAB Modbus write"; modbus: access write; sid:1000601; rev:1;)
```

Four settings decide whether that rule can fire, and Ubuntu's package ships all four set against you. The first two are about the parser. In `/etc/suricata/suricata.yaml` the Modbus parser is off, and when it is on it looks for Modbus only on the standard port:

```text
    modbus:
      enabled: no
      detection-ports:
        dp: 502
```

The other two are about connections. Suricata ignores a connection whose start it didn't see, or has forgotten after a long silence (`midstream`, a comment line that shows the default), and it reads only the first 1 MB of each direction of a connection (`depth`):

```text
stream:
  #midstream: false
  reassembly:
    depth: 1mb
```

Those defaults are reasonable for an office sensor that will never see Modbus. On a control network they mean a correct rule file can sit in place and do nothing. The first worked example shows you what the parser settings do. The third shows the connection settings, which a short test capture never touches.

### Installing Suricata

This is the lesson's one install. Both packages come from Ubuntu's own archive. The package also enables a background Suricata service that would try to watch a live network interface. This lab only reads capture files, so the second command turns the service off.

**Linux**

```bash
# Install Suricata and jq from Ubuntu's archive (sudo: needs your password)
sudo apt install suricata jq
# Turn off the background Suricata service the package enables (--now stops it too); this lab only reads capture files
sudo systemctl disable --now suricata
# Print Suricata's version
suricata -V
```

The last command prints the version:

```text
This is Suricata version 7.0.3 RELEASE
```

### Worked example: a rule that loads and sees nothing

Start with a capture you already understand: `cap1.pcapng` from [OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1), the morning in which ews-1 and office-ws each wrote one setpoint. The block copies that lesson's files into a new folder, saves the one-line rule, and writes `sur.sh`, a small script that runs Suricata on a capture file and lists the alerts. Then it runs the same rule on the same capture three times, changing only the configuration.

**Linux**

```bash
# Make the fab lab folder ~/mBlab/fab and move into it
mkdir -p ~/mBlab/fab && cd ~/mBlab/fab
# For each file this lab reuses from Lesson B.1:
for f in server.py client.py ns-run.sh cap1.pcapng; do
  # Copy it here, or say it is missing
  cp ~/mBlab/ot/$f . || echo "missing $f: run the worked examples of Lesson B.1 first"
done
# Write a one-line Suricata rule: alert on any Modbus write
cat > writes.rules <<'EOF'
alert modbus any any -> any any (msg:"NSFAB Modbus write"; modbus: access write; sid:1000601; rev:1;)
EOF
# Write sur.sh: runs Suricata offline on one capture file with a rule file, then lists the alerts (it reads files only)
cat > sur.sh <<'EOF'
#!/bin/bash
# sur.sh CAPTURE RULES OUTDIR [more Suricata options]
# Run Suricata offline on one capture file and list the alerts. It reads files only.
set -u
cap=$1 rules=$2 out=$3; shift 3
mkdir -p "$out"
rm -f "$out/eve.json" "$out/fast.log" "$out/stats.log" "$out/suricata.log"
suricata -r "$cap" -S "$rules" -l "$out" -k none --set unix-command.enabled=no "$@" > "$out/run.txt" 2>&1
echo "exit code $?, rules that failed to load: $(grep -c 'error parsing signature' "$out/run.txt"), alerts:"
jq -r 'select(.event_type=="alert") | [.alert.severity, .alert.signature_id, .src_ip, .modbus.request.function_code, .alert.signature] | @tsv' "$out/eve.json" | sort | uniq -c
EOF
# Make sur.sh executable
chmod +x sur.sh
# Keep the option that turns Suricata's Modbus parser on in ON
ON="--set app-layer.protocols.modbus.enabled=yes"
# Keep the option that tells the parser the lab's Modbus port, 15020, in PORT
PORT="--set app-layer.protocols.modbus.detection-ports.dp=15020"
# Print a heading
echo "run 1, Ubuntu's default configuration:"
# Run the rule on B.1's capture with Ubuntu's default configuration
./sur.sh cap1.pcapng writes.rules run1
# Print a heading
echo "run 2, Modbus parser on:"
# Run it again with the Modbus parser on
./sur.sh cap1.pcapng writes.rules run2 $ON
# Print a heading
echo "run 3, Modbus parser on and told the lab's port:"
# Run it again with the parser on and told the lab's port
./sur.sh cap1.pcapng writes.rules run3 $ON $PORT
```

```text
run 1, Ubuntu's default configuration:
exit code 0, rules that failed to load: 1, alerts:
run 2, Modbus parser on:
exit code 0, rules that failed to load: 0, alerts:
run 3, Modbus parser on and told the lab's port:
exit code 0, rules that failed to load: 0, alerts:
      1 3	1000601	127.0.2.20	WrSingleReg	NSFAB Modbus write
      1 3	1000601	127.0.4.21	WrSingleReg	NSFAB Modbus write
```

In `sur.sh`, `-r` reads a capture file, `-S` loads only the named rule file, `-l` sets the output folder and `-k none` skips checksum checks, all as in [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6). Each `--set` overrides one line of `suricata.yaml` for this run only, so the lab never edits the system's configuration. The first `--set` stops Suricata from trying to open a control socket that an ordinary user can't create. The `jq` line prints five fields from every alert in `eve.json`: severity, signature ID, source address, the Modbus function Suricata decoded, and the message.

Read the three runs.

- **Run 1** used Ubuntu's defaults. The rule failed to load, because the Modbus parser is off and Suricata won't accept a rule for a protocol it isn't parsing. The first line of the error in `run1/run.txt` begins `protocol "modbus" cannot be used in a signature`. And the exit code is still 0. A script that checks only the exit code would report success.
- **Run 2** turned the parser on. The rule loaded. There are no alerts, because the parser was looking at port 502 and the lab's controller listens on 15020. Nothing in the output says so.
- **Run 3** told the parser the port. Two alerts, one for each write in the capture, from the two addresses [OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1) found with tshark.

The picture sets the three runs side by side.

![The same one-line Modbus rule run three times on cap1.pcapng, changing only Suricata's configuration. Run 1, Ubuntu's defaults: the Modbus parser is off, the rule fails to load (protocol modbus cannot be used in a signature), no alerts, and the exit code is still 0. Run 2, parser on: the rule loads, but the parser looks for Modbus on port 502 while the lab's controller listens on 15020, so there are no alerts and nothing says why. Run 3, parser on and told port 15020: two alerts, one for each write in the capture. Zero alerts meant three different things; only a capture known to contain a write tells them apart. This short capture can't show the other causes: a connection open before the sensor started, one past 1 MB, a lost packet, and a copy of only one direction](assets/b-06-three-runs.svg)

Zero alerts meant three different things here: the rule never loaded, the rule loaded but the parser was looking elsewhere, or there was nothing to find. Only a test with traffic you know contains a write tells them apart. Every detection you deploy needs that test, and it needs repeating after every configuration change. A short capture like this one proves only the rule and the parser. A connection that was already open, or that has carried more than 1 MB, needs its own test, which comes in the third worked example.

### Worked example: one morning on the facility network

Now a new FAKE morning, May 18, 2027, at Northstar's Fab Annex. The simulator from [OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1) stands in for the PLC of a facility chiller with four cooling loops, each with a setpoint of -80.0 C in holding registers 0 to 3 and a compressor on coils 0 to 3. The numbers are FAKE and describe no real fab. The cast is [OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1)'s: the operator screen hmi-1 (127.0.2.10), the engineering workstation ews-1 (127.0.2.20), the historian hist-1 (127.0.3.30), and a vendor's field-service laptop (127.0.4.66) plugged straight into the control network. The site's rule is that only ews-1 writes to the PLC.

The block writes `fab.sh`, which is `sur.sh` with all four settings filled in, then makes the morning's traffic and captures it with [OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1)'s `ns-run.sh`.

**Linux**

```bash
# Work in the fab lab folder ~/mBlab/fab
cd ~/mBlab/fab
# Write fab.sh: sur.sh with the parser on, the lab's port 15020, open connections picked up and no limit on their length (depth 0)
cat > fab.sh <<'EOF'
#!/bin/bash
# fab.sh CAPTURE RULES OUTDIR: sur.sh with the four settings a control network needs.
exec ./sur.sh "$1" "$2" "$3" --set app-layer.protocols.modbus.enabled=yes \
  --set app-layer.protocols.modbus.detection-ports.dp=15020 \
  --set stream.midstream=true --set stream.reassembly.depth=0
EOF
# Make fab.sh executable
chmod +x fab.sh
# Write the FAKE fab morning's traffic for ns-run.sh
cat > fab1-FAKE.txt <<'EOF'
# source    label          port  actions   (FAKE traffic, May 18, 2027)
127.0.2.10  hmi-1          15020 read:0:4
127.0.2.20  ews-1          15020 write:1:-790
127.0.3.30  hist-1         15020 read:0:4
127.0.4.66  vendor-laptop  15020 writes:0:-250,-250 coil:0:0
127.0.2.10  hmi-1          15020 coils:0:4 read:0:4
EOF
# Play it in a new user and network namespace (unshare -rn) and save the capture as fab1.pcapng
unshare -rn ./ns-run.sh fab1.pcapng fab1-FAKE.txt
```

```text
hmi-1         read hr0-3               -80.0 -80.0 -80.0 -80.0 C
ews-1         write hr1 -79.0 C        accepted
hist-1        read hr0-3               -80.0 -79.0 -80.0 -80.0 C
vendor-laptop write hr0-1 -25.0 -25.0 C accepted
vendor-laptop write coil0 OFF          accepted
hmi-1         read coil0-3             OFF ON ON ON
hmi-1         read hr0-3               -25.0 -25.0 -80.0 -80.0 C
```

The engineering workstation `ews-1` nudged loop 2 from -80.0 to -79.0. Then the vendor laptop wrote -25.0 to loops 1 and 2 in a single command and switched compressor 1 off. The last line shows the PLC accepted all of it. [OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1) already taught you why: Modbus has no idea who is asking.

The rule file turns the site's rule, and some knowledge of the process, into five signatures.

**Linux**

```bash
# Work in the fab lab folder ~/mBlab/fab
cd ~/mBlab/fab
# Write fab.rules, the lab's five Modbus rules
cat > fab.rules <<'EOF'
alert modbus 127.0.2.20 any -> 127.0.0.1 15020 (msg:"NSFAB audit: write from ews-1"; modbus: access write; priority:3; sid:1000611; rev:1;)
alert modbus !127.0.2.20 any -> 127.0.0.1 15020 (msg:"NSFAB write from a source that is not ews-1"; modbus: access write; priority:1; sid:1000612; rev:1;)
alert modbus any any -> 127.0.0.1 15020 (msg:"NSFAB coil write: a compressor was switched"; modbus: access write coils; priority:1; sid:1000613; rev:1;)
alert modbus any any -> 127.0.0.1 15020 (msg:"NSFAB loop 1 setpoint set warmer than -60.0 C"; modbus: access write holding, address 1, value >64936; priority:1; sid:1000614; rev:1;)
alert modbus any any -> 127.0.0.1 15020 (msg:"NSFAB loop 1 setpoint set to 0.0 C or above"; modbus: access write holding, address 1, value <32768; priority:1; sid:1000615; rev:1;)
EOF
# Run the rules on fab1.pcapng, output in out1
./fab.sh fab1.pcapng fab.rules out1
```

```text
exit code 0, rules that failed to load: 0, alerts:
      1 1	1000612	127.0.4.66	WrMultRegs	NSFAB write from a source that is not ews-1
      1 1	1000612	127.0.4.66	WrSingleCoil	NSFAB write from a source that is not ews-1
      1 1	1000613	127.0.4.66	WrSingleCoil	NSFAB coil write: a compressor was switched
      1 1	1000614	127.0.4.66	WrMultRegs	NSFAB loop 1 setpoint set warmer than -60.0 C
      1 3	1000611	127.0.2.20	WrSingleReg	NSFAB audit: write from ews-1
```

Each output line is a count, the severity, the signature ID, the source, the decoded function and the message. Take the rules in turn.

- **1000611** records every write from ews-1 at the lowest severity used here, 3. It isn't an alarm. It is the audit trail: when a setpoint is found changed next week, this record says when the approved workstation changed it.
- **1000612** is the allowlist rule. The `!` in the header means any source except ews-1. It fired twice, once for the vendor laptop's register write and once for its coil write. It needs no knowledge of what was written. A write from the wrong place is the finding.
- **1000613** fires on any coil write, whatever the source, because at this site switching a compressor from the network is rare enough that someone should look every time.
- **1000614** and **1000615** know about the process. A Modbus register holds a number from 0 to 65535, and this controller stores temperature in tenths of a degree with negative values counted down from 65536, as [OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1) showed. So -60.0 C is 65536 minus 600, which is 64936, and any value above that is a negative setpoint warmer than -60.0. Values from 0 to 32767 are setpoints of zero or above. Two rules cover the two ranges. Rule 1000614 fired on the laptop's write of -25.0, which is 65286.

Two details will cost you an afternoon if nobody tells you.

**The address in a rule is one higher than the address on the wire.** Rules 1000614 and 1000615 say `address 1`, and they matched a write that started at register 0. Suricata's guide says so: its addresses start at 1. The lab confirmed it: a test rule for `address 1` didn't fire on ews-1's write to register 1, and one for `address 2` did. Always confirm addressing with a known write before you trust a rule that names a register.

**A rule that names a register and a value covers only that register.** The laptop's command wrote two registers, 0 and 1. Rule 1000614 watches only the first. Suricata 7.0.3 refused a rule that combined an address range with a value, with the error `rule contains conflicting keywords (address range and value)`. Loops 2, 3 and 4 have no value rule yet. Try it has you write them.

An alert is a claim to check, as in [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6). The next block prints what Suricata recorded for alert 1000614, then asks tshark, a second tool, to list the write commands in the same capture.

**Linux**

```bash
# Work in the fab lab folder ~/mBlab/fab
cd ~/mBlab/fab
# From out1's eve.json, keep the alerts of rule 1000614 and print each on one line (-c) as source, port, function, address and quantity
jq -c 'select(.event_type=="alert" and .alert.signature_id==1000614)
  | {src_ip, dest_port, function: .modbus.request.function_code,
     address: .modbus.request.write.address, quantity: .modbus.request.write.quantity}' out1/eve.json
# List every write to port 15020 (function code 5 or higher) with source, function code, register and value (-T fields, -e), drop errors (2>/dev/null) and trailing spaces (sed)
tshark -r fab1.pcapng -o mbtcp.tcp.port:15020 -Y 'tcp.dstport == 15020 && modbus.func_code >= 5' \
  -T fields -e ip.src -e modbus.func_code -e modbus.reference_num -e modbus.regval_uint16 2>/dev/null \
  | sed 's/[[:space:]]*$//'
```

```text
{"src_ip":"127.0.4.66","dest_port":15020,"function":"WrMultRegs","address":0,"quantity":2}
127.0.2.20	6	1
127.0.4.66	16	0	65286,65286
127.0.4.66	5	0
```

Suricata says the laptop sent function WrMultRegs, which is function code 16, starting at wire address 0 for two registers. The `tshark` output agrees: source 127.0.4.66, function 16, reference number 0, values 65286 and 65286, which is -25.0 twice. The other two lines are ews-1's function 6 write to register 1 and the laptop's function 5 coil write. Three writes in the capture, and every one of them is accounted for by at least one alert. That last check, comparing the full list of writes with the alerts, is how you find the writes your rules miss.

The plant comes before the analysis. Loops 1 and 2 are warming and compressor 1 is off while you read this. Work in this order, the same as in [OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1):

1. **Tell operations.** Call the process owner now: which loops, which compressor, since when. Operations decides what may be touched.
2. **Take the laptop off the network.** Pull its cable, with operations' agreement. Leave it switched on and as it is, because it is evidence. Write down the time and your name. If the sender is a computer the plant runs on, operations decides; never unplug the operators' only screen.
3. **Close the port or path.** Shut the switch port it used, and keep the vendor's remote access disabled until step 6 is done.
4. **Let operations restore the value and read it back.** Write down every setpoint and compressor state as found. Before a compressor starts, make sure that nobody is working on it. Then restore and read back: loop 1 to -80.0 C, loop 2 to the approved value, compressor 1 on, from the approved workstation, read on hmi-1.
5. **Check the samples or the product.** How warm did the loops get, for how long, and what do they cool? The owner of the product decides what can still be used.
6. **Then examine.** Save the capture and the alerts with their hashes first, because a live sensor overwrites old captures. Then the laptop, its user, the other writes from its address, and the technique IDs.

The simulator starts fresh on every run, so here the damage vanishes by itself. That is the lab resetting, not a recovery.

The triage note for this morning starts the same way: "Operations called at (time). Vendor laptop 127.0.4.66 taken off the network at (time) by (name) and kept as it is, its switch port closed, the vendor's remote access disabled. Values written down as found; nobody working on compressor 1, checked by (name). Loops 1 and 2 and compressor 1 restored by operations and read back at (time). Product check open, owner (name)." Fill in a bracket only when somebody has done the step and checked it. Then, in ATT&CK for ICS terms: a field-service laptop on the control network (T0864, Transient Cyber Asset) sent control commands it wasn't authorized to send (T1692.001, Command Message), setting two setpoints to -25.0 C (T0836, Modify Parameter) and stopping a compressor. The capture can't say whether a person did that on purpose or by mistake, or whether malware did it. The next step is a phone call to the vendor's engineer and an examination of the laptop, not a conclusion.

### Worked example: silences a short capture hides

Every capture so far holds each connection from its first packet, and lasts seconds. A plant doesn't work like that: Suricata's guide, quoting the Modbus over TCP guide, recommends keeping a connection open instead of opening one per request. So a real sensor meets connections that were open before it started, and connections that have run for days. The block makes both. `mid.pcapng` is this morning's capture without the packets that open each connection. `long.pcap` is one connection in which the historian reads once a second, 100,000 times, and then writes -25.0 to loop 1. Each capture runs twice: first with the two parser settings only, then with `fab.sh`.

**Linux**

```bash
# Work in the fab lab folder ~/mBlab/fab
cd ~/mBlab/fab
# Copy fab1.pcapng without the packets that open a connection (SYN flag set), as if the sensor had started later
tshark -r fab1.pcapng -Y '!(tcp.flags.syn == 1)' -w mid.pcapng 2>/dev/null
# Write long.py: makes a FAKE capture file of one long Modbus connection (it sends nothing)
cat > long.py <<'EOF'
"""long.py OUT READS: write a FAKE capture of one Modbus/TCP connection from hist-1 to the PLC:
READS reads with their answers, one a second, then one write of -25.0 C to register 0. Sends nothing."""
import socket, struct, sys
out, reads = open(sys.argv[1], "wb"), int(sys.argv[2])
HIST, PLC = socket.inet_aton("127.0.3.30"), socket.inet_aton("127.0.0.1")
out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))      # pcap file header, raw IP
seq = {"req": 1000, "ans": 5000}

def packet(t, way, flags, data=b""):
    other = "ans" if way == "req" else "req"
    src, dst, sp, dp = (HIST, PLC, 40000, 15020) if way == "req" else (PLC, HIST, 15020, 40000)
    tcp = struct.pack(">HHIIBBHHH", sp, dp, seq[way], seq[other] if flags & 16 else 0, 0x50, flags, 65535, 0, 0) + data
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0x4000, 64, 6, 0, src, dst) + tcp
    out.write(struct.pack("<IIII", int(t), int(t % 1 * 1e6), len(ip), len(ip)) + ip)
    seq[way] += len(data) + (1 if flags & 2 else 0)

t = 1810512000.0                                                            # May 17, 2027, 00:00 UTC
packet(t, "req", 2); packet(t, "ans", 18); packet(t, "req", 16)             # SYN, SYN-ACK, ACK
for i in range(reads):
    t += 1
    packet(t, "req", 24, struct.pack(">HHHBBHH", i & 0xFFFF, 0, 6, 1, 3, 0, 4))
    packet(t + 0.01, "ans", 24, struct.pack(">HHHBBB4H", i & 0xFFFF, 0, 11, 1, 3, 8, *[64736] * 4))
write = struct.pack(">HHHBBHH", reads & 0xFFFF, 0, 6, 1, 6, 0, 65286)       # function 6, register 0, -25.0 C
packet(t + 1, "req", 24, write); packet(t + 1.01, "ans", 24, write)
EOF
# Make the long connection: 100,000 reads, then the write
python3 long.py long.pcap 100000
# Keep the two parser settings, without the two connection settings, in PARSER
PARSER="--set app-layer.protocols.modbus.enabled=yes --set app-layer.protocols.modbus.detection-ports.dp=15020"
# For each of the two captures:
for c in mid.pcapng long.pcap; do
  # Count the writes that are in the file, with tshark
  echo "== $c, writes in the file: $(tshark -r $c -o mbtcp.tcp.port:15020 -Y 'tcp.dstport == 15020 && modbus.func_code >= 5' 2>/dev/null | wc -l)"
  # Run the rules with the parser settings only
  echo "parser settings only:"; ./sur.sh $c fab.rules quiet $PARSER
  # Run the rules with all four settings
  echo "fab.sh, all four settings:"; ./fab.sh $c fab.rules heard
done
```

```text
== mid.pcapng, writes in the file: 3
parser settings only:
exit code 0, rules that failed to load: 0, alerts:
fab.sh, all four settings:
exit code 0, rules that failed to load: 0, alerts:
      1 1	1000612	127.0.4.66	WrMultRegs	NSFAB write from a source that is not ews-1
      1 1	1000612	127.0.4.66	WrSingleCoil	NSFAB write from a source that is not ews-1
      1 1	1000613	127.0.4.66	WrSingleCoil	NSFAB coil write: a compressor was switched
      1 1	1000614	127.0.4.66	WrMultRegs	NSFAB loop 1 setpoint set warmer than -60.0 C
      1 3	1000611	127.0.2.20	WrSingleReg	NSFAB audit: write from ews-1
== long.pcap, writes in the file: 1
parser settings only:
exit code 0, rules that failed to load: 0, alerts:
fab.sh, all four settings:
exit code 0, rules that failed to load: 0, alerts:
      1 1	1000612	127.0.3.30	WrSingleReg	NSFAB write from a source that is not ews-1
      1 1	1000614	127.0.3.30	WrSingleReg	NSFAB loop 1 setpoint set warmer than -60.0 C
```

With the parser settings only, both captures are silent, and nothing says why: the rules loaded and the exit code is 0. With all four settings, `mid.pcapng` raises the same five alerts as the full capture, and the late write raises both of its alerts.

- **`stream.midstream=true`** lets Suricata pick up a connection it didn't see start. Without it, a sensor that is installed or restarted ignores every open connection until the client reconnects, and one that stays quiet long enough for Suricata to forget it (20 minutes did it here).
- **`stream.reassembly.depth=0`** removes the limit. With the default, the sensor in this lab went blind after about 62,000 reads, because the answers, 17 bytes each, had filled 1 MB. At one read a second that is about 17 hours. Suricata's own guide says to set the depth to unlimited for Modbus.

Three gaps stay, even with all four settings. The next block makes one capture of each. `base.pcap` is one connection with 5,000 reads and then the write of -25.0. The other three are copies of it with something missing.

**Linux**

```bash
# Work in the fab lab folder ~/mBlab/fab
cd ~/mBlab/fab
# Make base.pcap: 5,000 reads in one connection, then the write
python3 long.py base.pcap 5000
# lost.pcap: leave out packet 204, one read request, as if a busy mirror port had dropped it
tshark -r base.pcap -Y 'frame.number != 204' -w lost.pcap 2>/dev/null
# oneway.pcap: keep only the packets to the controller, as if the mirror port copied one direction
tshark -r base.pcap -Y 'tcp.dstport == 15020' -w oneway.pcap 2>/dev/null
# answer.pcap: start at packet 5, an answer, as if the sensor had started at that moment
tshark -r base.pcap -Y 'frame.number >= 5' -w answer.pcap 2>/dev/null
# For each of the four captures:
for c in base lost oneway answer; do
  # Run the rules with all four settings and count the alerts
  n=$(./fab.sh $c.pcap fab.rules blind | grep -c NSFAB)
  # Read the last count of lost pieces from Suricata's statistics
  gap=$(jq 'select(.event_type=="stats") | .stats.tcp.reassembly_gap' blind/eve.json | tail -1)
  # Read from the connection's record who Suricata took for the client, and the packets each way
  flow=$(jq -r 'select(.event_type=="flow") | "client \(.src_ip), packets out \(.flow.pkts_toserver), back \(.flow.pkts_toclient)"' blind/eve.json)
  # Print one line for this capture
  echo "$c: alerts $n, gaps $gap, $flow"
done
```

```text
base: alerts 2, gaps 0, client 127.0.3.30, packets out 5003, back 5002
lost: alerts 0, gaps 1, client 127.0.3.30, packets out 5002, back 5002
oneway: alerts 0, gaps 0, client 127.0.3.30, packets out 5003, back 0
answer: alerts 0, gaps 0, client 127.0.0.1, packets out 5001, back 5000
```

The same write is in all four files, and only `base` raises its two alerts. Each blind spot leaves a trace:

- **A lost packet.** One missing packet ends the Modbus reading of that connection, here for the other 4,899 reads and the write. `tcp.reassembly_gap` goes from 0 to 1. Alert on that counter.
- **One direction.** Nothing came back: 0 packets. The mirror port or tap must copy both directions.
- **First packet from the controller.** Suricata took the controller, 127.0.0.1, for the client.

The cure for the first and the third is a new connection. Have operations reconnect the clients after the sensor starts and after every gap, at a moment that suits them. Then prove it on the live network with a known, harmless write that the process owner approves. A replayed file tests the settings, not the mirror port.

### What this lab cannot show

- **A live sensor.** You ran Suricata on capture files after the fact. In a plant it would watch a mirror port or a network tap continuously, as [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6) described, and its alerts would go to a SIEM.
- **Blocking.** These rules only alert. Putting a device in the path of control traffic so that it can drop commands is a decision for the process owner, because a wrong block can stop the plant.
- **Tool traffic.** Suricata 7.0.3's list of supported protocols has no entry for SECS/GEM. Watching tool-to-host traffic takes specialist products or the logs of the fab's own SECS/GEM servers.
- **A real device.** The simulator accepts anything. Real controllers differ in what they accept and how they fail. If you own a microcontroller board such as an ESP32, running a Modbus server on it and capturing its traffic is a good next project on an isolated network of your own. This course hasn't tested that, so it gives no steps for it.
- **Zeek.** Zeek, another free network monitor, also decodes Modbus and writes a log line for each command. This lesson doesn't run it.

### Check your understanding

4. A colleague deploys `fab.rules` to a new sensor, replays last week's capture, sees no alerts and reports that there were no unauthorized writes. Name two other explanations and the test that would tell them apart.
5. Rule 1000612 fired on the vendor laptop. Why keep rule 1000614 as well, when every write it could catch from that laptop is already caught?
6. Your alert says a visitor's laptop has just set a loop to -25.0 C. What do you do before you look at the laptop or write down a technique ID?

## Common mistakes

**Trusting silence.** No alerts can mean the rules didn't load, the parser was off, the parser was watching the wrong port, the connection was already open when the sensor started, it had run past the 1 MB limit, a packet was lost on the way to the sensor, it saw only one direction, or it never saw the traffic. Test every rule with traffic that must trigger it, also on an open and on a long connection, and test again after each change.

**Treating a tool like an office PC.** The fab owns the tool but not its software. Patching it, scanning it or installing an agent on it without the vendor's agreement can stop production and end the vendor's support. Work through the vendor, and use network controls where you can't touch the machine.

**Giving the vendor a permanent door.** A standing account or an always-on remote connection is convenient until it is stolen. Approve each session, limit it to one tool and a time window, record it, and disable the account afterward.

**Alerting only on the source.** An allowlist of sources catches the wrong machine. It says nothing when the right machine sends the wrong value, by mistake or because it has been taken over. Add rules that know what a dangerous value looks like.

**Quoting standards you haven't read.** SEMI's standards are paid documents. A public summary tells you what a standard is about, not what its clauses require. Say which one you read.

## Try it

Parts 1 to 4 are required and take about two and a half hours. Part 5 is reading and writing. Work in `~/mBlab/fab`, with the files the worked examples made there. Nothing here needs `sudo`.

**Part 1: Predict, then run, on a capture you know**

Purpose: practice reading rules before running them.

Do: `cap1.pcapng` is [OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1)'s morning: ews-1 wrote -79.0 to register 1, and office-ws (127.0.4.21) wrote -25.0 to register 0. Before you run anything, write down which of the five rules in `fab.rules` will fire, for which source, and how many alerts you expect in total. Then run it.

**Linux**

```bash
# Work in the fab lab folder ~/mBlab/fab
cd ~/mBlab/fab
# Run the rules on B.1's capture, output in try1
./fab.sh cap1.pcapng fab.rules try1
```

Expected:

```text
exit code 0, rules that failed to load: 0, alerts:
      1 1	1000612	127.0.4.21	WrSingleReg	NSFAB write from a source that is not ews-1
      1 1	1000614	127.0.4.21	WrSingleReg	NSFAB loop 1 setpoint set warmer than -60.0 C
      1 3	1000611	127.0.2.20	WrSingleReg	NSFAB audit: write from ews-1
```

If it differs: `rules that failed to load: 5` means you ran `sur.sh` and not `fab.sh`. No alert lines and 0 rules that failed to load means the parser was on but not told port 15020: you ran `sur.sh` with only the first of the two options. A missing `cap1.pcapng` means the copy in the first worked example failed; run it again.

**Part 2: Find what the rules miss**

Purpose: measure a rule set against a full list of writes, which is how gaps are found.

Do: the block makes a second FAKE morning, May 19, 2027. The site has added a second engineering workstation, ews-2 (127.0.2.21), which is allowed to write. Run the block. First look at the source addresses: one machine should not be there anymore. Write down what that says about May 18. Then list every write in `fab2.pcapng` with the tshark command from the second worked example, and write down, for each write, whether it was dangerous, whether an alert fired for it, and whether the alert said the right thing.

**Linux**

```bash
# Work in the fab lab folder ~/mBlab/fab
cd ~/mBlab/fab
# Write the second FAKE morning, May 19, with ews-2 (127.0.2.21) added
cat > fab2-FAKE.txt <<'EOF'
# source    label          port  actions   (FAKE traffic, May 19, 2027)
127.0.2.10  hmi-1          15020 read:0:4
127.0.2.20  ews-1          15020 write:2:-500
127.0.2.21  ews-2          15020 write:3:-795
127.0.4.66  vendor-laptop  15020 write:3:50
127.0.3.30  hist-1         15020 read:0:4
EOF
# Play it in a private namespace and save the capture as fab2.pcapng
unshare -rn ./ns-run.sh fab2.pcapng fab2-FAKE.txt
# Run the rules on fab2.pcapng, output in try2
./fab.sh fab2.pcapng fab.rules try2
```

Expected:

```text
hmi-1         read hr0-3               -80.0 -80.0 -80.0 -80.0 C
ews-1         write hr2 -50.0 C        accepted
ews-2         write hr3 -79.5 C        accepted
vendor-laptop write hr3 5.0 C          accepted
hist-1        read hr0-3               -80.0 -80.0 -50.0 5.0 C
exit code 0, rules that failed to load: 0, alerts:
      1 1	1000612	127.0.2.21	WrSingleReg	NSFAB write from a source that is not ews-1
      1 1	1000612	127.0.4.66	WrSingleReg	NSFAB write from a source that is not ews-1
      1 3	1000611	127.0.2.20	WrSingleReg	NSFAB audit: write from ews-1
```

If it differs: `port 15020 never came up` or a tool-not-found message comes from `ns-run.sh`; see [OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1)'s notes on `unshare` and on its installs. Your alert lines should match exactly, because the traffic is scripted. All loops read -80.0 at the start because the simulator starts fresh, not because somebody restored them.

**Part 3: Write the missing rules from blank**

Purpose: write detections yourself and prove them against known traffic.

Do: copy `fab.rules` to `fab2.rules` and change it so that it meets all four requirements below. Don't look at the answer first.

1. Writes from ews-1 and ews-2 are both audit records at priority 3. In a Suricata rule header, a list of addresses is written in square brackets with commas, such as `[127.0.2.20,127.0.2.21]`, and `!` in front of the list means any address not in it.
2. A write from any other source is a priority 1 alert.
3. Each of the four loops has the two value rules that loop 1 has now. That is six new rules. Give each a new signature ID from 1000616 upward, and remember how rule addresses relate to wire addresses.
4. When you change an existing rule, raise its `rev` number by one.

Then run it:

**Linux**

```bash
# Work in the fab lab folder ~/mBlab/fab
cd ~/mBlab/fab
# Run your fab2.rules on fab2.pcapng, output in try3
./fab.sh fab2.pcapng fab2.rules try3
```

Expected:

```text
exit code 0, rules that failed to load: 0, alerts:
      1 1	1000612	127.0.4.66	WrSingleReg	NSFAB write from a source that is not an engineering workstation
      1 1	1000618	127.0.2.20	WrSingleReg	NSFAB loop 3 setpoint set warmer than -60.0 C
      1 1	1000621	127.0.4.66	WrSingleReg	NSFAB loop 4 setpoint set to 0.0 C or above
      1 3	1000611	127.0.2.20	WrSingleReg	NSFAB audit: write from an engineering workstation
      1 3	1000611	127.0.2.21	WrSingleReg	NSFAB audit: write from an engineering workstation
```

If it differs: `alerts:` with nothing under it and 0 rules that failed to load means Suricata loaded no rules at all, for example because `fab2.rules` is missing or empty: `grep '^W:' try3/run.txt` then shows `No rule files match the pattern fab2.rules`. A non-zero count of rules that failed to load points at a typing error; `grep '^E:' try3/run.txt` shows the line. If the loop 3 or loop 4 alert is missing, check your addresses: loop 3 is register 2 on the wire and `address 3` in a rule. If ews-2 still raises a priority 1 alert, the list in rule 1000612 is missing its `!` or its second address.

Then check that the tuning didn't silence anything. Run the same rules on the first morning's capture:

**Linux**

```bash
# Work in the fab lab folder ~/mBlab/fab
cd ~/mBlab/fab
# Run your fab2.rules on the first capture, fab1.pcapng, output in try3b
./fab.sh fab1.pcapng fab2.rules try3b
```

Expected: the vendor laptop's four alerts from the worked example are all still there. The course's answer also raises a fifth, 1000616, because the laptop's two-register write set loop 2 to -25.0 and there is now a rule watching loop 2.

If it differs: a missing laptop alert means your change went too far. Compare your rule 1000612 with the worked example's. A tuning change that silences a true alert is worse than the noise it removed.

**Part 4: Map the second morning to ATT&CK for ICS**

Purpose: describe what you found in the shared vocabulary.

Do: write a triage note for May 19 of six short lines. The first line is for the plant: what you do first, in order, and who does it. Then name each finding, give the technique ID and name from this lesson's table for it, state the ATT&CK version, and for each finding say what you can't tell from the capture alone and who you would ask.

Expected: the plant and the laptop's connection come before any technique ID. Then at least two findings, the approved workstation's warm setpoint and the laptop's write, with different techniques and different next steps.

If it differs: if your note starts with a technique, loop 4 is still at 5.0 C while you write; put the six steps from the second worked example first. If both findings got the same technique and the same next step, read the two alerts again. One came from a machine that is allowed to write.

**Part 5: An acceptance checklist, and a date check**

Purpose: turn the standards' public summaries into something you could use at a loading dock, and practice dating a moving source.

Do: a FAKE etch tool is arriving at the Fab Annex next month, and its vendor will install it and support it remotely. Write a checklist of eight to twelve items the fab should have evidence for before the tool is connected to the production network. Label each item E187, E188 or site rule, according to this lesson's summaries. Then open SEMI's cybersecurity standards page from this lesson's sources and write two dated sentences: which revision of E187 is current, and whether anything on the page contradicts this lesson.

Expected: a checklist that covers the operating system's support status, malware and vulnerability scan reports, an isolated first connection, the vendor's laptops and media, remote access, and logs. Two sentences with today's date and the address you read.

If it differs: if every item on your list is labeled E187, you have covered how the tool is built and skipped how it is installed and serviced, which is where 2018 went wrong.

## Summary

- A fab's tools are vendor-built computers that the fab owns but can't freely patch or change, so network controls and purchasing requirements carry much of the security load.
- Tools talk to factory servers in SECS/GEM; facility systems such as chillers and pumps are classic industrial control, where Modbus is common.
- SEMI E187 (January 2022) covers how a tool is built: operating system support, network security, endpoint protection and security monitoring. SEMI E188 (February 2022) covers keeping malware out when a tool is delivered, installed, serviced or restored; TSMC's 2018 outbreak began with exactly that kind of step.
- Vendor access is safest as one approved, recorded, time-limited session through a jump host, with service laptops and media scanned before they connect.
- In a fab, confidentiality matters alongside availability: recipes and customer designs are the most valuable things in the building.
- A Suricata Modbus rule fires only if the parser is on and watching the right port; Ubuntu's defaults are off and port 502, and a failed rule load still exits with code 0. It also goes silent on a connection that was already open when the sensor started, and after 1 MB of one connection, until you set `stream.midstream` to true and `stream.reassembly.depth` to 0. A short test capture shows neither. Even then one lost packet silences that connection until it reconnects, and a one-way copy silences everything.
- When a wrong write hits a plant: tell operations, take the laptop off the network, close the port, let operations write down the values as found, restore and read back, check the product, then examine.
- Combine a source allowlist rule with value rules, test both against a known list of writes, and confirm how your sensor numbers register addresses.

### Key terms

- **Fab:** A factory that builds integrated circuits on silicon wafers; short for fabrication plant.
- **Fab tool:** One piece of semiconductor production equipment, built by an equipment vendor, with its own computers, controllers and software.
- **Recipe:** The stored settings a tool uses for one process step, such as flows, pressures, temperatures and times.
- **Manufacturing execution system (MES):** The factory's central production software, which tracks every lot and tells each tool what to run.
- **SECS/GEM:** The semiconductor industry's protocol family for communication between tools and factory servers.
- **SEMI E187:** SEMI's specification for the baseline cybersecurity of fab equipment as built and delivered.
- **SEMI E188:** SEMI's specification for keeping malware out during equipment delivery, installation, service and restoration.
- **Transient cyber asset:** A device, such as a service laptop, that moves between outside networks and a control network.
- **ATT&CK for ICS:** MITRE ATT&CK's matrix of attacker tactics and techniques for industrial control systems.

## Check your answers

1. **The software isn't the fab's to change, and the tool may not tolerate it.** An agent the vendor hasn't qualified can stop the tool or void its support, and many equipment computers run operating systems or loads the agent was never tested on. Instead, the fab can require endpoint protection through the vendor under its purchasing terms, and meanwhile use network controls it does own: segmentation, an allowlist of who may talk to the tool, and passive monitoring.
2. **(a) E187, (b) E188.** An unsupported operating system at delivery is about how the tool is built. Replacing a disk is restoration work on an installed tool, and the disk is media of unknown history.
3. **The technique's name and the ATT&CK version.** With "Unauthorized Command Message, ATT&CK for ICS, version in use when the report was written", a reader can find the technique even after its ID has changed, as this one's did.
4. **The rules may not have loaded, the parser may be off or watching another port, the connections may have been already open or past 1 MB, or the capture may not include the control network.** Any two of these count. Replay captures known to contain a write through the same sensor configuration: `fab1.pcapng` tests the rules and the parser, `mid.pcapng` an open connection, `long.pcap` a long one. If one of them gives no alerts, that silence is the sensor's. If all three alert, the settings are sound; whether the sensor gets the plant's traffic, in both directions and without gaps, needs its counters and a known write on the live network.
5. **Because the two rules fail in different ways.** The allowlist rule goes quiet if the address is ever added to the list, or if the dangerous write comes from an approved workstation. The value rule doesn't care who sent it. Part 2 shows exactly that case.
6. **Put the plant right first.** Tell operations, take the laptop off the network, close its port, let operations write down the values as found, restore the setpoint and read it back, and check what the loop cools. Then examine the laptop and name the technique.

**Try it answers.**

1. Three alerts: 1000611 for ews-1 (audit), and 1000612 and 1000614 for office-ws, whose write came from the wrong source and set loop 1 to -25.0. Rule 1000613 stays quiet because nobody wrote a coil, and 1000615 because no value was zero or above.
2. Three writes. The workstation `ews-1` set loop 3 to -50.0: dangerous, and the only alert was the priority 3 audit record, so the rules missed it. The workstation `ews-2` set loop 4 to -79.5: harmless and approved, but it raised a priority 1 alert, a false positive. The vendor laptop set loop 4 to 5.0: dangerous, alerted by source only, with nothing said about the value. One miss, one false alarm and one half-described alert from three writes. And the laptop is still plugged in, a day after it wrote -25.0 to two loops: the steps about the cable and the port were never carried out, or nobody checked them. A containment step is done when it has a name, a time and a check, here a new capture with no packet from 127.0.4.66.
3. One file that meets the requirements, tested on November 15, 2026:

```text
alert modbus [127.0.2.20,127.0.2.21] any -> 127.0.0.1 15020 (msg:"NSFAB audit: write from an engineering workstation"; modbus: access write; priority:3; sid:1000611; rev:2;)
alert modbus ![127.0.2.20,127.0.2.21] any -> 127.0.0.1 15020 (msg:"NSFAB write from a source that is not an engineering workstation"; modbus: access write; priority:1; sid:1000612; rev:2;)
alert modbus any any -> 127.0.0.1 15020 (msg:"NSFAB coil write: a compressor was switched"; modbus: access write coils; priority:1; sid:1000613; rev:1;)
alert modbus any any -> 127.0.0.1 15020 (msg:"NSFAB loop 1 setpoint set warmer than -60.0 C"; modbus: access write holding, address 1, value >64936; priority:1; sid:1000614; rev:1;)
alert modbus any any -> 127.0.0.1 15020 (msg:"NSFAB loop 1 setpoint set to 0.0 C or above"; modbus: access write holding, address 1, value <32768; priority:1; sid:1000615; rev:1;)
alert modbus any any -> 127.0.0.1 15020 (msg:"NSFAB loop 2 setpoint set warmer than -60.0 C"; modbus: access write holding, address 2, value >64936; priority:1; sid:1000616; rev:1;)
alert modbus any any -> 127.0.0.1 15020 (msg:"NSFAB loop 2 setpoint set to 0.0 C or above"; modbus: access write holding, address 2, value <32768; priority:1; sid:1000617; rev:1;)
alert modbus any any -> 127.0.0.1 15020 (msg:"NSFAB loop 3 setpoint set warmer than -60.0 C"; modbus: access write holding, address 3, value >64936; priority:1; sid:1000618; rev:1;)
alert modbus any any -> 127.0.0.1 15020 (msg:"NSFAB loop 3 setpoint set to 0.0 C or above"; modbus: access write holding, address 3, value <32768; priority:1; sid:1000619; rev:1;)
alert modbus any any -> 127.0.0.1 15020 (msg:"NSFAB loop 4 setpoint set warmer than -60.0 C"; modbus: access write holding, address 4, value >64936; priority:1; sid:1000620; rev:1;)
alert modbus any any -> 127.0.0.1 15020 (msg:"NSFAB loop 4 setpoint set to 0.0 C or above"; modbus: access write holding, address 4, value <32768; priority:1; sid:1000621; rev:1;)
```

4. A sound note: (1) The plant first: operations called; vendor laptop taken off the network and kept as it is, its port closed and the vendor's remote access disabled; operations writes down the values as found, sets loops 3 and 4 back to the approved values and reads them back; the product owner checks what they cool. Each with a name and a time, and a new capture shows no packet from 127.0.4.66. (2) vendor-laptop set loop 4 to 5.0, T0864 Transient Cyber Asset and T1692.001 Command Message, plus T0836 Modify Parameter; the capture can't say who or what on the laptop sent it, so call the vendor's engineer and have the laptop examined. (3) It wrote on May 18 too and was still connected: find out why the cable and the port were not dealt with. (4) ews-1 set loop 3 to -50.0, T0836; the capture can't say whether it was an approved change, so check the change record and ask the engineer before anyone disconnects a workstation the plant needs. (5) ews-2's write was approved and normal, recorded for audit. (6) All IDs from ATT&CK for ICS, the version you read today (20.2 on January 1, 2027).
5. Compare with the Expected line. On November 15, 2026 SEMI's page listed E187 as published January 2022 and didn't mention a revision; a separate SEMI article from August 2026 described a major revision with three security levels. Your date check should say which of those the page shows now.

## Sources and further reading

Sources read and facts checked November 15, 2026, and rechecked November 20, 2026 (Module B review; the SEC filing, TSMC and SEMI pages read in the desktop app's browser). Northstar's Fab Annex and every asset, address and setpoint in the labs are made-up teaching data.

- Taiwan Semiconductor Manufacturing Company, [Form 6-K, "TSMC Provides Additional Information on August 3 Computer Virus Incident"](https://www.sec.gov/Archives/edgar/data/0001046179/000119312518238975/d588173d6k.htm) (August 6, 2018; read November 20, 2026 in the desktop app's browser): the cause, the WannaCry variant, what was and wasn't infected, Windows 7 without patches for the tool automation interface, and the revenue and margin estimates.
- SEMI, [Semiconductor Cybersecurity Standards](https://www.semi.org/en/industry-groups/semiconductor-cybersecurity/standards): titles, publication dates and summaries of E187, E188 and E191. The standards themselves are sold by SEMI and were not read for this lesson.
- SEMI Standards Watch, [How SEMI E187 and E188 Standards Elevate Cybersecurity](https://www.semi.org/en/standards-watch-2024-mar/how-semi-e187-and-e188-standards-elevate-cybersecurity) (March 7, 2024; written by a security vendor's staff): E188's scanning steps and reports, and its coverage of existing equipment.
- SEMI Standards Watch, [Highlights from Cybersecurity Standards Webinar](https://www.semi.org/en/standards-watch-2022-June/highlights-from-cybersecurity-standards-webinar) (June 2022): the operating system support example for E187.
- SEMI Standards Watch, [Major Revision of SEMI E187](https://www.semi.org/en/standards-watch-2026-aug/e187-major-revision-tiered-security-levels) (August 20, 2026, by Nick Chen, SEMI Taiwan; read November 20, 2026 in the desktop app's browser): the revision project (SNARF 7317), the three cumulative security levels SL1 to SL3, and the task force's aim to reach the ballot stage in 2026.
- TSMC, [TSMC Strengthens "Specification for Cybersecurity of Semiconductor Equipment", Realizing Mutual Industry Benefits](https://esg.tsmc.com/en-US/articles/280) (read November 20, 2026): E187 as a purchasing requirement with a verification step from 2023.
- MITRE, [ATT&CK for ICS matrix](https://attack.mitre.org/matrices/ics/) (version 20.2, released December 23, 2026, read on January 1, 2027): the twelve tactics and the technique IDs in this lesson's table; also the pages for [T1692.001](https://attack.mitre.org/techniques/T1692/001/), [T0864](https://attack.mitre.org/techniques/T0864/) and [T0836](https://attack.mitre.org/techniques/T0836/).
- SEMI, [Critical SEMI Standards for Productivity](https://www.semi.org/en/industry-groups/smart-manufacturing/standards) (read December 21, 2026): SEMI E5 (SECS-II), E30 (GEM) and E37 (HSMS Generic Services) by name.
- SEMI Standards, [SNARF for a Secure High-Speed SECS Message Service (Secure-HSMS)](https://downloads.semi.org/web/wstdsbal.nsf/18a679096dfd445188256d35007d447d/58b5d68f653deea988258d5b00014bbe!OpenDocument) (document 7428, prepared September 17, 2025; read December 21, 2026): HSMS does not support authentication and has no features for secure communication; the proposal would add TLS.
- Zeek, [base/protocols/modbus/main.zeek](https://docs.zeek.org/en/master/scripts/base/protocols/modbus/main.zeek.html) (read November 20, 2026): Zeek's Modbus log record, with the function name, request or response and exception for each message.
- NIST, [SP 800-82 Rev. 3, Guide to Operational Technology (OT) Security](https://csrc.nist.gov/pubs/sp/800/82/r3/final) (September 2023): background for OT remote access and monitoring; see [OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1).
- Open Information Security Foundation, Suricata 7.0.3 as packaged by Ubuntu 24.04 (1:7.0.3-1build3): every rule and option in this lesson was run in that version. Suricata's [7.0.3 user guide, Modbus Keyword](https://docs.suricata.io/en/suricata-7.0.3/rules/modbus-keyword.html) (read November 20, 2026) gives the `function` and `access` forms used here, with `address` and `value`. Two of its notes matter here (read January 1, 2027, in the guide's source for 7.0.3): rule addresses start at 1, which the lab's own test confirmed, and because Modbus/TCP connections are kept open, the stream reassembly depth should be unlimited (`stream.reassembly.depth: 0`). The defaults of `midstream` and `depth` come from the `suricata.yaml` in Ubuntu's package and the guide's [suricata.yaml page](https://docs.suricata.io/en/suricata-7.0.3/configuration/suricata-yaml.html).

---

Previous: [Hardware attacks and tamper evidence](B-05_hardware-attacks.md) (Lesson B.5)

[Elective B overview](00_Module_overview.md)

Next: [Mission B](99_Mission.md)

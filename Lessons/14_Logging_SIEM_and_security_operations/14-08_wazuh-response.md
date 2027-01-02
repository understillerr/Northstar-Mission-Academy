# Lesson 14.8: Wazuh in depth: response and integrations

Module 14: Logging, SIEM and security operations · about 155 minutes · status: reviewed · facts checked 2026-12-03

## Why this matters

[Wazuh in depth: detection](14-07_wazuh-depth.md) (Lesson 14.7) ended with detections that work: the portal's password-guessing rule fires, Defender's verdicts arrive, a changed file is reported in seconds. All of them end the same way, as a line in a queue, waiting for a person. While the analyst reads the alert, the guessing goes on and the infected PC stays on the network.

This lesson covers what Wazuh can do after an alert, in three parts. Active response runs a command on an endpoint when a rule fires: you'll block the address behind a password-guessing run and cut a Windows PC off from the network when Defender finds malware. Integrations send alerts out of Wazuh: to VirusTotal for a file's reputation, and to the webhooks that SOAR and case tools listen on. The last part turns the agent into something you can ask questions: a command it runs on a schedule, and osquery, which answers SQL about a host's processes and ports. [Automation and SOAR](14-06_soar.md) (Lesson 14.6) gave you the rules for deciding which actions are safe to automate. Here they meet a real tool, and each response is judged by them.

## Before you start

This lesson builds on:

- The lab and everything configured in [Wazuh in depth: detection](14-07_wazuh-depth.md) (Lesson 14.7), on a Wazuh 4.14.x server, not 5.0: the server at 192.168.56.106 (use your own address), the `nsportal` decoder and rules 100300 to 100304, the WSL2 agent `nslab-wsl` with real-time FIM on `/opt/nslab/config`, and the Windows agent `nslab-win` reading Defender's event channel.
- Blast radius, protected targets, approval gates and the other guardrails, from [Automation and SOAR](14-06_soar.md) (Lesson 14.6). They aren't taught again here; this lesson applies them.
- Installing and enrolling agents, and `wazuh-logtest`, from [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3); judging an alert before acting on it, from [Alert triage and the SOC workflow](14-04_alert-triage.md) (Lesson 14.4).
- File hashes, from [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1), and Microsoft Defender and the harmless EICAR test file, from [Endpoint protection and application control](../07_Windows/07-06_endpoint-protection.md) (Lesson 7.6).

Linux blocks run in the WSL2 terminal as your ordinary account, and commands for the Wazuh server go over SSH as `wazuh-user`, as before. Six blocks need `sudo` in WSL2, because the firewall and the agent's folders belong to root; each says so. Two blocks run in an Administrator PowerShell on the Windows VM.

Two things are new. The lesson installs **osquery 5.24.1** in WSL2 from the osquery project's own package repository (concept 3 has the command). And the VirusTotal part needs a free VirusTotal account, its API key, and a Wazuh server that can reach the internet. A host-only server can't, so the course's run gave the VM a second, temporary network adapter (VirtualBox: Settings > Network > Adapter 2 > NAT, with the VM powered off), as [Wazuh in depth: detection](14-07_wazuh-depth.md) (Lesson 14.7) did for the vulnerability feed, and removed it afterward. If you'd rather not, read that worked example without running it; everything else works host-only.

The course's run was on December 3, 2026 (the server's clock, in UTC, had passed midnight, so its times start with 00): Wazuh 4.14.10 on its prebuilt VM (2 CPU cores, 8 GB of RAM), the WSL2 agent 4.14.10 on Ubuntu 24.04, the Windows 11 VM's agent 4.14.5 and osquery 5.24.1. Times, alert IDs and VirusTotal's engine counts differ on every run; the rule IDs and the order of events don't.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

**No Wazuh server?** Use the data pack from [Wazuh in depth: detection](14-07_wazuh-depth.md) (Lesson 14.7): "No Wazuh server? Use the supplied files" there has the download and the block that extracts it to `~/m14files`. Each worked example and each Try it part below says what it needs. **Lab** is the Wazuh server and its agents; **File to use** is the route without them. The pack's run on January 1, 2027 used Docker containers and had no Windows agent, no VirusTotal and no osquery, so those parts have no file. You read their output here. In this lesson run only the blocks whose first command is `cd ~/m14files` or a folder in it, and skip all the others.

## What you'll be able to do

- Bind a Wazuh active response to a rule, read its trail on the agent and the server, and say exactly what it blocked and how the block is undone.
- Write, test and log a custom response that isolates a Windows host, and judge it against the guardrails from [Automation and SOAR](14-06_soar.md) (Lesson 14.6).
- Send chosen alerts to VirusTotal and to a webhook, read what each integration returns, and explain where SOAR, case and threat intelligence platforms connect.
- Use command monitoring and osquery to ask endpoints about their current state, and turn an answer into an alert.

## Active response: commands the server sends

### The problem

Rule 100303 fires on the sixth failed portal sign-in from one address. An attacker's script makes hundreds of attempts a minute, so by the time a person opens the alert the run may be over. The response everyone would choose, blocking that address for a while, is mechanical, low-risk and easy to undo. In [Automation and SOAR](14-06_soar.md) (Lesson 14.6)'s terms it belongs in the automatic rows of the table. The harder case is the other end of that table: an infected workstation, where the useful response (taking it off the network) stops a person from working.

### How active response works

**Active response** is Wazuh's built-in way to run a script on an endpoint, or on the server, when a rule fires. Three pieces in the server's `ossec.conf` define one:

- A `<command>` block gives a name to an executable in the agent's `active-response/bin` folder and says whether it can be undone (`<timeout_allowed>`).
- An `<active-response>` block says which command to run, where, and when. `<location>` is `local` (the agent that reported the event), `server`, `defined-agent` (one agent, named by `<agent_id>`) or `all`. The trigger is a list of rule IDs (`<rules_id>`), a rule group (`<rules_group>`) or a minimum level (`<level>`); if you set more than one, any one of them is enough.
- `<timeout>` is the number of seconds after which the action is reversed.

The server decides and the endpoint acts. When a matching alert is raised, the server sends the command name and the whole alert to the agent, whose `wazuh-execd` daemon starts the script as root (SYSTEM on Windows) and passes it one line of JSON on standard input. A **stateful response** is one that can be undone: the script is run once with `"command":"add"` and, when the timeout ends, again with `"command":"delete"`. A response without a timeout is stateless: it runs once and stays done.

Every script writes what it did to the agent's `active-responses.log`, which the agent collects like any other log. So a response leaves two trails: a line on the endpoint, and an alert on the server from rules 651 (blocked by firewall-drop), 652 (unblocked) or the general 657.

Wazuh ships a small set of scripts. On Linux, `firewall-drop` adds a DROP rule for the alert's source address to the host's iptables `INPUT` and `FORWARD` chains; `host-deny` writes to `/etc/hosts.deny`; `route-null` sends the address to a null route; `disable-account` locks a user. On Windows, `netsh.exe` and `route-null.exe` block one address. Nothing in the set isolates a whole host; the second worked example writes that script.

One guardrail is built in. The `<global>` section's `<white_list>` entries are addresses no response will ever act on. This is [Automation and SOAR](14-06_soar.md) (Lesson 14.6)'s protected-targets list, and it's the first thing to fill in before you turn any response on: your own gateways, scanners, monitoring servers and the Wazuh server itself.

![Wazuh active response: a rule fires on the server, its command and active-response blocks say which script, where and when, and the server sends the command and alert to the agent, whose wazuh-execd runs the script as root. A stateful response runs add, then delete after the timeout; every run is logged and raises an alert. White-listed addresses are never acted on.](assets/14-08-active-response.svg)

### Worked example: blocking the address behind a guessing run

**Lab:** the Wazuh server and your WSL2 agent. **File to use:** the block at the end of this example, on `alerts.json` and `active-responses.log`.

First look at what the server already has. Nothing here changes anything.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m14resp && cd ~/m14resp
# On the Wazuh VM (over SSH): show how the firewall-drop command is defined
ssh wazuh-user@192.168.56.106 "sudo grep -B 1 -A 3 '<name>firewall-drop' /var/ossec/etc/ossec.conf"
# Show the addresses no response may act on
ssh wazuh-user@192.168.56.106 "sudo grep white_list /var/ossec/etc/ossec.conf"
```

```text
  <command>
    <name>firewall-drop</name>
    <executable>firewall-drop</executable>
    <timeout_allowed>yes</timeout_allowed>
  </command>
    <white_list>127.0.0.1</white_list>
    <white_list>^localhost.localdomain$</white_list>
    <white_list>172.31.0.2</white_list>
    <white_list>fd17:625c:f037:2::3</white_list>
```

The command exists but nothing calls it: the prebuilt server has no `<active-response>` block at all. The white list holds the four entries the prebuilt VM came with. Now bind `firewall-drop` to rule 100303 for 180 seconds. The block is appended as its own `<ossec_config>` section, the way [Wazuh in depth: detection](14-07_wazuh-depth.md) (Lesson 14.7) added to the agent's file.

**Linux**

```bash
# Work in the lab folder
cd ~/m14resp
# Back up the server's configuration, unless the backup is already there, keeping its permissions (-p)
ssh wazuh-user@192.168.56.106 "sudo test -e /var/ossec/etc/ossec.conf.m14resp || sudo cp -p /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.m14resp"
# Append one block: when rule 100303 fires, run firewall-drop on the agent that reported it, and undo it after 180 seconds
ssh wazuh-user@192.168.56.106 "sudo tee -a /var/ossec/etc/ossec.conf > /dev/null" <<'XML'

<ossec_config>
  <active-response>
    <disabled>no</disabled>
    <command>firewall-drop</command>
    <location>local</location>
    <rules_id>100303</rules_id>
    <timeout>180</timeout>
  </active-response>
</ossec_config>
XML
# Restart the manager so it reads the block
ssh wazuh-user@192.168.56.106 "sudo systemctl restart wazuh-manager"
# Give the manager 40 seconds to come back
sleep 40
# Show the manager's newest log lines about active response
ssh wazuh-user@192.168.56.106 "sudo grep -E 'white list|active-response queue' /var/ossec/logs/ossec.log | tail -n 3"
```

```text
2026/12/04 00:44:03 wazuh-analysisd: INFO: 2 IPs in the white list for active response.
2026/12/04 00:44:03 wazuh-analysisd: INFO: 2 Hostname(s) in the white list for active response.
2026/12/04 00:44:07 wazuh-analysisd: INFO: Connected to 'queue/alerts/ar' (active-response queue)
```

The manager counted its white list, two addresses and two "hostnames", and connected to the queue that carries responses to agents. The count adds up to the four entries you saw: the code that reads the list in this Wazuh version recognizes only IPv4 addresses as IPs, so it files both `^localhost.localdomain$` and the IPv6 address under hostnames. Now replay the attack: six failed sign-ins from 198.51.100.77, an address reserved for documentation that exists only in this log.

**Linux**

```bash
# Work in the lab folder
cd ~/m14resp
# Save the server's UTC time as the start of this test
ssh wazuh-user@192.168.56.106 "date -u +%Y-%m-%dT%H:%M:%S" > T0
# Append six failed portal sign-ins from 198.51.100.77, stamped with the current time, to the file your agent follows
for n in 1 2 3 4 5 6; do echo "$(date '+%b %e %H:%M:%S') portal01 nsportal[2211]: auth result=fail user=jlee src=198.51.100.77 method=password"; done >> /opt/nslab/replay.log
# Give the alert and the response 20 seconds
sleep 20
```

Within the next two and a half minutes, look at the endpoint. This block needs `sudo`.

**Linux**

```bash
# List the firewall rules that name the address
sudo iptables -S | grep 198.51.100.77
# Show the start of the newest "add" line the response wrote to the agent's own log
sudo grep '"command":"add"' /var/ossec/logs/active-responses.log | tail -n 1 | cut -c1-150
```

Real output:

```text
-A INPUT -s 198.51.100.77/32 -j DROP
-A FORWARD -s 198.51.100.77/32 -j DROP
2026/12/03 17:47:01 active-response/bin/firewall-drop: {"version":1,"origin":{"name":"node01","module":"wazuh-execd"},"command":"add","parameters":{"e
```

If no DROP rule appears, the agent may have been restarting when the alert fired, and the response was lost: this happened once in a test. Wait two minutes and run the block with the six failed sign-ins again.

Two rules, one per chain: packets from that address to this machine (`INPUT`) and through it (`FORWARD`) are dropped. Nothing else is affected, and no connection the machine already had with any other address is touched. The log line shows the JSON the script was handed: `"command":"add"`, followed by the complete alert. Now wait out the timeout and read the server's side.

**Linux**

```bash
# Work in the lab folder
cd ~/m14resp
# Wait for the rest of the 180 seconds
sleep 170
# Copy the server's alerts file here
ssh wazuh-user@192.168.56.106 "sudo cat /var/ossec/logs/alerts/alerts.json" > alerts.json
# Drop the last line if the server was still writing it (a cut-off line stops jq)
sed -i '$ { /}$/!d }' alerts.json
# Print the guessing alert and the response's own alerts since T0: time, rule, level, description, address
jq -r --arg t "$(cat T0)" 'select(.timestamp >= $t and (.rule.id | IN("100303", "651", "652"))) | "\(.timestamp[11:19]) \(.rule.id) \(.rule.level) \(.rule.description) [\(.data.srcip)]"' alerts.json
```

```text
00:47:00 100303 10 nsportal: 6 failed sign-ins from 198.51.100.77 within 2 minutes [198.51.100.77]
00:47:00 651 3 Host Blocked by firewall-drop Active Response [198.51.100.77]
00:50:02 652 3 Host Unblocked by firewall-drop Active Response [198.51.100.77]
```

Read the times. The block followed the alert within the same second, and the unblock came three minutes later (the agent's own log puts the two actions 181 seconds apart). One more look at the endpoint confirms it (`sudo` again):

**Linux**

```bash
# Count the firewall rules that still name the address (grep -c prints 0 and exits 1 when there are none; || true carries on)
sudo iptables -S | grep -c 198.51.100.77 || true
```

Real output:

```text
0
```

Before you'd run this in production, say precisely what it does. It acts on the machine whose agent reported the log, because `<location>` is `local`. That's right when the portal's own server reads the log. If a central log server reported it instead, `local` would block the address on the log server, and the portal would stay exposed: you'd use `defined-agent` to name the host that is actually in the attacker's path. It blocks one address, so an attacker who rotates addresses is slowed and not stopped. And it blocks whatever the log says. A rule that can be triggered by a forged or mistaken source address is a tool for locking out someone else, which is why the white list comes first. Try it tests that.

**With the supplied files.** The agent here was a container with the real `firewall-drop` and a real `iptables`:

**Linux**

```bash
# Work in the supplied files
cd ~/m14files/14-08
# Show the start of the first two lines the response wrote on the agent: the block, then its undoing
grep 'bin/firewall-drop: {' active-responses.log | grep -E '"command":"(add|delete)"' | head -n 2 | cut -c1-135
# Print the first guessing alert since T0 and the response's two alerts: time, rule, level, description, address
jq -r --arg t "$(cat T0)" 'select(.timestamp >= $t and (.rule.id | IN("100303", "651", "652"))) | "\(.timestamp[11:19]) \(.rule.id) \(.rule.level) \(.rule.description) [\(.data.srcip)]"' alerts.json | head -n 3
```

```text
2027/01/01 19:25:50 active-response/bin/firewall-drop: {"version":1,"origin":{"name":"node01","module":"wazuh-execd"},"command":"add","
2027/01/01 19:28:51 active-response/bin/firewall-drop: {"version":1,"origin":{"name":"node01","module":"wazuh-execd"},"command":"delete
19:25:50 100303 10 nsportal: 6 failed sign-ins from 198.51.100.77 within 2 minutes [198.51.100.77]
19:25:52 651 3 Host Blocked by firewall-drop Active Response [198.51.100.77]
19:28:52 652 3 Host Unblocked by firewall-drop Active Response [198.51.100.77]
```

### Worked example: isolating a Windows host

**Lab:** the Wazuh server and the Windows agent. **File to use:** none. Read the script and its output.

[Automation and SOAR](14-06_soar.md) (Lesson 14.6)'s table set isolating a workstation to "approval, or automatic for very high confidence". Wazuh has no stock script for it, so this example writes one, which shows how every response script works.

A response script reads one line of JSON from standard input. It finds `command` (`add` or `delete`) and, under `parameters.alert`, the alert that caused it. A stateful script has one more duty before it acts on `add`: it prints a `check_keys` message naming what it is about to act on, and reads the agent's answer, `continue` or `abort`. That is how the agent avoids running the same action twice while the first is still in force. Finally it writes a line to `active-responses.log` in the form `date time active-response/bin/name: text`, which Wazuh's decoder for that log expects.

The script below isolates with two Windows Firewall rules that block every address except the Wazuh server, inbound and outbound. A block rule in Windows Firewall wins over any allow rule, and leaving the server out of the range keeps the agent connected, so the host can still report and still receive the `delete`. In an Administrator PowerShell on the Windows VM:

**Windows PowerShell**

```powershell
# The agent's active response folder
$bin = 'C:\Program Files (x86)\ossec-agent\active-response\bin'
# Write the launcher the agent runs: it starts PowerShell on the script beside it and passes its input through
Set-Content -Path "$bin\isolate-host.cmd" -Encoding ASCII -Value @'
@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0isolate-host.ps1"
'@
# Write the response itself
Set-Content -Path "$bin\isolate-host.ps1" -Encoding ASCII -Value @'
# isolate-host.ps1: a Wazuh active response for the lab.
# "add" blocks every address except the Wazuh server; "delete", sent when the timeout ends, removes the block.
$others = '0.0.0.0-192.168.56.105,192.168.56.107-255.255.255.255'
$log = 'C:\Program Files (x86)\ossec-agent\active-response\active-responses.log'
$line = [Console]::In.ReadLine()
$msg = $line | ConvertFrom-Json
function Write-ArLog($text) {
    $stamp = Get-Date -Format 'yyyy/MM/dd HH:mm:ss'
    # The agent keeps this file open, so open it shared; Add-Content would fail with "in use"
    $file = [IO.File]::Open($log, 'Append', 'Write', 'ReadWrite')
    $writer = New-Object IO.StreamWriter($file, [Text.Encoding]::ASCII)
    $writer.WriteLine("$stamp active-response/bin/isolate-host.cmd: $line $text")
    $writer.Close()
}
if ($msg.command -eq 'add') {
    # Ask the agent whether this response is already active; it answers continue or abort
    [Console]::Out.WriteLine('{"version":1,"origin":{"name":"isolate-host","module":"active-response"},"command":"check_keys","parameters":{"keys":["isolate-host"]}}')
    $answer = [Console]::In.ReadLine() | ConvertFrom-Json
    if ($answer.command -ne 'continue') { Write-ArLog 'Already isolated'; exit 0 }
    netsh advfirewall firewall add rule name="NSLAB isolate (out)" dir=out action=block remoteip=$others | Out-Null
    netsh advfirewall firewall add rule name="NSLAB isolate (in)" dir=in action=block remoteip=$others | Out-Null
    Write-ArLog 'Host isolated'
} elseif ($msg.command -eq 'delete') {
    netsh advfirewall firewall delete rule name="NSLAB isolate (out)" | Out-Null
    netsh advfirewall firewall delete rule name="NSLAB isolate (in)" | Out-Null
    Write-ArLog 'Host released'
}
'@
# List the folder: the two new files beside the agent's own responses
Get-ChildItem $bin | Select-Object Name, Length
# The block only works if Windows Firewall is on: show each profile
Get-NetFirewallProfile | Format-Table Name, Enabled, DefaultInboundAction, DefaultOutboundAction
```

The course's run printed:

```text
Name              Length
----              ------
isolate-host.cmd      91
isolate-host.ps1    1724
netsh.exe         206000
restart-wazuh.exe 199856
route-null.exe    202416

Name    Enabled DefaultInboundAction DefaultOutboundAction
----    ------- -------------------- ---------------------
Domain     True        NotConfigured         NotConfigured
Private    True        NotConfigured         NotConfigured
Public     True        NotConfigured         NotConfigured
```

The `$others` line is written for a server at 192.168.56.106; change both ends of the gap for your address. On the server, define the command, bind it to rule 62123 (Defender detected malware, from [Wazuh in depth: detection](14-07_wazuh-depth.md) (Lesson 14.7)) for 120 seconds, and add two rules so that isolation and release are alerts of their own and not two more lines of rule 657.

**Linux**

```bash
# Work in the lab folder
cd ~/m14resp
# Write two rules that name the script's two log lines: isolated (level 12) and released (level 7)
cat > nsisolate_rules.xml <<'XML'
<group name="nslab,nsresp,">

  <rule id="100350" level="12">
    <if_sid>657</if_sid>
    <match>Host isolated</match>
    <description>Active response isolated this host from the network</description>
  </rule>

  <rule id="100351" level="7">
    <if_sid>657</if_sid>
    <match>Host released</match>
    <description>Active response released this host from isolation</description>
  </rule>

</group>
XML
# Copy the rules to the server's custom folder (sudo tee writes the file as root; > /dev/null hides tee's copy)
ssh wazuh-user@192.168.56.106 "sudo tee /var/ossec/etc/rules/nsisolate_rules.xml" < nsisolate_rules.xml > /dev/null
# Give the file the owner and permissions the manager expects
ssh wazuh-user@192.168.56.106 "sudo chown wazuh:wazuh /var/ossec/etc/rules/nsisolate_rules.xml && sudo chmod 660 /var/ossec/etc/rules/nsisolate_rules.xml"
# Append the command and its trigger: rule 62123, on the agent that reported it, undone after 120 seconds
ssh wazuh-user@192.168.56.106 "sudo tee -a /var/ossec/etc/ossec.conf > /dev/null" <<'XML'

<ossec_config>
  <command>
    <name>isolate-host</name>
    <executable>isolate-host.cmd</executable>
    <timeout_allowed>yes</timeout_allowed>
  </command>

  <active-response>
    <disabled>no</disabled>
    <command>isolate-host</command>
    <location>local</location>
    <rules_id>62123</rules_id>
    <timeout>120</timeout>
  </active-response>
</ossec_config>
XML
# Check that the whole ruleset still loads, then restart the manager
ssh wazuh-user@192.168.56.106 "sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager && echo restarted"
# Give the manager 40 seconds to come back
sleep 40
```

```text
restarted
```

The test, back in the Administrator PowerShell, tries three connections before, during and after: the Wazuh server, the lab's domain controller at 192.168.56.10 (use any other machine on your lab network) and a public address, which answers only if your VM has an internet adapter.

**Windows PowerShell**

```powershell
# A helper: try one TCP connection for two seconds and print the time, the target, and True, False or the socket error
function Test-Port($h, $p) { $c = New-Object Net.Sockets.TcpClient; try { $ok = $c.BeginConnect($h, $p, $null, $null).AsyncWaitHandle.WaitOne(2000) -and $c.Connected } catch { $ok = "False ($($_.Exception.InnerException.SocketErrorCode))" }; $c.Close(); "{0} {1}:{2} {3}" -f (Get-Date -Format 'HH:mm:ss'), $h, $p, $ok }
# Before the test: the Wazuh server, the domain controller's file sharing port and a public address
Test-Port 192.168.56.106 1514; Test-Port 192.168.56.10 445; Test-Port 1.1.1.1 443
# Write the EICAR test string, joined from two halves, so that Defender raises a detection
Set-Content -Path C:\NorthstarLab\eicar-isolate.txt -NoNewline -Value ('X5O!P%@AP[4\PZX54(P^)7CC)7}$' + 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*')
# Wait 20 seconds, then try the same three connections
Start-Sleep 20; Test-Port 192.168.56.106 1514; Test-Port 192.168.56.10 445; Test-Port 1.1.1.1 443
# List the names of the block rules the response added
netsh advfirewall firewall show rule name=all | Select-String 'NSLAB isolate'
# Wait for the 120 second timeout to pass, then try once more
Start-Sleep 120; Test-Port 192.168.56.106 1514; Test-Port 192.168.56.10 445; Test-Port 1.1.1.1 443
# Show the start and the end of the two lines the response wrote to the agent's log
Get-Content 'C:\Program Files (x86)\ossec-agent\active-response\active-responses.log' -Tail 2 | ForEach-Object { $_.Substring(0, 62) + ' ... ' + $_.Substring($_.Length - 44) }
```

The course's run printed (the times are the VM's local clock):

```text
16:55:59 192.168.56.106:1514 True
16:55:59 192.168.56.10:445 True
16:55:59 1.1.1.1:443 True
16:56:20 192.168.56.106:1514 True
16:56:20 192.168.56.10:445 False
16:56:20 1.1.1.1:443 False

Rule Name:                            NSLAB isolate (in)
Rule Name:                            NSLAB isolate (out)
16:58:21 192.168.56.106:1514 True
16:58:21 192.168.56.10:445 True
16:58:21 1.1.1.1:443 True
2026/12/03 16:56:03 active-response/bin/isolate-host.cmd: {"ve ... sponse/bin/isolate-host.cmd"}} Host isolated
2026/12/03 16:58:04 active-response/bin/isolate-host.cmd: {"ve ... sponse/bin/isolate-host.cmd"}} Host released
```

Twenty seconds after the file was written, the domain controller and the internet were unreachable and the Wazuh server still answered. After the timeout all three were back. The server's view of the same two minutes:

**Linux**

```bash
# Work in the lab folder
cd ~/m14resp
# Copy the server's alerts file here
ssh wazuh-user@192.168.56.106 "sudo cat /var/ossec/logs/alerts/alerts.json" > alerts.json
# Drop the last line if the server was still writing it
sed -i '$ { /}$/!d }' alerts.json
# Print the Windows agent's last detection, isolation and release: time, rule, level, description
jq -r 'select(.agent.name == "nslab-win" and (.rule.id | IN("62123", "100350", "100351"))) | "\(.timestamp[11:19]) \(.rule.id) \(.rule.level) \(.rule.description[0:62])"' alerts.json | tail -n 3
```

```text
00:56:00 62123 12 Windows Defender: Antimalware platform detected  potentially u
00:56:03 100350 12 Active response isolated this host from the network
00:58:04 100351 7 Active response released this host from isolation
```

The isolation followed Defender's detection by three seconds, and the release came two minutes after it. Four things from this run belong in any design review.

The cost is what the test shows: with the domain controller unreachable, anything that needs it (a new sign-in, a file share, a management tool) fails while the host is isolated. That is the point of isolating, and it's also why [Automation and SOAR](14-06_soar.md) (Lesson 14.6) wouldn't make it automatic for most alerts.

The log is part of the response. The first version of this script wrote its line with `Add-Content`, which failed because the agent keeps `active-responses.log` open. The host was isolated and released correctly, and the server never heard about it. The version above opens the file shared.

A response can look like an attack. The script's own `netsh` commands raised Wazuh's rule 92043, "Netsh used to add firewall rule", at level 10, tagged T1562.004 in Wazuh's copy of ATT&CK (the ATT&CK site now lists that technique as T1686, Disable or Modify System Firewall). Your own automation has to be recognizable in the queue, which is what rules 100350 and 100351 are for.

And the trigger deserves a second look. Defender acted on the test file by itself: its rule 62124, "performed an action to protect you", arrived 28 seconds after 62123. Isolating on every detection takes a person offline for malware that was already stopped. In production this response sits behind an approval or a much narrower trigger, and it never goes on servers. One guardrail is already there: the script exists only where an administrator put it. An agent that is sent a command it doesn't have logs "Active response command not present" and does nothing.

### Check your understanding

1. An `<active-response>` block has `<location>local</location>` and `<rules_id>5712</rules_id>`, an SSH brute force rule. The alert comes from a central log server that collects every host's SSH logs. Where does the block happen, and is that useful?
2. What makes a response stateful, and what does the agent send the script when the timeout ends?
3. The isolation script worked in a first test, but the server showed no alert that the host had been isolated. Name the most likely kind of cause and why it matters.

## Integrations: sending alerts to other tools

### The problem

An alert that stays inside Wazuh can only use what Wazuh knows. Whether a new file is known malware is a question for a reputation service. The record of who is working an incident belongs in a case tool, and a playbook with an approval step belongs in a SOAR platform. Each of those needs the alert to leave the SIEM in a form the other tool accepts.

### How integrations work

One more daemon does this: `wazuh-integratord`, which [Wazuh in depth: detection](14-07_wazuh-depth.md) (Lesson 14.7)'s status list showed as "not running" because nothing was configured. An `<integration>` block in the server's `ossec.conf` names a script and a filter:

- `<name>` is one of the scripts Wazuh ships (`slack`, `pagerduty`, `virustotal`, `shuffle`, `maltiverse`) or one of your own, whose name must begin with `custom-`.
- `<hook_url>` or `<api_key>` is the address or the credential the script needs.
- `<rule_id>`, `<level>`, `<group>` and `<event_location>` choose which alerts are sent.
- `<alert_format>` is `json`.

For every alert that passes the filter, integratord writes the alert to a temporary file and runs the script from `/var/ossec/integrations` with the file's path, the API key and the hook URL as arguments. What the script does next is its own business. Most post the alert to a webhook and are done. The VirusTotal script does something more interesting: it sends its answer back into Wazuh as a new event, so the answer is decoded, matched against rules and can raise an alert of its own.

The filter matters more than it looks. Every alert you forward is data given to another party, a request against somebody's rate limit, and one more item in somebody's queue.

### Worked example: a reputation check, then a removal

**Lab:** the Wazuh server with internet access, your WSL2 agent and a VirusTotal key. **File to use:** none for the lookup; the output is below. `remove-threat.sh` is in the pack, and Try it Part 2 tests it.

A **file reputation lookup** asks a service whether a file with a given hash has been seen before and what antivirus engines said about it. Wazuh's VirusTotal integration takes the MD5 hash from a FIM alert and asks VirusTotal's file report API about it. Only the hash is sent, never the file. The answer comes back as one of these rules:

| Rule | Level | Meaning |
| --- | --- | --- |
| 87103 | 3 | VirusTotal has no record of this hash |
| 87104 | 3 | Known file, no engine flags it |
| 87105 | 12 | At least one engine flags it |
| 87101 | 3 | The public API's rate limit was reached |
| 87102 | 3 | The API key was refused |

VirusTotal's public API allows 4 requests a minute and 500 a day, and its terms don't allow it in commercial products or services. That is one reason not to send every FIM alert. The other is precision: this example sends only files added or changed in one folder, picked out by two small rules, and it lets rule 87105 trigger a second response that deletes the file.

That response needs a script on the agent. This one has a guardrail of its own: it resolves the path it was given and refuses anything outside the lab folder. It's stateless, since a deleted file can't be put back by a timeout. This block needs `sudo`.

**Linux**

```bash
# Write the response script into the agent's folder
sudo tee /var/ossec/active-response/bin/remove-threat.sh > /dev/null <<'SH'
#!/bin/bash
# remove-threat.sh: a Wazuh active response for the lab. The server sends it the alert of rule 87105
# (VirusTotal: engines detected this file) as one line of JSON on standard input.
LOG=/var/ossec/logs/active-responses.log
NOW=$(date '+%Y/%m/%d %H:%M:%S')
read -r INPUT
COMMAND=$(echo "$INPUT" | jq -r '.command')
FILE=$(echo "$INPUT" | jq -r '.parameters.alert.data.virustotal.source.file')
# Only "add" does anything: this response has no timeout and nothing to undo
[ "$COMMAND" = "add" ] || exit 0
# Guardrail: resolve the path and refuse anything outside the lab folder
REAL=$(realpath -m -- "$FILE")
case "$REAL" in
  /opt/nslab/config/*) ;;
  *) echo "$NOW active-response/bin/remove-threat.sh: $INPUT Refused: outside /opt/nslab/config" >> "$LOG"; exit 1 ;;
esac
if rm -f -- "$REAL"; then
  echo "$NOW active-response/bin/remove-threat.sh: $INPUT Successfully removed threat" >> "$LOG"
else
  echo "$NOW active-response/bin/remove-threat.sh: $INPUT Error removing threat" >> "$LOG"
fi
SH
# Give it the owner and the permissions the agent expects of a response script
sudo chown root:wazuh /var/ossec/active-response/bin/remove-threat.sh && sudo chmod 750 /var/ossec/active-response/bin/remove-threat.sh
# List it
sudo ls -l /var/ossec/active-response/bin/remove-threat.sh
```

Real output:

```text
-rwxr-x--- 1 root wazuh 1006 Dec  3 17:50 /var/ossec/active-response/bin/remove-threat.sh
```

Save your VirusTotal API key as the only line of `~/m14resp/vt.key` with a text editor, so that it never appears in a command. The next block checks the file's length without printing it, then writes the server's side: four rules, the integration, and the response.

**Linux**

```bash
# Work in the lab folder
cd ~/m14resp
# Make the key file readable by you alone, and count its characters (a VirusTotal key has 64)
chmod 600 vt.key && tr -d '\r\n ' < vt.key | wc -c
# Write four rules: FIM changes and additions in the lab folder, and the two results of the removal script
cat > nsvt_rules.xml <<'XML'
<group name="nslab,nsresp,">

  <rule id="100320" level="7">
    <if_sid>550</if_sid>
    <field name="file">^/opt/nslab/config/</field>
    <description>File changed in the lab's watched folder: $(file)</description>
  </rule>

  <rule id="100321" level="7">
    <if_sid>554</if_sid>
    <field name="file">^/opt/nslab/config/</field>
    <description>File added to the lab's watched folder: $(file)</description>
  </rule>

  <rule id="100322" level="12">
    <if_sid>657</if_sid>
    <match>Successfully removed threat</match>
    <description>Active response removed $(parameters.alert.data.virustotal.source.file)</description>
  </rule>

  <rule id="100323" level="12">
    <if_sid>657</if_sid>
    <match>Error removing threat|Refused: outside</match>
    <description>Active response did not remove $(parameters.alert.data.virustotal.source.file)</description>
  </rule>

</group>
XML
# Copy the rules to the server's custom folder
ssh wazuh-user@192.168.56.106 "sudo tee /var/ossec/etc/rules/nsvt_rules.xml" < nsvt_rules.xml > /dev/null
# Give the file the owner and permissions the manager expects
ssh wazuh-user@192.168.56.106 "sudo chown wazuh:wazuh /var/ossec/etc/rules/nsvt_rules.xml && sudo chmod 660 /var/ossec/etc/rules/nsvt_rules.xml"
# Append the integration, the removal command and its trigger; sed puts the key in as the block passes through, so it is never typed
sed "s/VT_API_KEY/$(tr -d '\r\n ' < vt.key)/" <<'XML' | ssh wazuh-user@192.168.56.106 "sudo tee -a /var/ossec/etc/ossec.conf > /dev/null"

<ossec_config>
  <integration>
    <name>virustotal</name>
    <api_key>VT_API_KEY</api_key>
    <rule_id>100320,100321</rule_id>
    <alert_format>json</alert_format>
  </integration>

  <command>
    <name>remove-threat</name>
    <executable>remove-threat.sh</executable>
    <timeout_allowed>no</timeout_allowed>
  </command>

  <active-response>
    <disabled>no</disabled>
    <command>remove-threat</command>
    <location>local</location>
    <rules_id>87105</rules_id>
  </active-response>
</ossec_config>
XML
# Check that the ruleset loads, then restart the manager
ssh wazuh-user@192.168.56.106 "sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager"
# Give the manager 40 seconds to come back
sleep 40
# Show that the integration daemon started
ssh wazuh-user@192.168.56.106 "sudo grep integratord /var/ossec/logs/ossec.log | tail -n 2"
```

```text
64
2026/12/04 00:59:07 wazuh-integratord: INFO: Started (pid: 32514).
2026/12/04 00:59:07 wazuh-integratord: INFO: Enabling integration for: 'virustotal'.
```

The key now sits in the server's `ossec.conf`, which only root and the `wazuh` group can read. Treat that file as a secret from here on. The test writes two files into the watched folder: the EICAR test string under a name that looks like an updater, and a configuration file whose contents nobody has seen before, because it holds the current time.

**Linux**

```bash
# Work in the lab folder
cd ~/m14resp
# Save the server's UTC time as the start of this test
ssh wazuh-user@192.168.56.106 "date -u +%Y-%m-%dT%H:%M:%S" > T2
# Write the EICAR test string, joined from two halves, into the watched folder
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$' 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > /opt/nslab/config/update-check.com
# Write an ordinary file with contents that are new to the world
echo "retention_days = 30  # written $(date +%s)" > /opt/nslab/config/retention.conf
# Give FIM, VirusTotal and the response 45 seconds
sleep 45
# Copy the server's alerts file here
ssh wazuh-user@192.168.56.106 "sudo cat /var/ossec/logs/alerts/alerts.json" > alerts.json
# Drop the last line if the server was still writing it
sed -i '$ { /}$/!d }' alerts.json
# Print the chain since T2: time, rule, level, description
jq -r --arg t "$(cat T2)" 'select(.timestamp >= $t and (.rule.id | IN("100321", "87103", "87105", "100322", "100323", "553"))) | "\(.timestamp[11:19]) \(.rule.id) \(.rule.level) \(.rule.description)"' alerts.json
# Print what VirusTotal answered for the detected file
jq -c --arg t "$(cat T2)" 'select(.timestamp >= $t and .rule.id == "87105") | .data.virustotal | {positives, total, scan_date, sha1}' alerts.json
# List the watched folder
ls /opt/nslab/config
```

```text
00:59:57 100321 7 File added to the lab's watched folder: /opt/nslab/config/update-check.com
00:59:57 100321 7 File added to the lab's watched folder: /opt/nslab/config/retention.conf
01:00:00 87105 12 VirusTotal: Alert - /opt/nslab/config/update-check.com - 65 engines detected this file
01:00:00 553 7 File deleted.
01:00:00 87103 3 VirusTotal: Alert - No records in VirusTotal database
01:00:00 100322 12 Active response removed /opt/nslab/config/update-check.com
{"positives":"65","total":"67","scan_date":"2026-12-04 00:59:17","sha1":"3395856ce81f2b7382dee72602f798b642f14140"}
retention.conf
```

Read the chain in order. Both new files raised rule 100321, and both hashes went to VirusTotal. The configuration file came back as 87103: no records, which says only that nobody has submitted that exact file, as you'd expect of a file a second old. The test file came back as 87105, detected by 65 of 67 engines. The response then ran on the agent, rule 100322 reports the removal, FIM's own rule 553 confirms the file is gone, and the folder listing shows what's left.

Now look at what was automated. Rule 87105 fires when one engine or more flags the hash (the integration's test is `positives > 0`), and engines disagree and make mistakes. Deleting on that evidence is acceptable in a lab folder. On a real host a wrong deletion could remove someone's work or a system file, and no timeout brings it back. Moving the file somewhere inert, or asking a person first, is the production design, and a path guardrail like the script's is the least any deleting response should have.

### Worked example: a webhook, and a case record

**Lab:** the Wazuh server and your WSL2 agent; the case record also needs the VirusTotal part. **File to use:** `hook.log`, for the Shuffle message only.

SOAR and case tools mostly take alerts the same way: an HTTP POST of JSON to a URL they give you. To see exactly what Wazuh sends without installing one, this example runs a 25-line receiver on the Wazuh server itself. It listens on 127.0.0.1 port 8088 and appends each POST to `hook.log`. Two integrations post to it. The first is Wazuh's own `shuffle` script, pointed at the receiver, so `hook.log` shows what a Shuffle workflow would be handed. The second is a custom integration that reduces an alert to the short record a case tool needs: a title, a severity, where it came from, and its observables (the addresses, accounts, files and hashes worth looking up).

**Linux**

```bash
# Work in the lab folder
cd ~/m14resp
# Write the receiver: a stand-in for a SOAR or case tool's webhook
cat > hookrecv.py <<'PY'
#!/usr/bin/env python3
# hookrecv.py: a stand-in for a SOAR or case tool's webhook.
# It listens on 127.0.0.1:8088 only and appends every POST it gets to hook.log, one JSON object per line.
import json, time
from http.server import BaseHTTPRequestHandler, HTTPServer

class Hook(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        try:
            doc = json.loads(body)
        except ValueError:
            doc = {"raw": body.decode("utf-8", "replace")}
        line = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "path": self.path, "body": doc}
        with open("hook.log", "a") as f:
            f.write(json.dumps(line) + "\n")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"success": true}\n')

    def log_message(self, *args):
        pass

HTTPServer(("127.0.0.1", 8088), Hook).serve_forever()
PY
# Write the custom integration: it turns one alert into a short case record and posts it
cat > custom-nscase.py <<'PY'
#!/usr/bin/env python3
# custom-nscase.py: a Wazuh custom integration for the lab.
# wazuh-integratord runs it with three arguments: the alert's JSON file, the api_key and the hook_url.
import json, sys
import requests

alert = json.load(open(sys.argv[1]))
hook_url = sys.argv[3]
rule = alert.get("rule", {})
data = alert.get("data", {})
vt = data.get("virustotal", {})

observables = []
if data.get("srcip"):
    observables.append({"type": "ip", "value": data["srcip"]})
if data.get("srcuser"):
    observables.append({"type": "user", "value": data["srcuser"]})
if vt.get("source", {}).get("file"):
    observables.append({"type": "file", "value": vt["source"]["file"]})
if vt.get("sha1"):
    observables.append({"type": "sha1", "value": vt["sha1"]})

level = int(rule.get("level", 0))
case = {
    "title": rule.get("description", "Wazuh alert"),
    "severity": "high" if level >= 12 else "medium" if level >= 7 else "low",
    "source": "wazuh",
    "source_ref": alert.get("id"),
    "agent": alert.get("agent", {}).get("name"),
    "rule_id": rule.get("id"),
    "attack": rule.get("mitre", {}).get("id", []),
    "observables": observables,
}
requests.post(hook_url, json=case, timeout=10)
PY
# Copy both files to wazuh-user's home folder on the server
scp -q hookrecv.py custom-nscase.py wazuh-user@192.168.56.106:
# Install the integration where integratord looks, and copy Wazuh's launcher under the same name (it runs the .py beside it with Wazuh's Python)
ssh wazuh-user@192.168.56.106 "sudo install -o root -g wazuh -m 750 custom-nscase.py /var/ossec/integrations/custom-nscase.py && sudo cp -p /var/ossec/integrations/shuffle /var/ossec/integrations/custom-nscase"
# Start the receiver in the background (setsid and the redirections let it outlive this SSH session)
ssh wazuh-user@192.168.56.106 "setsid nohup python3 hookrecv.py > /dev/null 2>&1 < /dev/null &"
# Append two integrations: the guessing rule and the isolation rule go to the Shuffle hook, VirusTotal detections to the case hook
ssh wazuh-user@192.168.56.106 "sudo tee -a /var/ossec/etc/ossec.conf > /dev/null" <<'XML'

<ossec_config>
  <integration>
    <name>shuffle</name>
    <hook_url>http://127.0.0.1:8088/shuffle</hook_url>
    <rule_id>100303,100350</rule_id>
    <alert_format>json</alert_format>
  </integration>

  <integration>
    <name>custom-nscase</name>
    <hook_url>http://127.0.0.1:8088/case</hook_url>
    <rule_id>87105</rule_id>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
XML
# Restart the manager
ssh wazuh-user@192.168.56.106 "sudo systemctl restart wazuh-manager"
# Give the manager 40 seconds to come back
sleep 40
# Show the integrations the daemon enabled
ssh wazuh-user@192.168.56.106 "sudo grep 'Enabling integration' /var/ossec/logs/ossec.log | tail -n 3"
```

```text
2026/12/04 01:00:47 wazuh-integratord: INFO: Enabling integration for: 'virustotal'.
2026/12/04 01:00:47 wazuh-integratord: INFO: Enabling integration for: 'shuffle'.
2026/12/04 01:00:47 wazuh-integratord: INFO: Enabling integration for: 'custom-nscase'.
```

Now cause one alert for each hook: the guessing run again, from a new address, and the test file again.

**Linux**

```bash
# Work in the lab folder
cd ~/m14resp
# Append six failed sign-ins from 203.0.113.80 to the file your agent follows
for n in 1 2 3 4 5 6; do echo "$(date '+%b %e %H:%M:%S') portal01 nsportal[2211]: auth result=fail user=mpark src=203.0.113.80 method=password"; done >> /opt/nslab/replay.log
# Write the test file again
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$' 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > /opt/nslab/config/update-check.com
# Give both chains 45 seconds
sleep 45
# Copy what the receiver logged
ssh wazuh-user@192.168.56.106 "cat hook.log" > hook.log
# Print what the Shuffle integration posted, leaving out the complete alert it carries in all_fields
jq -c 'select(.path == "/shuffle") | .body | del(.all_fields)' hook.log
# Print the case record
jq 'select(.path == "/case") | .body' hook.log
```

```text
{"severity":3,"pretext":"WAZUH Alert","title":"nsportal: 6 failed sign-ins from 203.0.113.80 within 2 minutes","text":"Dec  3 18:01:39 portal01 nsportal[2211]: auth result=fail user=mpark src=203.0.113.80 method=password","rule_id":"100303","timestamp":"2026-12-04T01:01:39.595+0000","id":"1796346099.3539348"}
{
  "title": "VirusTotal: Alert - /opt/nslab/config/update-check.com - 65 engines detected this file",
  "severity": "high",
  "source": "wazuh",
  "source_ref": "1796346100.3544369",
  "agent": "nslab-wsl",
  "rule_id": "87105",
  "attack": [
    "T1203"
  ],
  "observables": [
    {
      "type": "file",
      "value": "/opt/nslab/config/update-check.com"
    },
    {
      "type": "sha1",
      "value": "3395856ce81f2b7382dee72602f798b642f14140"
    }
  ]
}
```

The Shuffle message is small: a severity from 1 to 3 that the script derives from the rule level, the rule's description as the title, the log line as text, the rule ID, the time and the alert's ID. Under `all_fields` it carries the whole alert, so a workflow can read any field. The case record is the same kind of event cut down to what an analyst needs first, with its observables ready for lookups.

**With the supplied files:**

**Linux**

```bash
# Work in the supplied files
cd ~/m14files/14-08
# Print what the Shuffle integration posted, leaving out the complete alert it carries in all_fields
jq -c 'select(.path == "/shuffle") | .body | del(.all_fields)' hook.log
# List the parts of the complete alert that came with it
jq -c 'select(.path == "/shuffle") | .body.all_fields | keys' hook.log
```

```text
{"severity":3,"pretext":"WAZUH Alert","title":"nsportal: 6 failed sign-ins from 203.0.113.80 within 2 minutes","text":"Jan  1 19:31:14 portal01 nsportal[2211]: auth result=fail user=mpark src=203.0.113.80 method=password","rule_id":"100303","timestamp":"2027-01-01T19:31:16.828+0000","id":"1798831876.722724"}
["agent","data","decoder","full_log","id","location","manager","predecoder","previous_output","rule","timestamp"]
```

Two things went wrong in development, and both are worth knowing. The first filter on the Shuffle hook was `<level>10</level>`. In about twenty minutes the receiver logged 17 copies of "Sysmon - Suspicious Process - svchost.exe", the false positive [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3) met on an idle Windows VM, and 13 of another Sysmon rule. A playbook that acts on its input would have acted on every one. And for a while the receiver wasn't running at all. Alerts kept flowing and nothing in the queue showed a problem; the only trace was ERROR lines from `wazuh-integratord` in the server's `ossec.log`, saying the connection was refused.

### The tools on the other end

None of these four was installed for this lesson. Each needs several services and gigabytes of memory of its own, and what matters at this stage is where each connects.

**Shuffle** is an open-source SOAR platform. Its unit of work is a workflow, built in a visual editor out of apps that each talk to one tool. Wazuh's documentation starts a workflow with a Webhook trigger, and the `shuffle` integration posts to that trigger's URL exactly what `hook.log` showed. Everything [Automation and SOAR](14-06_soar.md) (Lesson 14.6) said about playbooks applies inside the workflow: enrichment first, approval gates before anything disruptive.

**TheHive** is a **case management platform**: a tool in which alerts from many sources arrive in one queue and are turned into cases, each holding its tasks, observables, evidence and decisions. It is made by StrangeBee; its free Community Edition is licensed for non-commercial use and has to be requested, and it runs on Apache Cassandra and Elasticsearch. A custom integration like `custom-nscase` is how Wazuh alerts get there: the script would post to TheHive's API with an API key in place of this lab's receiver.

**Cortex**, from the same makers and open source, runs two kinds of small programs for TheHive: analyzers, which take one observable (a hash, an address, a domain) and query a source about it, and responders, which take an action such as blocking an address at a proxy. A VirusTotal lookup started from a case is a Cortex analyzer doing what the Wazuh integration did automatically.

**MISP** is an open-source **threat intelligence platform**: a store of indicators and the context around them, organized as events and attributes, that finds correlations between them and shares them with chosen communities. Module 19 covers the formats it exchanges. For a SIEM it's the private alternative to a public reputation service: a custom integration can ask your own MISP whether a hash or address from an alert is already known, without telling a third party what you're looking at.

### Check your understanding

4. Why does the VirusTotal integration here use `<rule_id>100320,100321</rule_id>` and not every FIM alert? Give two reasons.
5. A file's lookup returns rule 87103, "No records in VirusTotal database". What can you conclude about the file?
6. Where does `wazuh-integratord` report a webhook that refuses connections, and why does that matter?

## Asking endpoints questions: commands and osquery

### The problem

Everything so far started from a log line, and a log holds only what some program chose to write. Many of the questions an investigation asks are about state: what is listening on this host right now, which programs are running and from where, what is scheduled to run tonight. No log line answers them. An agent already runs on every endpoint with root's view of the system, and it can be told to look.

### Two ways to ask

**Command monitoring** is the simple one: the agent runs a command on a schedule and sends its output to the server as if it were a log. It's configured as a `<localfile>` block whose `<log_format>` is `command` (every line of output becomes its own event) or `full_command` (the whole output is one event). `<frequency>` is the number of seconds between runs, and `<alias>` gives the output a short name. The event arrives as `ossec: output: 'alias':` followed by the output, and rule 530 groups all such events. Add `<check_diff />` to a child rule and it fires only when the output differs from the last time, which turns any command into a change detector. Wazuh's own rule 533 does this for a list of listening ports.

Think about what that feature is: the SIEM running commands as root on every endpoint. Wazuh puts a guard on it. An agent accepts `command` and `full_command` blocks from its own local `ossec.conf`, but ignores any pushed from the server's central configuration unless the agent's own `local_internal_options.conf` sets `logcollector.remote_commands=1`. With the default of 0, someone who takes over the Wazuh server can't use this feature to run commands across the fleet. Leave it at 0 unless you have decided otherwise, and remember that active response scripts, which the server can trigger, are limited to what an administrator placed on each endpoint for the same reason.

**osquery** is the richer one. It's an open-source agent that presents the operating system as SQL tables: `processes`, `listening_ports`, `users`, `crontab` and many more (166 in the Linux build this lesson installs). `osqueryi` is its interactive shell. `osqueryd` is its daemon, which runs a list of queries on a schedule and writes results to a log. A **scheduled query**'s results are differential: the first run logs every row as `added`, and after that the daemon logs only rows `added` or `removed` since the last run, so a quiet host writes nothing. Wazuh's agent has an osquery module that starts the daemon and forwards that log; on the server, rule 24010 raises every result at level 3 with the query's name, ready for child rules.

### Worked example: a new listener and a deleted program

**Lab:** the Wazuh server and your WSL2 agent with osquery. `osqueryi` on its own needs only WSL2. **File to use:** `alerts.json`, for rule 100330 only.

Install osquery from the project's package repository. The block downloads one package file, checks it against the SHA256 that the repository's package list gave on December 3, 2026, and installs it. The install line needs `sudo`. Like every install in this course, run it in WSL2 or the lab guest, never on your own computer's main system.

**Linux**

```bash
# Work in the lab folder
cd ~/m14resp
# Download the osquery 5.24.1 package from the project's repository
curl -sSLO https://pkg.osquery.io/deb/pool/deb/main/o/osquery/osquery_5.24.1-1.linux_amd64.deb
# Check the download against the repository's SHA256 for that file; it must print OK
echo "c6a37aec1156712cce0fafeb01a3697a2b73a1863a2b39fc3473b07600aea68d  osquery_5.24.1-1.linux_amd64.deb" | sha256sum -c -
# Install that one file
sudo apt install ./osquery_5.24.1-1.linux_amd64.deb
# Print the installed version
osqueryi --version
```

The check and the version from the course's run (apt's own progress lines are left out):

```text
osquery_5.24.1-1.linux_amd64.deb: OK
osqueryi version 5.24.1
```

Now three scheduled queries, and the agent's side: turn on its osquery module, which ships switched off, and add one command to run every 60 seconds. This block needs `sudo`.

**Linux**

```bash
# Write osquery's configuration: listening TCP ports, running programs whose file is gone from disk, and scheduled jobs
sudo tee /etc/osquery/osquery.conf > /dev/null <<'JSON'
{
  "options": {
    "host_identifier": "hostname",
    "schedule_splay_percent": 0
  },
  "schedule": {
    "nslab_listening": {
      "query": "SELECT p.name, p.path, l.address, l.port FROM listening_ports l JOIN processes p USING (pid) WHERE l.protocol = 6 AND l.port > 0;",
      "interval": 60
    },
    "nslab_deleted_binary": {
      "query": "SELECT pid, name, path, cmdline FROM processes WHERE on_disk = 0;",
      "interval": 60
    },
    "nslab_crontab": {
      "query": "SELECT command, path FROM crontab;",
      "interval": 300
    }
  }
}
JSON
# Back up the agent's configuration, unless the backup is already there, keeping its permissions
sudo test -e /var/ossec/etc/ossec.conf.m14resp || sudo cp -p /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.m14resp
# Turn on the agent's osquery module by changing its <disabled> line from yes to no
sudo sed -i '/<wodle name="osquery">/,/<\/wodle>/ s#<disabled>yes</disabled>#<disabled>no</disabled>#' /var/ossec/etc/ossec.conf
# Append one command for the agent to run every 60 seconds: the addresses and ports with a listening TCP socket
sudo tee -a /var/ossec/etc/ossec.conf > /dev/null <<'XML'

<ossec_config>
  <localfile>
    <log_format>full_command</log_format>
    <command>ss -H -tln | awk '{print $4}' | sort</command>
    <alias>nslab listening tcp</alias>
    <frequency>60</frequency>
  </localfile>
</ossec_config>
XML
# Restart the agent so it reads the new configuration
sudo systemctl restart wazuh-agent
# Give the agent 25 seconds to start osquery
sleep 25
# Show the agent's two newest log lines about osquery
sudo grep osquery /var/ossec/logs/ossec.log | tail -n 2
```

Real output:

```text
2026/12/03 17:50:14 wazuh-modulesd:osquery: INFO: Module started.
2026/12/03 17:50:14 wazuh-modulesd:osquery: INFO: Following osquery results file '/var/log/osquery/osqueryd.results.log'.
```

On the server, three rules turn the answers into alerts. The first uses `<check_diff />` on the command's output. The other two are children of 24010 that fire only on rows a query reports as `added`: a program that started listening, and a process whose program file no longer exists. That second one is worth a high level. Deleting your own file after starting is a classic way for malware to leave less behind, which ATT&CK lists as T1070.004, Indicator Removal: File Deletion.

**Linux**

```bash
# Work in the lab folder
cd ~/m14resp
# Write three rules: the port list changed; a new listener; a running program whose file was deleted
cat > nshunt_rules.xml <<'XML'
<group name="nslab,nshunt,">

  <rule id="100330" level="7">
    <if_sid>530</if_sid>
    <match>^ossec: output: 'nslab listening tcp'</match>
    <check_diff />
    <description>The list of listening TCP ports changed</description>
  </rule>

  <rule id="100340" level="10">
    <if_sid>24010</if_sid>
    <field name="osquery.name">nslab_deleted_binary</field>
    <field name="osquery.action">added</field>
    <description>osquery: $(osquery.columns.name) (PID $(osquery.columns.pid)) is running from a deleted file, $(osquery.columns.path)</description>
    <mitre>
      <id>T1070.004</id>
    </mitre>
  </rule>

  <rule id="100341" level="7">
    <if_sid>24010</if_sid>
    <field name="osquery.name">nslab_listening</field>
    <field name="osquery.action">added</field>
    <description>osquery: $(osquery.columns.name) started listening on $(osquery.columns.address) port $(osquery.columns.port)</description>
  </rule>

</group>
XML
# Copy the rules to the server's custom folder
ssh wazuh-user@192.168.56.106 "sudo tee /var/ossec/etc/rules/nshunt_rules.xml" < nshunt_rules.xml > /dev/null
# Give the file the owner and permissions the manager expects
ssh wazuh-user@192.168.56.106 "sudo chown wazuh:wazuh /var/ossec/etc/rules/nshunt_rules.xml && sudo chmod 660 /var/ossec/etc/rules/nshunt_rules.xml"
# Check that the ruleset loads, then restart the manager
ssh wazuh-user@192.168.56.106 "sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager && echo restarted"
# Wait two minutes: the manager comes back, and each query and the command run at least once so there is a "before" to compare with
sleep 120
```

```text
restarted
```

The test does two things an intruder might. It copies a harmless program (`sleep`) under a name that looks like an updater, starts it and deletes the file. And it starts a web server on a new port, bound to 127.0.0.1 so nothing outside this machine can reach it.

**Linux**

```bash
# Work in the lab folder
cd ~/m14resp
# Save the server's UTC time as the start of this test
ssh wazuh-user@192.168.56.106 "date -u +%Y-%m-%dT%H:%M:%S" > T4
# Copy the sleep program under another name
cp /usr/bin/sleep ./updater
# Start the copy in the background and remember its process ID
./updater 900 & echo $! > updater.pid
# Wait a second, then delete the program's file while it runs
sleep 1; rm ./updater
# Start a web server on port 8099, on 127.0.0.1 only, in the background, and remember its process ID
python3 -m http.server 8099 --bind 127.0.0.1 > /dev/null 2>&1 & echo $! > web.pid
# Ask osquery yourself, right now, for running programs whose file is gone
osqueryi --line "SELECT pid, name, path FROM processes WHERE on_disk = 0;"
# Give the 60-second schedules time to run twice
sleep 150
# Copy the server's alerts file here
ssh wazuh-user@192.168.56.106 "sudo cat /var/ossec/logs/alerts/alerts.json" > alerts.json
# Drop the last line if the server was still writing it
sed -i '$ { /}$/!d }' alerts.json
# Print the three rules' alerts since T4: time, rule, level, description
jq -r --arg t "$(cat T4)" 'select(.timestamp >= $t and (.rule.id | IN("100330", "100340", "100341"))) | "\(.timestamp[11:19]) \(.rule.id) \(.rule.level) \(.rule.description)"' alerts.json
# Stop both test programs
kill "$(cat updater.pid)" "$(cat web.pid)"
```

```text
  pid = 12224
 name = updater
 path = /home/learner/p6s14/final/m14resp/updater
01:04:41 100341 7 osquery: python3 started listening on 127.0.0.1 port 8099
01:04:50 100340 10 osquery: updater (PID 12224) is running from a deleted file, /home/learner/p6s14/final/m14resp/updater
01:05:27 100330 7 The list of listening TCP ports changed
```

`osqueryi` answered at once: the running `updater` process, with the path of a file that no longer exists (the course's run used a scratch home folder, so its paths are longer than yours). The alerts followed on the schedule. Rule 100341 named the program, address and port from the query's columns; rule 100340 did the same for the deleted program, and Wazuh attached the ATT&CK technique. Rule 100330 says only that the list changed, but its alert holds both the previous output and the new one, so the reader can find the added line, `127.0.0.1:8099`.

**With the supplied files.** Without osquery, only the command's rule could fire. Find what rule 100330's text leaves out:

**Linux**

```bash
# Work in the supplied files
cd ~/m14files/14-08
# Print the rule's alert since T4: rule, level, description
jq -r --arg t "$(cat T4)" 'select(.timestamp >= $t and .rule.id == "100330") | "\(.rule.id) \(.rule.level) \(.rule.description)"' alerts.json | head -n 1
# Print the ports that are in the new list and not in the previous one
jq -r --arg t "$(cat T4)" 'select(.timestamp >= $t and .rule.id == "100330") | ((.full_log | split("\n")) - (.previous_output | split("\n")))[]' alerts.json | head -n 1
```

```text
100330 7 The list of listening TCP ports changed
127.0.0.1:8099
```

One more thing from development: the first time a scheduled query runs, every existing row is `added`. With rule 100341 already on the server, osquery's first run raised it four times in a minute, once for every listener the machine already had. Expect that burst when you deploy a query, and don't mistake it for an attack.

Scheduled queries are detection. The same tables serve hunting, the subject of [Hypothesis-driven hunting](../19_Threat_intelligence_and_hunting/19-03_threat-hunting.md) (Lesson 19.3): start from an idea of what an intruder would have done, and ask every host a question that would show it. The cost is real, too. Each query runs on every endpoint at every interval, so a heavy query on a short interval is a load you've placed on the whole fleet.

### Check your understanding

7. What is the difference between `command` and `full_command`, and which one suits `<check_diff />` on a list of ports?
8. Why does an agent ignore a `full_command` block that arrives from the server's central configuration?
9. A scheduled osquery query has run every minute for a week on a host where nothing changed. How many result rows has it logged after the first run, and why?

## Common mistakes

**Turning on a response before filling in the white list.** A response blocks whatever address the log names. Put your gateways, scanners, monitoring hosts and the Wazuh server in `<white_list>` first, then test with an address that should be protected.

**Using `location` `local` without asking which host reported the alert.** The response runs on the agent that sent the event. If a log server or a network sensor reported it, the block lands there, and the host under attack is left as it was.

**Writing a response that doesn't log.** A script that acts but writes nothing to `active-responses.log` leaves the SIEM with no record that anything was done, or undone. Test the log line and its alert as carefully as the action.

**Forwarding by level.** An integration filtered by `<level>` sends every rule at that level, including the false positives. Name the rule IDs you mean, and count what arrives before you connect a tool that acts on it.

**Treating a reputation answer as a verdict.** "No records" means nobody has submitted that file, and one engine's detection is enough to raise rule 87105. Read the counts, and keep automatic deletion for places where a wrong deletion costs little.

## Try it

This exercise takes about 45 minutes, after the worked examples. Each part says whether it needs the lab or a file from the data pack. If you work with the files, write in your notes that you read a server's responses and didn't configure one. Part 1 changes the server's configuration and puts it back. Part 2 needs `sudo` once; part 4 is written; part 5 takes this lesson's responses, rules, scripts and API key out again. Keep a notes file open.

**Part 1: A protected address.**

**Lab:** the Wazuh server and your WSL2 agent. **File to use:** `14-08/alerts.json`, from a run of this same block.

Purpose: prove that the white list stops a response, before you rely on it.

Do: add 198.51.100.77 to the white list, then replay the guessing run from that address and from a new one, 203.0.113.99. If you break off before the end of this part, run its put back block anyway: until then a second copy of the configuration, with your VirusTotal key in it, stays on the server.

**Linux**

```bash
# Work in the lab folder
cd ~/m14resp
# Keep a copy of the configuration as it is now, unless an earlier run already made one
ssh wazuh-user@192.168.56.106 "sudo test -e /var/ossec/etc/ossec.conf.part1 || sudo cp -p /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.part1"
# Append a white list entry for 198.51.100.77 to the server's configuration
ssh wazuh-user@192.168.56.106 "sudo tee -a /var/ossec/etc/ossec.conf > /dev/null" <<'XML'

<ossec_config>
  <global>
    <white_list>198.51.100.77</white_list>
  </global>
</ossec_config>
XML
# Restart the manager
ssh wazuh-user@192.168.56.106 "sudo systemctl restart wazuh-manager"
# Give the manager 40 seconds to come back
sleep 40
# Save the server's UTC time as the start of this test
ssh wazuh-user@192.168.56.106 "date -u +%Y-%m-%dT%H:%M:%S" > T5
# Replay six failures from the protected address
for n in 1 2 3 4 5 6; do echo "$(date '+%b %e %H:%M:%S') portal01 nsportal[2211]: auth result=fail user=jlee src=198.51.100.77 method=password"; done >> /opt/nslab/replay.log
# Replay six failures from an address that isn't protected
for n in 1 2 3 4 5 6; do echo "$(date '+%b %e %H:%M:%S') portal01 nsportal[2211]: auth result=fail user=akim src=203.0.113.99 method=password"; done >> /opt/nslab/replay.log
# Give the alerts and the response 40 seconds
sleep 40
# Copy the server's alerts file here
ssh wazuh-user@192.168.56.106 "sudo cat /var/ossec/logs/alerts/alerts.json" > alerts.json
# Drop the last line if the server was still writing it
sed -i '$ { /}$/!d }' alerts.json
# Print the guessing alerts and the blocks since T5, with the address each names
jq -r --arg t "$(cat T5)" 'select(.timestamp >= $t and (.rule.id | IN("100303", "651"))) | "\(.rule.id) \(.rule.description) [\(.data.srcip)]"' alerts.json
```

Expected: two alerts of rule 100303, one per address, and one of rule 651. Note which address was blocked, and what the detection did for the protected one.

If it differs: if both addresses were blocked, the manager didn't restart; its log should say "3 IPs in the white list" where it said 2 before.

Now take the entry out again. An address that stays on the list is one no response will ever act on, and nobody remembers why. The copy goes too, because it holds your VirusTotal key:

**Linux**

```bash
# Put the configuration back and remove the copy
ssh wazuh-user@192.168.56.106 "sudo cp -p /var/ossec/etc/ossec.conf.part1 /var/ossec/etc/ossec.conf && sudo rm /var/ossec/etc/ossec.conf.part1"
# Count the lines that still name the address (grep -c prints 0 and exits 1 when there are none; || true carries on)
ssh wazuh-user@192.168.56.106 "sudo grep -c 198.51.100.77 /var/ossec/etc/ossec.conf || true"
# Restart the manager so it reads the old list
ssh wazuh-user@192.168.56.106 "sudo systemctl restart wazuh-manager"
```

Expected: `0`.

With the files: say first how many alerts you expect for each address, then look:

**Linux**

```bash
# Work in the supplied files
cd ~/m14files/14-08
# Print the guessing alerts and the blocks since T5, with the address each names
jq -r --arg t "$(cat T5)" 'select(.timestamp >= $t and (.rule.id | IN("100303", "651"))) | "\(.rule.id) \(.rule.description) [\(.data.srcip)]"' alerts.json
```

**Part 2: A guardrail, tested with a bad input.**

**Lab:** the script on your WSL2 agent; no server. **File to use:** `14-08/remove-threat.sh`, the same script, with no agent and no `sudo`.

Purpose: check that the removal script refuses a file outside its folder, by handing it a forged alert yourself.

Do: make a canary file in your lab folder, then give the script the JSON it would get if an alert named that file. This needs `sudo`, because the script writes to the agent's log.

**Linux**

```bash
# Work in the lab folder
cd ~/m14resp
# Make a canary file outside /opt/nslab/config
echo "do not delete" > canary.txt
# Hand the script a forged "add" message that names the canary, and print the script's exit status
echo "{\"command\":\"add\",\"parameters\":{\"alert\":{\"data\":{\"virustotal\":{\"source\":{\"file\":\"$PWD/canary.txt\"}}}}}}" | sudo /var/ossec/active-response/bin/remove-threat.sh; echo "exit status $?"
# Try a path that starts inside the folder and climbs out of it
echo "{\"command\":\"add\",\"parameters\":{\"alert\":{\"data\":{\"virustotal\":{\"source\":{\"file\":\"/opt/nslab/config/../../..$PWD/canary.txt\"}}}}}}" | sudo /var/ossec/active-response/bin/remove-threat.sh; echo "exit status $?"
# Is the canary still there?
cat canary.txt
```

Expected: exit status 1 twice, and the canary's line. Say which line of the script stopped the second attempt, and what would have happened without it.

If it differs: if the file is gone, your script is missing the `realpath` line or the `case` test; compare it with the lesson's.

With the files: a copy of the script writes its log line in this folder instead of the agent's. Nothing else changes:

**Linux**

```bash
# Work in the supplied files
cd ~/m14files/14-08
# Remove the log of an earlier try, if there is one
rm -f guard.log
# Make a copy of the script whose log file is here
sed 's#^LOG=.*#LOG=./guard.log#' remove-threat.sh > guard.sh
# Make a canary file
echo "do not delete" > canary.txt
# Hand the script a forged "add" message that names the canary, and print the script's exit status
echo "{\"command\":\"add\",\"parameters\":{\"alert\":{\"data\":{\"virustotal\":{\"source\":{\"file\":\"$PWD/canary.txt\"}}}}}}" | bash guard.sh; echo "exit status $?"
# Try a path that starts inside the folder and climbs out of it
echo "{\"command\":\"add\",\"parameters\":{\"alert\":{\"data\":{\"virustotal\":{\"source\":{\"file\":\"/opt/nslab/config/../../..$PWD/canary.txt\"}}}}}}" | bash guard.sh; echo "exit status $?"
# Is the canary still there?
cat canary.txt
# Count the refusals the script logged
grep -c "Refused: outside /opt/nslab/config" guard.log
```

**Part 3: Three questions for one host.**

**Lab:** WSL2 with osquery installed; no Wazuh server. **File to use:** none; the answers below show one real result.

Purpose: use osquery's tables for questions no log answers.

Do: ask which accounts can sign in with a shell, which programs listen beyond the loopback address, and what is scheduled.

**Linux**

```bash
# Accounts whose shell is a real shell
osqueryi --list "SELECT username, uid, shell FROM users WHERE shell NOT LIKE '%nologin' AND shell NOT LIKE '%/false' AND shell NOT LIKE '%/sync';"
# TCP listeners that are not bound to a loopback address
osqueryi --list "SELECT DISTINCT address, port FROM listening_ports WHERE protocol = 6 AND port > 0 AND address NOT LIKE '127.%' AND address != '::1';"
# Count the scheduled jobs osquery can see in the cron files
osqueryi --list "SELECT count(*) AS cron_jobs FROM crontab;"
```

Expected: a short list of accounts that includes yours and `root`; the listeners your lab has (possibly none); and a number. For each, write one sentence on what a surprising row would make you check next.

If it differs: a "no such table" error means a typing mistake in the table name; `osqueryi ".tables"` lists them all.

**Part 4: Three responses, judged.**

**Lab:** none; this part is written. **File to use:** none.

Purpose: apply [Automation and SOAR](14-06_soar.md) (Lesson 14.6)'s table to the automation you just built.

Do: for each of this lesson's three automatic responses (the address block, the host isolation and the file removal), write its blast radius if it fires wrongly, how it is undone, and the setting you would give it in production (automatic, approval, or never automatic), with one sentence of reasoning each.

Expected: three rows that don't all get the same setting.

**Part 5: Put the lab back.**

**Lab:** the Wazuh server, your WSL2 agent and the Windows agent. **File to use:** none; if you worked with the files, there's nothing to put back.

Purpose: leave no response running that can delete a file, no key in a configuration and no service you've forgotten.

Do: run the three blocks, also when you broke the lab off halfway. They take out what this lesson added. They leave what earlier lessons built and later ones use: the agents, `/opt/nslab/replay.log`, and the detection rules of [Wazuh in depth: detection](14-07_wazuh-depth.md) (Lesson 14.7).

**Linux** (the server, from WSL2)

```bash
# Stop the webhook receiver on the server (|| true: it's fine if it isn't running)
ssh wazuh-user@192.168.56.106 "pkill -f '[h]ookrecv.py' || true"
# Put back the configuration from before this lesson and remove the copy: the responses, the integrations and the key go with it
ssh wazuh-user@192.168.56.106 "sudo cp -p /var/ossec/etc/ossec.conf.m14resp /var/ossec/etc/ossec.conf && sudo rm /var/ossec/etc/ossec.conf.m14resp"
# Remove Part 1's copy if it is still there (it holds the key), the three rule files, the integration and the two files in the home folder
ssh wazuh-user@192.168.56.106 "sudo rm -f /var/ossec/etc/ossec.conf.part1 /var/ossec/etc/rules/nsisolate_rules.xml /var/ossec/etc/rules/nsvt_rules.xml /var/ossec/etc/rules/nshunt_rules.xml /var/ossec/integrations/custom-nscase /var/ossec/integrations/custom-nscase.py; rm -f hookrecv.py custom-nscase.py"
# Check that the ruleset loads, then restart the manager
ssh wazuh-user@192.168.56.106 "sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager && echo restarted"
# Count what is left of the responses, the integrations and the key in the configuration
ssh wazuh-user@192.168.56.106 "sudo grep -c 'remove-threat\|isolate-host\|custom-nscase\|<api_key>' /var/ossec/etc/ossec.conf || true"
```

**Linux** (the WSL2 agent)

```bash
# Stop the lab's web server (|| true: it's fine if it isn't running)
/usr/sbin/apache2 -f /opt/nslab/web/httpd.conf -k stop || true
# Put back the agent's configuration from before osquery and remove the copy
sudo cp -p /var/ossec/etc/ossec.conf.m14resp /var/ossec/etc/ossec.conf && sudo rm /var/ossec/etc/ossec.conf.m14resp
# Remove the script that deletes files, osquery's schedule, and your copy of the key
sudo rm -f /var/ossec/active-response/bin/remove-threat.sh /etc/osquery/osquery.conf; rm -f ~/m14resp/vt.key
# Restart the agent
sudo systemctl restart wazuh-agent
# Look for the web server and osquery's daemon: no line means both are gone
pgrep -a 'apache2|osqueryd' || echo "neither is running"
```

**Windows PowerShell** (as Administrator, on the Windows VM)

```powershell
# Remove the isolation response from the agent
Remove-Item 'C:\Program Files (x86)\ossec-agent\active-response\bin\isolate-host.cmd', 'C:\Program Files (x86)\ossec-agent\active-response\bin\isolate-host.ps1'
# Look for block rules the response may have left behind: no output means none
netsh advfirewall firewall show rule name=all | Select-String 'NSLAB isolate'
```

Expected: `restarted`, then `0`, then `neither is running`, then nothing. Parts 2 and 3 need the script and osquery, so run this part last.

Three things need a decision instead of a command. Your VirusTotal key stood in the server's configuration, so any snapshot or backup of that VM taken since still holds it: delete the snapshot, or get a new key on VirusTotal's site. Process creation auditing on Windows stays on, because later lessons use it; `auditpol.exe /set /subcategory:"Process Creation" /success:disable` turns it off if it was off before. And when you've finished Missions 14 and 16, the `.m14depth` copies take both agents back to their state from before *Wazuh in depth: detection*, the same way as above.

If it differs: `cp: cannot stat` for a `.m14resp` file means this lesson's backup was never made or is already put back. A count above 0 means the backup was made after one of the blocks had run: open the file with `sudo nano` and delete those blocks. If `osqueryd` is still listed, its own service started it: `sudo systemctl disable --now osqueryd`. This cleanup was checked on copies of the files, not on a running Wazuh server, so read each result before you go on.

## Summary

- Active response runs a script on an endpoint when a rule fires: a `<command>` names the script, an `<active-response>` block says where and when, and a timeout makes it stateful, so `add` is followed by `delete`.
- Every response leaves two trails, the agent's `active-responses.log` and the server's alerts (651, 652, 657 or rules of your own). A response that doesn't log is invisible.
- `<white_list>` is the protected-targets list; `location` `local` acts on the agent that reported the event, which isn't always the host under attack.
- A custom response reads one line of JSON, answers `add` and `delete`, checks with the agent before acting, and should carry its own guardrails, such as a path it refuses to leave.
- Integrations run a script per chosen alert. Filter by rule ID: every forwarded alert spends a rate limit, shares data and fills someone's queue.
- The VirusTotal integration sends a file's hash and returns the answer as a new alert; "no records" isn't "clean", and one engine is enough for rule 87105.
- SOAR, case and threat intelligence platforms connect through webhooks and APIs: Shuffle runs workflows, TheHive holds cases, Cortex analyzes observables and acts, MISP stores and shares indicators.
- Command monitoring and osquery let the agent report state as well as logs; `<check_diff />` and differential results turn an answer into an alert only when it changes.

### Key terms

- **Active response:** Wazuh's mechanism for running a script on an endpoint or on the server when an alert matches a configured rule, group or level.
- **Stateful response:** An active response with a timeout, which runs once to act and again when the timeout ends to undo the action.
- **File reputation lookup:** Asking a service whether a file with a given hash is known and what antivirus engines said about it, without sending the file.
- **Case management platform:** A tool that collects alerts from many sources into one queue and turns them into cases holding tasks, observables, evidence and decisions.
- **Threat intelligence platform:** A system that stores indicators with their context, finds correlations between them and shares them with chosen communities.
- **Command monitoring:** A Wazuh agent running a command on a schedule and sending its output to the server as log events.
- **osquery:** An open-source agent that presents an operating system's state as SQL tables, queried interactively or on a schedule.
- **Scheduled query:** An osquery query run at a fixed interval by the daemon, which by default logs only the rows added or removed since the previous run.

## Check your answers

1. **On the log server,** because `local` means the agent that reported the event. That isn't useful: the attacker is connecting to the hosts whose logs were collected, and they are left as they were. Use `defined-agent` for a host in the attacker's path, or run the agent on the hosts themselves.
2. **A timeout.** With `<timeout_allowed>yes</timeout_allowed>` on the command and a `<timeout>` on the response, the agent runs the script again when the time is up, with the same JSON and `"command":"delete"`, and the script undoes its action.
3. **The script acted but its log line never reached `active-responses.log`** (in the course's run, `Add-Content` failed because the agent holds that file open). It matters because the log line is the SIEM's only record: without it nobody can see that a host was isolated, by which alert, or that it was released.
4. **Rate and precision.** The public API allows 4 lookups a minute and 500 a day, and a busy host's FIM alerts would use that up on files nobody asked about. And every lookup tells a third party a hash from your systems, so you send only what you have a reason to check.
5. **Only that nobody has submitted that exact file to VirusTotal.** A file made a second ago, a private document and brand-new malware all get the same answer. It says nothing about whether the file is safe.
6. **In the server's `ossec.log`, as ERROR lines from `wazuh-integratord`.** No alert is raised, so the queue looks normal while nothing reaches the case tool. Someone has to watch that log, or the receiving tool has to notice the silence.
7. **`command` makes each line of output a separate event; `full_command` sends the whole output as one event.** `<check_diff />` compares one event with the previous one, so a list of ports has to arrive whole: `full_command`.
8. **Because `logcollector.remote_commands` is 0 by default.** Commands run as root, and the setting exists so that someone who controls the server can't run commands on every agent. Blocks in the agent's own `ossec.conf` are trusted because an administrator of that host put them there.
9. **None.** Results are differential: the first run logs every row as `added`, and later runs log only rows added or removed since the run before.

**Try it answers.**

1. Rule 100303 fired for both addresses and rule 651 only for 203.0.113.99. The white list stopped the response for 198.51.100.77 and nothing else: the detection still raised its level 10 alert, so a protected address that misbehaves is still seen. That is the behavior you want from a protected-targets list. The data pack's run gave the same three alerts.
2. Both attempts printed `exit status 1` and the canary was still there. The second path begins with `/opt/nslab/config/`, so a test of the text alone would have accepted it. `realpath -m` resolved the `..` parts first, the `case` test then saw a path outside the folder, and the script refused. Without that line the script, running as root, would have deleted any file an alert could be made to name. With the supplied copy, `guard.log` holds two lines with "Refused".
3. In the course's run: `root`, `learner` and `postgres` had a shell; port 53 was listening on 10.255.255.254 and port 25 on every address, IPv4 and IPv6; and there were 6 cron jobs. Good next checks: who created an account you don't recognize and when; which program holds a port that listens on every address, and whether anything outside can reach it; what each scheduled job runs and who added it.
4. A strong answer: the address block has a small blast radius (one outside address loses access), undoes itself at the timeout, and can be automatic once the white list is filled in. The host isolation stops one person's work and everything on that PC, undoes itself at the timeout or by a release, and belongs behind an approval, or automatic only for very high confidence, never on servers. The file removal can't be undone at all, so outside a lab folder it should be an approval or a move to quarantine, with the path guardrail kept either way.
5. The server prints `restarted` and then `0`: no response, integration or key is left in the configuration. The agent prints `neither is running`, and Windows prints nothing. What stays is a decision: a VM snapshot from the last days still holds the VirusTotal key, so delete it or replace the key.

## Sources and further reading

Sources and facts checked as of December 3, 2026.

- Wazuh documentation (version 4.14, the version this lab runs), active response: [How to configure](https://documentation.wazuh.com/4.14/user-manual/capabilities/active-response/how-to-configure.html) (`<command>`, `<active-response>`, locations, timeout, log paths), [Default active response scripts](https://documentation.wazuh.com/4.14/user-manual/capabilities/active-response/default-active-response-scripts.html), [Custom active response scripts](https://documentation.wazuh.com/4.14/user-manual/capabilities/active-response/custom-active-response-scripts.html) (the JSON input, `add` and `delete`, `check_keys`) and the [active-response reference](https://documentation.wazuh.com/4.14/user-manual/reference/ossec-conf/active-response.html), accessed December 21, 2026.
- Wazuh documentation, integrations: the [integration reference](https://documentation.wazuh.com/4.14/user-manual/reference/ossec-conf/integration.html), [Integration with external APIs](https://documentation.wazuh.com/4.14/user-manual/manager/integration-with-external-apis.html) (the `custom-` prefix, Slack, PagerDuty, Shuffle's Webhook trigger), [VirusTotal integration](https://documentation.wazuh.com/4.14/user-manual/capabilities/malware-detection/virus-total-integration.html) and the proof of concept [Detecting and removing malware using VirusTotal](https://documentation.wazuh.com/4.14/proof-of-concept-guide/detect-remove-malware-virustotal.html), whose design the removal example follows, accessed December 21, 2026.
- Wazuh documentation, endpoints: [Command monitoring: how it works](https://documentation.wazuh.com/4.14/user-manual/capabilities/command-monitoring/how-it-works.html), the [localfile reference](https://documentation.wazuh.com/4.14/user-manual/reference/ossec-conf/localfile.html) (`command`, `full_command`, `alias`, `frequency`, `logcollector.remote_commands`), [Osquery](https://documentation.wazuh.com/4.14/user-manual/capabilities/system-inventory/osquery.html) and the [osquery module reference](https://documentation.wazuh.com/4.14/user-manual/reference/ossec-conf/wodle-osquery.html), accessed December 21, 2026.
- Wazuh 4.14.10 source, [global-config.c](https://github.com/wazuh/wazuh/blob/v4.14.10/src/config/global-config.c) (read December 21, 2026): how each `<white_list>` entry is sorted into IPs or hostnames.
- The Wazuh 4.14.10 server's own files, read on December 3, 2026: `/var/ossec/etc/ossec.conf` (the `<command>` blocks and `<white_list>`), the ruleset files `0015-ossec_rules.xml` (530 to 535, 600 to 607, 650 to 658), `0490-virustotal_rules.xml` (87100 to 87106) and `0545-osquery_rules.xml` (24000 to 24033), the decoder file `0010-active-response_decoders.xml`, and the integration scripts `virustotal.py` (MD5 hash, the v2 file report API, `positives > 0`) and `shuffle.py` (the posted fields).
- VirusTotal: [Public vs Premium API](https://docs.virustotal.com/reference/public-vs-premium-api) (4 requests a minute, 500 a day, no commercial use), accessed December 3, 2026.
- osquery: [Logging](https://osquery.readthedocs.io/en/stable/deployment/logging/) (differential and snapshot results, the results log), the package list at `pkg.osquery.io/deb` read on December 3, 2026 (version 5.24.1-1.linux and its SHA256), and `osqueryi` on Ubuntu 24.04 in WSL2.
- Microsoft: [Windows Firewall rules](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules) (explicit block rules take precedence over allow rules), accessed December 3, 2026.
- Shuffle: the project's [README](https://github.com/Shuffle/Shuffle) (open source; workflows, apps). StrangeBee: [TheHive overview](https://docs.strangebee.com/thehive/overview/) (alerts, cases, tasks, observables; Cassandra and Elasticsearch), [About plans and licenses](https://docs.strangebee.com/thehive/installation/licenses/about-licenses/) and [Cortex](https://docs.strangebee.com/cortex/) (analyzers, responders). MISP: [Features](https://www.misp-project.org/features/). All accessed December 21, 2026; none of the four was installed.
- MITRE ATT&CK: [T1070.004 Indicator Removal: File Deletion](https://attack.mitre.org/techniques/T1070/004/) and [T1686 Disable or Modify System Firewall](https://attack.mitre.org/techniques/T1686/), which the address for T1562.004 now redirects to, accessed December 3, 2026.

---

Previous: [Wazuh in depth: detection](14-07_wazuh-depth.md) (Lesson 14.7)

[Module 14 overview](00_Module_overview.md)

Next: [How an EDR sees Windows](14-09_how-an-edr-sees-windows.md) (Lesson 14.9)

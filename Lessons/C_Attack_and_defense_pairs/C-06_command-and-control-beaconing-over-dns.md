# Lesson C.6: Command and control beaconing over DNS

Elective C: Attack and defense pairs · about 80 minutes · status: reviewed · facts checked 2026-11-27

## Why this matters

Malware that has landed on a machine needs to hear from its operator. [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6) named the regular check-in, beaconing, as an anomaly worth knowing: malware contacting its operator at regular intervals, each check-in harmless on its own. [Malware behaviors](../26_Malware_analysis/26-03_malware-behaviors.md) (Lesson 26.3) measured a beacon and its jitter in a connection log. MITRE ATT&CK files the channel under Application Layer Protocol, T1071, with DNS as its own sub-technique, T1071.004. Its description gives the reasons DNS is attractive: the protocol is very common, it may be allowed even before network authentication, and commands and often their results can be embedded in the traffic between client and server.

This lesson runs a DNS beacon as a pair. An ordinary user starts an Atomic Red Team test that asks for a fresh random name under one domain every 30 seconds or so. The lab domain controller, which is every workstation's resolver, forwards those queries to a Kali VM standing in for the attacker's name server. You see what the attacker receives and what the defender's logs hold, measure how regular the beacon is on both the endpoint and the wire, write a detection, and add a policy on the resolver that refuses the domain. Then you check that the infected host is still visible after the channel is cut.

The domain is `northstar-c2.test`. RFC 6761 reserves names under `.test` for private networks and says registrars must not register them, and the lab network has no route out anyway.

## Before you start

This lesson builds on these:

- How an intrusion moves from foothold to impact and where command and control sits, from [From foothold to impact](../12_Threats_attacks_and_threat_modeling/12-06_attack-progression.md) (Lesson 12.6).
- Beaconing as a malware behavior and what it looks like on the network, from [Malware behaviors](../26_Malware_analysis/26-03_malware-behaviors.md) (Lesson 26.3).
- Recursive resolvers, forwarders, record types and response codes such as `NXDOMAIN`, from [DNS](../05_Core_network_services/05-01_dns.md) (Lesson 5.1).
- Zeek, its `dns.log`, and anomaly-based detection of regular beaconing, from [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6).
- Atomic Red Team and the rules for running tests safely, from [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5).

To run the lab yourself you need the lab domain from Mission 11 (the domain controller and the Windows 11 VM joined to it, with an ordinary user), Sysmon in the Windows VM with the configuration from [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1), Invoke-AtomicRedTeam installed as [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5) shows, a Linux VM on the same host-only network to play the attacker's name server, Zeek in WSL from [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6), and powered-off snapshots of all three. The domain controller is an unactivated evaluation that shuts itself down after an hour of running ([Kerberoasting end to end](C-04_kerberoasting-end-to-end.md) (Lesson C.4) explains why), so start it last and fit its part into the hour. If you have no VMs, Try it Parts 1 and 2 use the run's records as supplied data in WSL.

If you switched the Windows hypervisor off to speed up VirtualBox, switch it back on and restart before Try it Parts 1 and 2, which run in WSL. The note in [Lateral movement with remote services](C-07_lateral-movement-with-remote-services.md) (Lesson C.7) (Before you start) has the command and what it costs.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Run a DNS beaconing test as an ordinary user and say what the attacker's name server receives and from which address.
- Read Sysmon Event ID 22 and Zeek's `dns.log` for the beacon, and measure its interval and how steady it is.
- Write a detection that flags a client asking for many new names under one domain at a steady pace, and explain what it misses.
- Add a query resolution policy on a Windows DNS server that refuses a domain, and show the beacon failing while the endpoint keeps trying.

## Beaconing over DNS as an attacker and what the resolver passes on

### The problem

Northstar blocks most outbound traffic at the firewall, and after [Data staging and exfiltration](C-05_data-staging-and-exfiltration.md) (Lesson C.5) its laptops may only talk to the domain controllers. A threat report says a malware family the SOC has seen before talks to its operator over DNS. The security lead asks: would that get past our egress rules, and where would we see it?

### How a DNS beacon reaches its operator

A workstation never asks the internet directly. It sends every query to its resolver, here the domain controller, and the resolver either answers from a zone it holds or finds the server responsible for the name and asks it. Whoever controls a domain controls the name server that receives those questions. A beacon exploits exactly that: the implant asks for a name under the attacker's domain, every query travels through the company's resolver to the attacker's name server, and the answer can carry instructions back. Putting a random label in front of the domain each time stops the resolver from answering from its cache, so every check-in really reaches the attacker. Egress rules on the workstation, like [Data staging and exfiltration](C-05_data-staging-and-exfiltration.md) (Lesson C.5)'s, don't help: the workstation only ever talks to its own resolver.

In the lab the internet's delegation is replaced with a **conditional forwarder**: a setting on a Windows DNS server that sends every query for one domain to a named server. Microsoft's `Add-DnsServerConditionalForwarderZone` creates one. Pointed at the Kali VM, it plays the part of the attacker's domain being registered on the internet.

The attack is Atomic Red Team's T1071.004 test 2, "DNS Regular Beaconing". Its script loops for a set number of minutes. Each time round it calls `Resolve-DnsName` for `<subdomain>.<random number>.<domain>`, then sleeps for the interval multiplied by a jitter factor: a random whole percentage between minus and plus the jitter, so 30 seconds with 20% jitter sleeps between 24 and 36. The test's description says it simulates an implant idle and waiting for instructions, or one tuned to a low query rate to evade threshold-based detection.

### Worked example: the beacon, from both ends

The run was on November 26, 2026. On the domain controller `DC01` (Windows Server 2025, the lab domain's only DNS server, with no forwarders), as an administrator:

**Windows PowerShell**

```powershell
# Send every query for northstar-c2.test to the attacker's name server (the Kali VM)
Add-DnsServerConditionalForwarderZone -Name 'northstar-c2.test' -MasterServers 192.168.56.20 -PassThru | Format-List ZoneName,ZoneType,MasterServers,IsDsIntegrated
```

```text
ZoneName       : northstar-c2.test
ZoneType       : Forwarder
MasterServers  : 192.168.56.20
IsDsIntegrated : False
```

On the Kali VM, the attacker only listens, with `sudo tcpdump -n -l -i any udp port 53`, and never answers. On the Windows VM, as `NSLAB\jlee` (medium integrity, no administrator groups), whose DNS server is `192.168.56.10`, with [Data staging and exfiltration](C-05_data-staging-and-exfiltration.md) (Lesson C.5)'s default-deny egress policy still in force:

**Windows PowerShell**

```powershell
# Run test 2 for T1071.004: a TXT query under northstar-c2.test about every 30 s (+/-20%) for 6 minutes
Invoke-AtomicTest T1071.004 -TestNumbers 2 -InputArgs @{domain='northstar-c2.test'; subdomain='atomicredteam'; runtime=6; c2_interval=30; c2_jitter=20} -TimeoutSeconds 480
```

The first attempt left out `-TimeoutSeconds` and stopped after about two minutes, at 18:21:40 for a 6-minute run started at 18:19:39: Invoke-AtomicTest ends a test that runs longer than its `-TimeoutSeconds` value, which is 120 seconds unless you set it. Set it above the test's runtime. Each query printed the same error:

```text
Resolve-DnsName : atomicredteam.486214.northstar-c2.test : DNS server failure
    + FullyQualifiedErrorId : RCODE_SERVER_FAILURE,Microsoft.DnsClient.Commands.ResolveDnsName
```

`SERVFAIL`: the domain controller forwarded the question and got no answer, because Kali never replies. A real attacker's server would answer. Meanwhile, on Kali:

```text
21:24:38.141211 eth1  In  IP 192.168.56.10.59194 > 192.168.56.20.53: 17451+ [1au] TXT? atomicredteam.486214.northstar-c2.test. (67)
21:25:09.955193 eth1  In  IP 192.168.56.10.59584 > 192.168.56.20.53: 9720+ TXT? atomicredteam.785555.northstar-c2.test. (56)
21:25:46.597489 eth1  In  IP 192.168.56.10.58793 > 192.168.56.20.53: 13922+ TXT? atomicredteam.301820.northstar-c2.test. (56)
```

Twelve queries arrived over six minutes (Kali's clock ran two hours ahead), every one a TXT question for a new name, and every one from `192.168.56.10`, the domain controller. The attacker hears the beacon but never sees the infected machine's address; only the resolver knows which client asked. The egress policy didn't stop anything, because the only server the laptop talked to was one it is allowed to reach.

### Worked example: the trail on the endpoint and the wire

Sysmon writes **Event ID 22**, DNSEvent, which Microsoft's Sysmon page describes as generated when a process executes a DNS query, whether the result succeeds or fails, cached or not. The published configuration's `DnsQuery` section is an exclude list, so names it doesn't list are recorded. As an administrator on the Windows VM, this reads the last 9 minutes of them for the beacon's domain and measures the gaps:

**Windows PowerShell**

```powershell
# Read Sysmon Event 22 for names under northstar-c2.test in the last 9 minutes, oldest first
$q = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=22; StartTime=(Get-Date).AddMinutes(-9)} | ForEach-Object { $d=@{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name]=$_.'#text' }; [pscustomobject]@{T=$_.TimeCreated; Name=$d.QueryName; Status=$d.QueryStatus; Image=Split-Path $d.Image -Leaf} } | Where-Object Name -like '*.northstar-c2.test' | Sort-Object T
# Show the count and the first three
'queries: ' + $q.Count; $q | Select-Object -First 3 | Format-Table @{n='Time';e={$_.T.ToString('HH:mm:ss')}},Name,Status,Image -AutoSize
# Gaps between consecutive queries: count, mean, smallest, largest, standard deviation and their ratio
$gaps = for ($i=1; $i -lt $q.Count; $i++) { ($q[$i].T - $q[$i-1].T).TotalSeconds }; $m = $gaps | Measure-Object -Average -Minimum -Maximum; $sd = [math]::Sqrt(($gaps | ForEach-Object { ($_ - $m.Average) * ($_ - $m.Average) } | Measure-Object -Sum).Sum / $gaps.Count); 'gaps n={0} mean={1:N1}s min={2:N1}s max={3:N1}s sd={4:N1}s cv={5:N2}' -f $gaps.Count, $m.Average, $m.Minimum, $m.Maximum, $sd, ($sd / $m.Average)
```

```text
queries: 12

Time     Name                                   Status Image
----     ----                                   ------ -----
18:24:43 atomicredteam.486214.northstar-c2.test 9002   powershell.exe
18:25:15 atomicredteam.785555.northstar-c2.test 9002   powershell.exe
18:25:52 atomicredteam.301820.northstar-c2.test 9002   powershell.exe

gaps n=11 mean=33.9s min=28.1s max=37.6s sd=3.1s cv=0.09
```

Twelve queries, the same twelve Kali heard, each tied to `powershell.exe` with status 9002, which Microsoft's list of system error codes names `DNS_ERROR_RCODE_SERVER_FAILURE`. The mean gap is 33.9 seconds rather than 30 because each loop also waits for the failed lookup before it sleeps. The standard deviation divided by the mean, the coefficient of variation, is 0.09: the gaps barely vary even with 20% jitter. People don't browse like that.

Zeek in WSL read VirtualBox's capture of the Windows VM's adapter. Its `dns.log` held 2,381 lines for the whole session; 54 named the beacon's domain, from `192.168.56.109` to `192.168.56.10`: 16 answered `SERVFAIL`, 7 answered `REFUSED` (after the control below), and 31 with no response code. Those 31 are not separate questions: the capture shows the Windows client sending each question again one and three seconds after the first, with the same source port and the same transaction ID, while the domain controller waited three to four seconds on a forwarder that never replied. One `SERVFAIL` then answered all the copies, and Zeek wrote the code on the first row only. The refused questions were answered at once and never repeated. The first beacon line in `dns.log`:

```text
{"id.orig_h":"192.168.56.109","id.resp_h":"192.168.56.10","query":"atomicredteam.400548.northstar-c2.test","qtype_name":"TXT","rcode_name":"SERVFAIL","RD":true,"rejected":true}
```

So the defender has the client's address and the process on the endpoint, and the client's address and timing on the wire. The attacker has neither: only the resolver's address.

### Check your understanding

1. [Data staging and exfiltration](C-05_data-staging-and-exfiltration.md) (Lesson C.5)'s egress policy only lets the laptop reach the domain controller. Why didn't it stop this beacon?
2. Every query Kali received came from `192.168.56.10`. What does that mean for the attacker, and for a defender who only had the resolver's forwarding logs?
3. The test was told 30 seconds with 20% jitter, yet the mean gap was 33.9 seconds and the CV 0.09. Explain both numbers.

## Detecting a steady beacon and refusing its domain at the resolver

### The problem

The SOC needs a rule that finds this pattern in a day of DNS without flagging every browser, and the DNS team needs to cut the channel at the one place every query passes through, without taking DNS away from the laptop. ATT&CK's mitigations for T1071.004 point at both halves: filter DNS requests to unknown, untrusted or known bad domains, resolve DNS through on-premises or proxy servers, and use network signatures to identify traffic for known malware.

### A detection on steady new names

Two things set this beacon apart in `dns.log`. It asks for many different names under one parent domain, because each check-in carries a fresh random label. And the new names arrive at a steady pace. A coefficient of variation is easy to compute but fragile: one long pause, such as the restart between the run's two attempts, makes it jump. A sturdier measure of **gap regularity** is the share of gaps that fall within 25% of the median gap: a few odd gaps barely move the median. The detector groups Zeek's `dns.log` by client and parent domain (the last two labels of the name), keeps the first time each name was seen, and flags any pair with at least 8 names whose gaps are at least 60% regular:

**Linux**

```bash
# Write beacon.py: per client and parent domain, count new names and measure how steady their pace is
cat > beacon.py <<'EOF2'
import json, statistics, sys
from collections import defaultdict
# Per client and parent domain: distinct names asked, the median gap between new names,
# and the share of gaps within 25% of that median. Many names at a steady pace is a beacon.
MIN_NAMES, MIN_STEADY = 8, 0.6
first_seen = defaultdict(dict)
for line in open(sys.argv[1]):
    q = json.loads(line)
    if 'query' not in q:
        continue
    parent = '.'.join(q['query'].rstrip('.').split('.')[-2:])
    first_seen[(q['id.orig_h'], parent)].setdefault(q['query'], q['ts'])
for (client, parent), names in sorted(first_seen.items(), key=lambda kv: -len(kv[1])):
    t = sorted(names.values())
    gaps = [b - a for a, b in zip(t, t[1:])]
    if len(names) < MIN_NAMES or not gaps:
        continue
    med = statistics.median(gaps)
    steady = sum(abs(g - med) <= 0.25 * med for g in gaps) / len(gaps)
    flag = 'BEACON' if steady >= MIN_STEADY else 'irregular'
    print(f'{flag:9} {client} {parent} names={len(names)} median_gap={med:.1f}s steady={steady:.2f}')
EOF2
# Run it on the whole session's dns.log
python3 beacon.py dns.log
```

```text
BEACON    192.168.56.109 northstar-c2.test names=23 median_gap=33.6s steady=0.77
irregular 192.168.56.109 microsoft.com names=10 median_gap=59.2s steady=0.11
irregular 192.168.56.109 lab.test names=9 median_gap=24.1s steady=0.00
```

Out of 2,381 lines, one beacon: 23 names (both attempts and the blocked one below), a median gap of 33.6 seconds, and 77% of gaps within a quarter of it. The gaps that miss are the restart, the pause while the policy below went in, and one manual query two seconds after another. Windows' own lookups under `microsoft.com` asked for 10 names too, but at an irregular pace. Pairs with fewer than 8 names, which was every other domain in the session, aren't scored at all. `setdefault` keeps only the first time a name was seen, so the repeated copies of a query don't count twice. Using the last two labels as the parent works for `.test` and `.com`; a real version would use a list of public suffixes, so that names under, say, `.co.uk` group correctly.

### The control: refusing the domain at the resolver

Windows DNS Server can apply policies to incoming queries. Microsoft's `Add-DnsServerQueryResolutionPolicy` creates a **query resolution policy**: criteria such as `-FQDN 'EQ,*.contoso.com'` and an action. Server-level policies apply to every query reaching the server and can only deny or ignore. The reference page contradicts itself about `DENY`: the parameter description says "Respond with SERV_FAIL", and the description section says the server returns `REFUSED`. `IGNORE` drops the query without answering. The lab settles which answer `DENY` gives on Windows Server 2025. On DC01, as an administrator:

**Windows PowerShell**

```powershell
# Refuse every query for a name under northstar-c2.test, for all clients, and clear cached answers
Add-DnsServerQueryResolutionPolicy -Name 'BlockNorthstarC2' -Action DENY -FQDN 'EQ,*.northstar-c2.test' -PassThru | Format-List Name,Action,Level,ProcessingOrder,IsEnabled; Clear-DnsServerCache -Force
```

```text
Name            : BlockNorthstarC2
Action          : Deny
Level           : Server
ProcessingOrder : 1
IsEnabled       : True
```

On a real network this would be the threat-intelligence feed or the SOC's blocklist feeding the resolvers, not a policy typed by hand. The workstation is untouched.

### Worked example: the beacon again, and what is still visible

As `jlee`, run one direct lookup and then a 2-minute beacon:

**Windows PowerShell**

```powershell
# Ask once by hand, then run the beacon for 2 minutes with the policy in place
Resolve-DnsName -Type TXT ("atomicredteam.{0}.northstar-c2.test" -f (Get-Random -Maximum 999999)) -QuickTimeout; Invoke-AtomicTest T1071.004 -TestNumbers 2 -InputArgs @{domain='northstar-c2.test'; subdomain='atomicredteam'; runtime=2; c2_interval=30; c2_jitter=20} -TimeoutSeconds 480
```

```text
Resolve-DnsName : atomicredteam.677851.northstar-c2.test : DNS operation refused
    + FullyQualifiedErrorId : RCODE_REFUSED,Microsoft.DnsClient.Commands.ResolveDnsName
Resolve-DnsName : atomicredteam.950114.northstar-c2.test : DNS operation refused
Resolve-DnsName : atomicredteam.307903.northstar-c2.test : DNS operation refused
```

On this server, `DENY` answers `REFUSED`. Kali's listener heard nothing after the policy: its last beacon line stayed at 21:30:50, and the only later lines were its own unrelated lookups through its NAT adapter. The channel is cut where every query passes, and nothing on the laptop had to change. The lab has one DNS server. A DNS policy works only on the server where you create it: it isn't copied with the zone. With several DNS servers or domain controllers, create it on each one, or the laptop gets its answer from the next server.

The laptop didn't stop asking, though. Sysmon Event 22 over the next 5 minutes held 7 queries for the domain, all from `powershell.exe`, all with status 9005, which Microsoft's list names `DNS_ERROR_RCODE_REFUSED`. Zeek logged them as 7 `REFUSED` answers from `192.168.56.10` to `192.168.56.109`, with `rejected` set to `true`. The beacon detector above was run after the policy and still flagged the client, because a refused query is still a new name at a steady pace. That is the point of blocking at the resolver instead of quietly dropping: the infected machine keeps knocking, and the knocking names it.

The picture shows the path each query took and what each end of it could see, before and after the policy.

![The path of the DNS beacon in the lab run of November 26, 2026, and what each end could see. On the left the infected workstation, 192.168.56.109, where powershell.exe run by jlee asks for a new random name under northstar-c2.test about every 34 seconds. It sends every query to its resolver, the domain controller DC01 at 192.168.56.10, which is the only server the egress policy lets it reach. Before the control, DC01's conditional forwarder passes each query on to the attacker's name server, a Kali VM at 192.168.56.20, which sees twelve TXT queries and only ever sees the resolver's address, never the workstation's. The defender has two records the attacker does not: Sysmon Event ID 22 on the workstation, with the name, the process and status 9002, and Zeek's dns.log from the wire between workstation and resolver, with the client address and the timing. After the query resolution policy on DC01, the resolver answers REFUSED and forwards nothing, so the attacker hears nothing, while the workstation keeps asking: seven more queries with status 9005, still visible in Event ID 22 and in dns.log](assets/c-06-beacon-path.svg)

What the detector misses is just as clear from its own code. A beacon that reuses one name every time is a single name and is never scored (a time-sync client asking for the same server every five minutes looks exactly like that, and is harmless). A beacon that checks in hourly needs about 7 hours to reach 8 names. Jitter wide enough to push most gaps beyond 25% of the median drops the steady share under 0.6. And the resolver policy only works on names someone has already listed as bad; a new domain passes until it is. The detection and the policy need each other.

The cleanup removed the policy and the forwarder (`Remove-DnsServerQueryResolutionPolicy`, `Remove-DnsServerZone`; both counts read back as 0), DC01 was shut down from its own console, and all three VMs were restored to their snapshots.

### Check your understanding

4. Why does the detector measure the share of gaps near the median instead of the coefficient of variation the endpoint check used?
5. After the policy, Kali heard nothing. Why is answering `REFUSED` more useful to the SOC than the attacker simply never getting the query?
6. Name two beacons this detector would miss, and say why for each.

## Common mistakes

**Blocking by IP address at the firewall.** A DNS beacon never connects to the attacker's address; it talks only to your resolver. Block the domain where names are resolved.

**Looking for the infected host in the attacker's logs or the forwarder's.** Every query reached Kali from the domain controller's address. The client is in the resolver's own records, the endpoint's Event 22 and the capture next to the client.

**Scoring every domain.** In the run's capture, every parent domain but three had fewer than 8 names. Require a minimum count before measuring regularity, or a domain with three lookups can look perfectly steady.

**Trusting the documentation on one detail.** Microsoft's page gives two answers for what `DENY` returns. Test it on your server and record what you saw.

**Letting a test time out unnoticed.** Invoke-AtomicTest stopped the first beacon at about two minutes. When a test runs longer than its default timeout, set `-TimeoutSeconds` and check the start and end times.

## Try it

This exercise takes about 40 minutes. Parts 1 and 2 run as your ordinary user in WSL with Python 3, `jq` (from [Malware types](../12_Threats_attacks_and_threat_modeling/12-05_malware-types.md) (Lesson 12.5)) and `awk` in `~/mClab/beacon`, on records copied from this lesson's run plus a few made-up ones. Part 3 is optional and needs the lab domain and a Linux VM.

**Part 1: Score a beacon among ordinary lookups**

Purpose: run the lesson's detector on a small `dns.log` and see what it scores and what it skips.

Do: make the folder with the block's first command, save `beacon.py` from the lesson there, change its first setting line to `MIN_NAMES, MIN_STEADY = 4, 0.6` so a small file is enough, and write twelve of the run's `dns.log` lines (trimmed, marked `run`) and ten made-up ones (marked `sample`):

**Linux**

```bash
# Make the folder and move into it (beacon.py goes here too)
mkdir -p ~/mClab/beacon && cd ~/mClab/beacon
# Write 22 DNS lines: twelve from the lab run, ten made-up samples
cat > dns.jsonl <<'EOF2'
{"src":"run","ts":2122.7,"id.orig_h":"192.168.56.109","query":"atomicredteam.486214.northstar-c2.test","rcode_name":"SERVFAIL"}
{"src":"run","ts":2154.5,"id.orig_h":"192.168.56.109","query":"atomicredteam.785555.northstar-c2.test","rcode_name":"SERVFAIL"}
{"src":"run","ts":2191.1,"id.orig_h":"192.168.56.109","query":"atomicredteam.301820.northstar-c2.test","rcode_name":"SERVFAIL"}
{"src":"run","ts":2229.3,"id.orig_h":"192.168.56.109","query":"atomicredteam.442412.northstar-c2.test","rcode_name":"SERVFAIL"}
{"src":"run","ts":2264.5,"id.orig_h":"192.168.56.109","query":"atomicredteam.50661.northstar-c2.test","rcode_name":"SERVFAIL"}
{"src":"run","ts":2301.1,"id.orig_h":"192.168.56.109","query":"atomicredteam.721984.northstar-c2.test","rcode_name":"SERVFAIL"}
{"src":"run","ts":2331.2,"id.orig_h":"192.168.56.109","query":"atomicredteam.630417.northstar-c2.test","rcode_name":"SERVFAIL"}
{"src":"run","ts":2369.1,"id.orig_h":"192.168.56.109","query":"atomicredteam.95496.northstar-c2.test","rcode_name":"SERVFAIL"}
{"src":"run","ts":2397.2,"id.orig_h":"192.168.56.109","query":"atomicredteam.797711.northstar-c2.test","rcode_name":"SERVFAIL"}
{"src":"run","ts":2430.3,"id.orig_h":"192.168.56.109","query":"atomicredteam.338577.northstar-c2.test","rcode_name":"SERVFAIL"}
{"src":"run","ts":2462.9,"id.orig_h":"192.168.56.109","query":"atomicredteam.973838.northstar-c2.test","rcode_name":"SERVFAIL"}
{"src":"run","ts":2494.6,"id.orig_h":"192.168.56.109","query":"atomicredteam.909324.northstar-c2.test","rcode_name":"SERVFAIL"}
{"src":"sample","ts":2100.0,"id.orig_h":"192.168.56.120","query":"a1.cdn.example.net","rcode_name":"NOERROR"}
{"src":"sample","ts":2101.2,"id.orig_h":"192.168.56.120","query":"a2.cdn.example.net","rcode_name":"NOERROR"}
{"src":"sample","ts":2101.9,"id.orig_h":"192.168.56.120","query":"a3.cdn.example.net","rcode_name":"NOERROR"}
{"src":"sample","ts":2160.4,"id.orig_h":"192.168.56.120","query":"img.cdn.example.net","rcode_name":"NOERROR"}
{"src":"sample","ts":2290.0,"id.orig_h":"192.168.56.120","query":"v1.cdn.example.net","rcode_name":"NOERROR"}
{"src":"sample","ts":2291.5,"id.orig_h":"192.168.56.120","query":"v2.cdn.example.net","rcode_name":"NOERROR"}
{"src":"sample","ts":2440.8,"id.orig_h":"192.168.56.120","query":"v3.cdn.example.net","rcode_name":"NOERROR"}
{"src":"sample","ts":2441.0,"id.orig_h":"192.168.56.120","query":"fonts.cdn.example.net","rcode_name":"NOERROR"}
{"src":"sample","ts":2100.0,"id.orig_h":"192.168.56.131","query":"time.example.org","rcode_name":"NOERROR"}
{"src":"sample","ts":2400.0,"id.orig_h":"192.168.56.131","query":"time.example.org","rcode_name":"NOERROR"}
EOF2
# Score every client and parent domain
python3 beacon.py dns.jsonl
```

```text
BEACON    192.168.56.109 northstar-c2.test names=12 median_gap=33.1s steady=1.00
irregular 192.168.56.120 example.net names=8 median_gap=1.5s steady=0.29
```

Expected: the two lines above. The `ts` values are seconds from the start of the capture, as Zeek wrote them for this run. Why is every gap of the lab beacon within 25% of the median here, when the lesson's whole-session run found 77%? And why is `time.example.org` missing from the output altogether?

If it differs: `KeyError: 'query'` means a line lost its `query` field while pasting; if `example.net` shows as `BEACON`, check that you kept the made-up times as written.

**Part 2: What the attacker sees and what you see**

Purpose: compare the two ends of the same beacon by source address.

Do: write four lines of the listener's output on Kali, copied from the run, then count the same domain's queries in Part 1's file:

**Linux**

```bash
# Move into the lab folder
cd ~/mClab/beacon
# Write four lines the attacker's listener printed during the run
cat > heard.txt <<'EOF2'
21:24:38.141211 eth1  In  IP 192.168.56.10.59194 > 192.168.56.20.53: 17451+ [1au] TXT? atomicredteam.486214.northstar-c2.test. (67)
21:25:09.955193 eth1  In  IP 192.168.56.10.59584 > 192.168.56.20.53: 9720+ TXT? atomicredteam.785555.northstar-c2.test. (56)
21:25:46.597489 eth1  In  IP 192.168.56.10.58793 > 192.168.56.20.53: 13922+ TXT? atomicredteam.301820.northstar-c2.test. (56)
21:26:24.805424 eth1  In  IP 192.168.56.10.59974 > 192.168.56.20.53: 29332+ TXT? atomicredteam.442412.northstar-c2.test. (56)
EOF2
# Attacker's side: count the beacon's queries by the address they came from (the fifth field, without its port)
awk '/northstar-c2/ { split($5, a, "."); print a[1] "." a[2] "." a[3] "." a[4] }' heard.txt | sort | uniq -c
# Defender's side: count the same domain's queries by client in Part 1's file
jq -r 'select(.query | endswith("northstar-c2.test")) | .["id.orig_h"]' dns.jsonl | sort | uniq -c
```

```text
      4 192.168.56.10
     12 192.168.56.109
```

`split($5, a, ".")` cuts `192.168.56.10.59194` at the dots, and the first four pieces are the address without the port. Expected: the two lines above. Which address is the infected laptop, and which machine's logs would you need if all you had was the attacker's side?

If it differs: if `awk` prints nothing, the `tcpdump` lines may have lost their spacing; `$5` must be the field that ends in the source port.

**Part 3: Run the pair yourself (optional, lab domain and a Linux VM)**

Purpose: reproduce the beacon, both views, the detection and the resolver block on your own lab.

Do: take powered-off snapshots of the domain controller, the Windows VM and a Linux VM on the host-only network, and start a capture of the Windows VM's host-only adapter. Start the domain controller last; its hour starts then. On the Linux VM, listen with `sudo tcpdump -n -l -i any udp port 53`. On the domain controller, add a conditional forwarder for a `.test` domain pointing at the Linux VM. As an ordinary user on Windows, run T1071.004 test 2 for 6 minutes with `-TimeoutSeconds` set above that. As an administrator, read Event 22 and measure the gaps. Add the `DENY` policy, run the test for 2 more minutes, and read Event 22 again. Remove the policy and the forwarder, shut the domain controller down from its console, run Zeek on the capture in WSL and `beacon.py` on its `dns.log`, and restore all three snapshots.

Expected: the listener hears every query from the domain controller's address; Event 22 shows `powershell.exe` with status 9002, then 9005 after the policy; one `BEACON` line.

If it differs: if the listener hears nothing before the policy, check `Get-DnsServerZone` on the domain controller for the forwarder and that the Linux VM's own firewall allows UDP 53.

## Summary

- A DNS beacon from an ordinary user's PowerShell asked for a new random name under one domain about every 34 seconds; the domain controller forwarded every query to the stand-in attacker's name server.
- Egress rules that only let the laptop reach the domain controller didn't stop it, and the attacker saw only the resolver's address, never the laptop's.
- Sysmon Event 22 tied every query to `powershell.exe`; its gaps had a coefficient of variation of 0.09.
- Zeek's `dns.log` gave the client and the timing on the wire; a detector that scores many new names under one parent at a steady pace flagged one beacon in 2,381 lines.
- A query resolution policy with `DENY` on the domain controller made every query fail with `REFUSED` on Windows Server 2025, and the attacker's server heard nothing more.
- The laptop kept asking, and Event 22, `dns.log` and the detector all still showed it: blocking at the resolver cuts the channel and keeps the infected host visible.

### Key terms

- **Conditional forwarder:** A Windows DNS Server setting that sends every query for one domain to named servers; created with `Add-DnsServerConditionalForwarderZone`.
- **Event ID 22:** The Sysmon event DNSEvent, written when a process makes a DNS query, whether it succeeds or fails, with the process image and a status code.
- **Gap regularity:** How steady the time between check-ins is; this lesson measures it as the share of gaps within 25% of the median gap.
- **Query resolution policy:** A Windows DNS Server rule that matches queries, for example by name with `-FQDN 'EQ,*.example.test'`, and allows, denies or ignores them.

## Check your answers

1. **Because the beacon never connects to the attacker; it only asks the domain controller, which the policy allows.** The domain controller forwards the question for it.
2. **The attacker can't tell which machine is infected; only the resolver knows.** A defender with only the forwarding side sees the same thing; the client is in the resolver's own records, Event 22 on the endpoint, or a capture near the client.
3. **Each loop also waits for the failed lookup before sleeping, which adds a few seconds to every gap; and the jitter is a random percentage between minus and plus 20, which averages out near zero.** The gaps stayed between 28.1 and 37.6 seconds, so their standard deviation was small next to their mean.
4. **One unusual gap, such as a restart, inflates the standard deviation and with it the CV.** The median and the share near it barely move, so the measure keeps working across pauses.
5. **The infected machine keeps asking and every refused query is logged, so the SOC can still find and clean it.** If the query never reached the attacker but nothing recorded it either, the laptop would stay infected and unseen.
6. **Any two of: a beacon that reuses the same name (one name is never scored); a slow beacon (8 names take 8 check-ins, for example about 7 hours at one an hour); wide jitter (most gaps fall outside 25% of the median); a domain not on the resolver's list (the policy only blocks names someone listed).**

**Try it answers.**

1. Part 1: two lines. Here every gap is from the 6-minute run alone, so all fall within 25% of the median; the whole session also held the restart, the pause while the policy went in, and a manual query 2 seconds after another, which are the gaps that missed. `time.example.org` is one name asked twice, so it has fewer than `MIN_NAMES` distinct names and is never scored, even though it is perfectly regular.
2. Part 2: `192.168.56.10` is the domain controller, the only address the attacker sees; `192.168.56.109` is the laptop. With only the attacker's side you would need the resolver's records (or Event 22 on every endpoint) to find which client asked.
3. Part 3: the shape should match. Your names, times and addresses will differ.

## Sources and further reading

Sources and facts checked as of November 27, 2026. The lab run was on November 26, 2026 on the course's lab domain (DC01: Windows Server 2025 Standard Evaluation; the Windows 11 VM joined to it, Sysmon v15.22 with the published configuration) and a Kali Linux VM as the stand-in name server; every output above is copied from its screenshots or from Zeek 8.0.11 run on its capture.

- MITRE ATT&CK, [Application Layer Protocol: DNS, T1071.004](https://attack.mitre.org/techniques/T1071/004/) (Enterprise ATT&CK v20.1 data, version 1.4 of the technique): the description and the mitigations (Filter Network Traffic, Network Intrusion Prevention).
- Red Canary, [Atomic Red Team T1071.004](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1071.004/T1071.004.yaml) and its script [T1071-dns-beacon.ps1](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1071.004/src/T1071-dns-beacon.ps1) (checked November 26, 2026): test 2 "DNS Regular Beaconing", its input arguments, and the loop with `Resolve-DnsName -QuickTimeout` and jitter.
- Red Canary, [Invoke-AtomicTest.ps1](https://github.com/redcanaryco/invoke-atomicredteam/blob/master/Public/Invoke-AtomicTest.ps1) (read November 27, 2026): `$TimeoutSeconds = 120` is the parameter's default.
- Microsoft Learn, [Add-DnsServerQueryResolutionPolicy](https://learn.microsoft.com/en-us/powershell/module/dnsserver/add-dnsserverqueryresolutionpolicy): actions, `-FQDN` criteria, server-level policies, and the two descriptions of `DENY`.
- Microsoft Learn, [Add-DnsServerConditionalForwarderZone](https://learn.microsoft.com/en-us/powershell/module/dnsserver/add-dnsserverconditionalforwarderzone).
- Microsoft Learn, [Use DNS Policy for Geo-Location Based Traffic Management with Primary-Secondary Deployments](https://learn.microsoft.com/en-us/windows-server/networking/dns/deploy/primary-secondary-geo-location) (source text read January 2, 2027): extra steps copy the policies to the other servers, one `Add-DnsServerQueryResolutionPolicy` per server.
- Microsoft Learn, [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) (v15.22 in the lab; v15.31 came out December 15, 2026): Event ID 22, DNSEvent.
- Microsoft Learn, [System Error Codes (9000-11999)](https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--9000-11999-): 9002 `DNS_ERROR_RCODE_SERVER_FAILURE` and 9005 `DNS_ERROR_RCODE_REFUSED`.
- IETF, [RFC 6761, Special-Use Domain Names](https://www.rfc-editor.org/rfc/rfc6761.html), section 6.2: names under `.test`.
- Zeek Project, [DNS::Info fields](https://docs.zeek.org/en/current/scripts/base/protocols/dns/main.zeek.html) (version 9.0.1 documentation; the lab ran Zeek 8.0.11): `query`, `qtype_name`, `rcode_name`, `rejected`.

---

Previous: [Data staging and exfiltration](C-05_data-staging-and-exfiltration.md) (Lesson C.5)

[Elective C overview](00_Module_overview.md)

Next: [Lateral movement with remote services](C-07_lateral-movement-with-remote-services.md) (Lesson C.7)

# Lab attack reference

This page collects the offensive tools and commands the course runs in its labs, and puts each one next to what it leaves behind and the lesson that shows a defender how to see it. It is a reference for the lab, ordered by tool, not a plan of attack: every command below is copied word for word from a lesson, with the comment line the lesson puts above it, and each block names the lesson that teaches it. It adds no new command, quiz or Mission. Its defensive twin is the [Blue team field reference](07_Blue_Team_Field_Reference.md).

**Before anything on this page.** Every command here was run against the course's own lab: local test servers, throwaway network namespaces, the lab VMs on their isolated networks, and made-up data. Running any of them against a system you don't own, or don't have written permission to test, is not a lab exercise. [Lesson 22.1](../Lessons/22_Authorized_security_testing/22-01_rules-of-engagement.md) covers written authorization, rules of engagement, safety and evidence, and applies to every row below. Lab passwords never appear on this page. Some lessons' commands are left out on purpose and only named in a table, where a single line would do the harm on its own; open the lesson for those.

## Reconnaissance and enumeration: nmap

**What it leaves behind.** Every probe is traffic the target can log: connection attempts across many ports in a short time, and for service detection, extra requests that read banners. [Lesson 22.2](../Lessons/22_Authorized_security_testing/22-02_recon.md) keeps the raw results next to any summary and treats service detection as traffic that needs approval. On the defender's side, [Lesson 4.4](../Lessons/04_How_data_moves/04-04_tcp-udp.md) explains the TCP handshakes a scan is made of.

```bash
# Host discovery only, no port scan (-sn), no reverse DNS (-n), one TCP probe to 22202 (-PS22202), with reasons and every packet listed (--reason --packet-trace), saved to discovery.raw
nmap -sn -n -PS22202 --reason --packet-trace 127.0.0.1 > discovery.raw
```

Taught in [Lesson 22.2: Reconnaissance and enumeration](../Lessons/22_Authorized_security_testing/22-02_recon.md), section "Nmap: host discovery, port and service scans".

```bash
# TCP connect scan (-sT) of exactly the three ports, skipping discovery (-Pn) and DNS (-n), XML to connect.xml and normal output to connect.raw
nmap -sT -Pn -n -p 22200,22201,22202 127.0.0.1 -oX connect.xml > connect.raw
```

Taught in [Lesson 22.2: Reconnaissance and enumeration](../Lessons/22_Authorized_security_testing/22-02_recon.md), section "Nmap: host discovery, port and service scans".

```bash
# The same scan plus service detection (-sV) at light intensity (--version-light), XML to version.xml
nmap -sT -sV --version-light -Pn -n -p 22200,22201,22202 127.0.0.1 -oX version.xml > version.raw
```

Taught in [Lesson 22.2: Reconnaissance and enumeration](../Lessons/22_Authorized_security_testing/22-02_recon.md), section "Nmap: host discovery, port and service scans".

## Web testing: curl, ffuf and sqlmap

### curl: one request you control

**What it leaves behind.** One request per run, in the web server's access log, with curl's own user agent unless you change it.

```bash
# Fetch the body on 22200 (-f fail on HTTP errors, -sS quiet but show errors, 3 second limit)
curl --noproxy '*' -fsS --max-time 3 http://127.0.0.1:22200/
```

Taught in [Lesson 22.2: Reconnaissance and enumeration](../Lessons/22_Authorized_security_testing/22-02_recon.md), section "Reconnaissance and enumeration".

```bash
# Ask for an action that doesn't exist, saving the body to action-denied.txt (-o) and printing the status code (-w)
curl --noproxy '*' -sS --max-time 3 -o action-denied.txt -w 'HTTP %{http_code}\n' 'http://127.0.0.1:22400/?action=unknown'
```

Taught in [Lesson 22.4: Exploitation fundamentals](../Lessons/22_Authorized_security_testing/22-04_exploitation.md), section "Try it".

```bash
# Ask for tgray's record 9 with dana's cookie; -w prints the HTTP status after the body
curl --noproxy '*' -s -m 3 -w ' HTTP %{http_code}\n' -H 'Cookie: session=sess-FAKE-dana-0001' http://127.0.0.1:21302/api/records/9
```

Taught in [Lesson 21.3: Broken access control](../Lessons/21_Web_and_API_security/21-03_broken-access-control.md), section "Try it".

### ffuf: content discovery

**What it leaves behind.** A burst of requests for names the site never linked, mostly answered "not found". [Lesson 21.19](../Lessons/21_Web_and_API_security/21-19_content-discovery-and-fuzzing.md) shows that the lab firewall's scanner rules matched only ffuf's default user agent, and that rate limits, real 404s and reading the logs did the real work.

```bash
# The same with a browser's user agent
ffuf -s -noninteractive -rate 50 -t 5 -u http://127.0.0.1:21190/FUZZ -w words.txt -H "$WWW" -H "User-Agent: Mozilla/5.0 (X11; Linux x86_64)" -mc all -o w2.json -of json > /dev/null; python3 -c "import json, collections; print('as a browser:', dict(collections.Counter(r['status'] for r in json.load(open('w2.json'))['results'])))"
```

Taught in [Lesson 21.19: Content discovery and fuzzing](../Lessons/21_Web_and_API_security/21-19_content-discovery-and-fuzzing.md), section "Proxy extensions and what the firewall sees".

### sqlmap: automated SQL injection testing

**What it leaves behind.** [Lesson 21.13](../Lessons/21_Web_and_API_security/21-13_sqlmap-and-nosql-injection.md): a default run is loud, with dozens to hundreds of requests, its own user agent and bursts of errors; the user agent is the one sign an attacker removes with a single option. sqlmap also writes its own output folder on the tester's machine, which the lesson removes at the end.

```bash
# Test the found catalog's owner parameter with the boolean, error and UNION techniques, saving the output in scan1.txt
$SQLMAP --flush-session --technique=BEU -u 'http://127.0.0.1:21021/api/datasets?owner=jlee' > scan1.txt 2>&1
```

Taught in [Lesson 21.13: sqlmap and NoSQL injection](../Lessons/21_Web_and_API_security/21-13_sqlmap-and-nosql-injection.md), section "Automated testing with sqlmap".

```bash
# Run the first test against the fixed catalog, saving the output in scan3.txt
$SQLMAP --flush-session --technique=BEU -u 'http://127.0.0.1:21022/api/datasets?owner=jlee' > scan3.txt 2>&1
```

Taught in [Lesson 21.13: sqlmap and NoSQL injection](../Lessons/21_Web_and_API_security/21-13_sqlmap-and-nosql-injection.md), section "Automated testing with sqlmap".

```bash
# Remove the output folder and the saved scan outputs
rm -r sqlmap-out scan*.txt
```

Taught in [Lesson 21.13: sqlmap and NoSQL injection](../Lessons/21_Web_and_API_security/21-13_sqlmap-and-nosql-injection.md), section "Try it".

## Password strength: John the Ripper and hashcat

**What it leaves behind.** Nothing on any target: both tools work offline on hash files the course made itself, so the only defense is the hash and the password. [Lesson 22.13](../Lessons/22_Authorized_security_testing/22-13_password-strength-on-your-own-hashes.md) proves a password screen by running the same attacks again.

```bash
# Try the same list against raw MD5 with hashcat (-m 0 raw MD5, -a 0 the list as it is), keeping what it finds in this folder
hashcat -m 0 -a 0 --potfile-path=hashcat.pot --quiet lab-raw-md5.hash /usr/share/john/password.lst
```

Taught in [Lesson 22.13: Password strength on your own hashes](../Lessons/22_Authorized_security_testing/22-13_password-strength-on-your-own-hashes.md), section "What a hash format decides".

```bash
# Show what John recovered from the md5crypt file: the password follows the account name
john --show lab-md5crypt.txt
```

Taught in [Lesson 22.13: Password strength on your own hashes](../Lessons/22_Authorized_security_testing/22-13_password-strength-on-your-own-hashes.md), section "What a hash format decides".

```bash
# Count the candidates John's default wordlist rules make from its list
john --wordlist=/usr/share/john/password.lst --rules --stdout 2>/dev/null | wc -l
```

Taught in [Lesson 22.13: Password strength on your own hashes](../Lessons/22_Authorized_security_testing/22-13_password-strength-on-your-own-hashes.md), section "What a wordlist and rules decide".

## Metasploit cheat sheet (what the course runs)

The course drives Metasploit with resource scripts, text files of console commands that `msfconsole` runs in order, so a run can be repeated exactly after the fix. Only the NSLAB-MS2 target on its internal network is ever attacked ([Metasploitable setup](Lab_Setup/63_metasploitable.md)).

```bash
# Start the console without its banner (-q) and run the script (-r)
msfconsole -q -r recon.rc
```

Taught in [Lesson 22.7: Metasploit in the lab](../Lessons/22_Authorized_security_testing/22-07_metasploit-in-the-lab.md), section "The console, workspaces and the database".

```bash
# Ask the module's check again; -x runs console commands given on the command line, separated by semicolons
msfconsole -q -x "use exploit/unix/misc/distcc_exec; set RHOSTS 10.66.6.100; check; exit"
```

Taught in [Lesson 22.7: Metasploit in the lab](../Lessons/22_Authorized_security_testing/22-07_metasploit-in-the-lab.md), section "The fix and the retest".

```bash
# Delete the nslab workspace with everything stored in it (hosts, services, loot and credential records), then list the workspaces left
msfconsole -q -x "workspace -d nslab; workspace; exit"
```

Taught in [Lesson 22.9: Detecting and removing Meterpreter](../Lessons/22_Authorized_security_testing/22-09_detecting-and-removing-meterpreter.md), section "Finding it on the target and removing it".

The console commands inside those scripts, as Lessons 22.7 and 22.8 use them:

| Console command | What it does | Lesson |
|---|---|---|
| `workspace -a nslab` | Adds a workspace, one engagement's compartment in the database | 22.7 |
| `db_nmap -sV -n -T4 10.66.6.100` | Runs nmap and stores hosts and services in the workspace | 22.7 |
| `hosts`, `services`, `vulns` | Read what the workspace holds | 22.7 |
| `setg RHOSTS 10.66.6.100` | Sets the target for every module in the session | 22.7 |
| `use`, `info`, `show options` | Pick a module and read it before running it | 22.7 |
| `check` | Asks whether the target looks vulnerable: Appears, Vulnerable, Safe or Unknown | 22.7 |
| `run` | Runs the module | 22.7 |
| `sessions -l`, `sessions -K` | List the open sessions; close them all | 22.7, 22.8 |
| `sessions -i 1 -c "id"` | Sends a shell command through session 1 | 22.7 |
| `sessions -i 1 -C "getuid"` | Sends a Meterpreter command through session 1 | 22.8 |
| `workspace -d nslab` | Deletes the workspace and everything recorded in it | 22.9 |

**What it leaves behind.** From the Summaries of the three lessons: the abused services logged almost nothing, while the process list, a new listening port and a capture showed everything (22.7); a Meterpreter payload's options predict its footprint, a command line, a web request, a file left on disk and a connection back, and closing a session removed none of its program files (22.8); and all four traces were found, with a rule built on what the payload has to do as the one a tester can't switch off (22.9). Removing a session means finding the process, recording and removing its files, closing the way in and changing every password whose hash was read ([Lesson 22.9](../Lessons/22_Authorized_security_testing/22-09_detecting-and-removing-meterpreter.md)).

## Atomic Red Team pairs (Elective C)

Each pair in Elective C runs one Atomic Red Team test on a lab Windows VM, reads what it left, then writes a detection and a control. The table is the short version; the blocks below are the tests whose single line is safe to show on its own.

| Lesson | Technique | What it leaves behind (from the lesson's own run) | Detection and control |
|---|---|---|---|
| C.1 | T1053.005 scheduled task | Sysmon 1 (schtasks command line), Sysmon 11 (the task file), Security 4698 only with Other Object Access Events auditing on | A 4698 rule with an allowlist; AppLocker for schtasks.exe |
| C.2 | T1490 inhibit recovery | Sysmon 1 command lines of the deletions, failed attempts too, with the integrity level | Lesson 12.9's rule; least privilege; backups off the machine |
| C.3 | T1003.001 and T1003.002 credential dumping | Sysmon 10 on LSASS only with an include rule; a `reg save` of the hives shows only as process creation | LSA protection; a rule on the read bit of the access mask |
| C.4 | T1558.003 Kerberoasting | 4769 on the domain controller for each ticket, with the encryption type | A count of distinct service accounts per requester, or any RC4 ticket; disable or reset every account whose ticket was taken, then remove unused SPNs and RC4 |
| C.5 | T1074.001 and T1030 staging and chunked exfiltration | Sysmon 1 and 3; Zeek http.log and conn.log, bytes out far above bytes back | Bytes per destination over a window; default-deny outbound |
| C.6 | T1071.004 DNS command and control | Sysmon 22 for every query; Zeek dns.log; many new names under one parent at a steady pace | A query resolution policy that denies the domain |
| C.7 | T1021.002 admin shares and WinRM | Type 3 logons with 4672 on the server, 4648 on the workstation, wsmprovhost.exe starting programs | Alert on elevated network logons from non-admin hosts; disable or reset the account that was used, then scope the firewall rules |

```powershell
# Run Atomic Red Team test 2 for T1053.005: create the task "spawn" with schtasks.exe
Invoke-AtomicTest T1053.005 -TestNumbers 2
# Show the task's name, next run, status, author, program and account
schtasks /query /tn spawn /v /fo list | Select-String 'TaskName:|Next Run Time:|Status:|Task To Run:|Run As User:|Author:'
```

Taught in [Lesson C.1: Persistence with scheduled tasks](../Lessons/C_Attack_and_defense_pairs/C-01_persistence-with-scheduled-tasks.md), section "Creating a scheduled task as an attacker and the trail it leaves".

```powershell
# Show the two tests, then check test 1's prerequisites
Invoke-AtomicTest T1490 -TestNumbers 1,4 -ShowDetailsBrief; Invoke-AtomicTest T1490 -TestNumbers 1 -CheckPrereqs
```

Taught in [Lesson C.2: Ransomware precursors: inhibiting recovery](../Lessons/C_Attack_and_defense_pairs/C-02_ransomware-precursors-inhibiting-recovery.md), section "Deleting shadow copies and recovery settings in a lab and the trail it leaves".

```powershell
# Run test 3: list every SPN in the domain with setspn
Invoke-AtomicTest T1558.003 -TestNumbers 3
```

Taught in [Lesson C.4: Kerberoasting end to end](../Lessons/C_Attack_and_defense_pairs/C-04_kerberoasting-end-to-end.md), section "Requesting service tickets as an attacker and the trail on the domain controller".

```powershell
# Show each cached ticket's service and encryption type
klist | Select-String 'Server:|KerbTicket Encryption Type'
```

Taught in [Lesson C.4: Kerberoasting end to end](../Lessons/C_Attack_and_defense_pairs/C-04_kerberoasting-end-to-end.md), section "Requesting service tickets as an attacker and the trail on the domain controller".

```powershell
# Try the server's C: drive share and a remote command as jlee, with no other credential
Get-ChildItem '\\NSLAB-SRV01\C$\Users\Public'; Invoke-Command -ComputerName NSLAB-SRV01 -ScriptBlock { whoami }
```

Taught in [Lesson C.7: Lateral movement with remote services](../Lessons/C_Attack_and_defense_pairs/C-07_lateral-movement-with-remote-services.md), section "Moving to a server with a stolen credential and the trail on both machines".

## Directory rights in Active Directory (Elective C)

Lessons C.11 to C.15 plant a weak permission on a lab domain object with `dsacls`, show what it would let a group do, and remove it. Only the reading and removing side is shown here; the lessons hold the lines that plant each weakness.

| Lesson | Weak right planted in the lab | What it would allow |
|---|---|---|
| C.11 | Reset Password on a Tier 0 account; write `member` on Domain Admins; GenericWrite inherited under the Domain Controllers OU | Taking over Tier 0 accounts and groups |
| C.12 | Replicating Directory Changes and Changes All; write DACL on the domain object | Reading the directory's secrets; granting any right later |
| C.13 | Enroll on a certificate template that lets the requester name the account | A certificate that signs in as another user |
| C.14 | Link GPOs on the Domain Controllers OU; write the reader list of a gMSA | Changing the policy Tier 0 runs; reading a managed password |
| C.15 | Write the resource-based delegation list of a server | Acting as other users on that server |

On a real domain, don't remove a replication right before you know who uses it. Entra Connect's sync account (its name starts with `MSOL_`) needs both rights, and without them password changes stop reaching the cloud. Ask the owner first. An account that keeps the right belongs to Tier 0, and so does its server.

```powershell
# Fix A: remove every entry SyncOps holds on the domain object (/R = revoke)
dsacls $dom /R 'NSLAB\SyncOps' | Select-Object -Last 1
```

Taught in [Lesson C.12: Replication rights and the krbtgt key](../Lessons/C_Attack_and_defense_pairs/C-12_replication-rights-and-the-krbtgt-key.md), section "Who may replicate the directory's secrets, and who may grant that right".

## Windows tokens and privileges

What an attacker checks first on a Windows machine is what the current token can do. The same commands tell a defender what a stolen session was worth.

```powershell
# List every group SID in your current access token, with its attributes
whoami /groups
```

Taught in [Lesson 7.2: Windows identity: users, SIDs and tokens](../Lessons/07_Windows/07-02_windows-identity.md), section "Access tokens".

```powershell
# List the privileges in your current token and whether each is Enabled or Disabled
whoami /priv
```

Taught in [Lesson 7.2: Windows identity: users, SIDs and tokens](../Lessons/07_Windows/07-02_windows-identity.md), section "Access tokens".

## macOS

The lab has no Mac, so the course reads the files a Mac uses instead of running macOS commands ([Lesson B.3](../Lessons/B_Specialist_environments/B-03_mobile-and-macos.md)). The points that matter to a tester and a defender: launchd starts the jobs described by property lists in /Library/LaunchAgents and each user's Library/LaunchAgents, with `ProgramArguments` naming what runs, `RunAtLoad` starting it when it is loaded and `KeepAlive` keeping it running (a job with neither needs another trigger, such as a schedule or a watched path); Gatekeeper, notarization, SIP and TCC each enforce something different, and none of them stops a signed, notarized program from setting up persistence in a user's own Library. That is a configuration review, and the lesson does it with a linter:

```bash
# Lint both launch agents and ColdView's Info.plist
python3 lint_mac.py mac/LaunchAgents/*.plist mac/ColdView.app/Contents/Info.plist
```

Taught in [Lesson B.3: Mobile, macOS and sector contexts](../Lessons/B_Specialist_environments/B-03_mobile-and-macos.md), section "Mobile and macOS contexts".

## Tradecraft concerns, as a defender reads them

Red team field manuals collect advice on staying unseen. The course turns each topic around into what a defender can see:

- **Artifacts.** Every tool on this page leaves something: a log line, a command line, a file, a connection. The "what it leaves behind" notes above come from the lessons' own runs, and the payload-trace rules in [Lesson 22.9](../Lessons/22_Authorized_security_testing/22-09_detecting-and-removing-meterpreter.md) are built on what a payload has to do, not on names an attacker can change.
- **Persistence.** A scheduled task, a service, a Run key, a WMI subscription, a launch agent: [Lesson 7.4](../Lessons/07_Windows/07-04_windows-services.md) lists the Windows places, C.1 detects one, and the [Blue team field reference](07_Blue_Team_Field_Reference.md) gathers the commands that read them.
- **Remote execution.** Remote services with a real credential look like administration; [Lesson C.7](../Lessons/C_Attack_and_defense_pairs/C-07_lateral-movement-with-remote-services.md) separates them by where the logon comes from.
- **Infrastructure.** Command and control has to reach out; [Lesson C.6](../Lessons/C_Attack_and_defense_pairs/C-06_command-and-control-beaconing-over-dns.md) finds a steady DNS beacon and cuts it at the resolver, and C.5 measures bytes out against bytes back.
- **Tokens.** A token's groups and privileges decide what a session can do ([Lesson 7.2](../Lessons/07_Windows/07-02_windows-identity.md)); C.4 and C.15 show how Kerberos tickets are requested and where they are cached.
- **End of day.** A tester leaves the lab as they found it: Lesson 22.8 found that closing a session removed none of its files, and 22.9 removes them, deletes the workspace and changes every password whose hash was read.

## Sources

Every command block and every "what it leaves behind" note comes from the lesson linked beside it, mostly from that lesson's own Summary; no web source was used for this page.

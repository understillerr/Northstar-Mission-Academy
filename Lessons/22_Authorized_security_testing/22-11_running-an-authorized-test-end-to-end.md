# Lesson 22.11: Running an authorized test end to end

Module 22: Authorized security testing · about 100 minutes · status: reviewed · facts checked 2026-12-06

## Why this matters

Four lessons ago Jordan Lee (`jlee`) had written permission to test one lab machine. Since then the lab has produced a great deal: two scope files, two captures, pages of console output, seven password hashes, a killed session and a baseline. What it has not produced is anything Naledi Dlamini, who owns the machine, can read. If she asked today "What did you do to my server, what did you find, and is it clean?", Jordan would have to answer from memory and from whatever is still on the screen.

That gap is the difference between running tools and running a test. NIST's guide to security testing, SP 800-115, describes a penetration test as four phases: planning, discovery, attack and reporting. The lessons from [Metasploit in the lab](22-07_metasploit-in-the-lab.md) (Lesson 22.7) to [Finding and removing Linux persistence](22-10_finding-and-removing-linux-persistence.md) (Lesson 22.10) were mostly the middle two. This lesson is the first and the last: the document that should exist before the first scan, the record kept while the work happens, and the report and cleanup record that close it. You run no attack here. Everything is built in your WSL2 terminal from what those lessons already produced, and along the way you will find out how much of that work left no record at all.

## Before you start

- Recall the written authorization, rules of engagement, stop conditions, and the rule against rewriting permission afterward, from [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1).
- Recall a finding's fields, the four status words (proposed, implemented, retested, closed) and the report outline from [Proving impact and reporting](22-05_pentest-reporting.md) (Lesson 22.5).
- Recall the two modules, the capture `msf-run.pcap`, and the fix and its retest from [Metasploit in the lab](22-07_metasploit-in-the-lab.md) (Lesson 22.7).
- Recall the Meterpreter sessions, the loot and the seven password hashes from [Meterpreter in the lab](22-08_meterpreter-in-the-lab.md) (Lesson 22.8).
- Recall the capture `mtr-run.pcap`, the session killed at the target and the loot deleted with the workspace from [Detecting and removing Meterpreter](22-09_detecting-and-removing-meterpreter.md) (Lesson 22.9).
- Recall the baseline, the comparison and the five results that proved a removal from [Finding and removing Linux persistence](22-10_finding-and-removing-linux-persistence.md) (Lesson 22.10).
- Recall reading a capture with `tcpdump -r` and a capture filter from [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6).
- Recall hash verification, working copies and what a matching hash does not prove from [Handling evidence you can defend](../17_Digital_forensics/17-01_evidence-handling.md) (Lesson 17.1).
- Recall a timeline that names the source of every row, and converting a written time to UTC, from [Correlating evidence](../17_Digital_forensics/17-07_evidence-correlation.md) (Lesson 17.7).

Everything in this lesson runs in your WSL2 Ubuntu 24.04 terminal as an ordinary user. Nothing needs sudo, the network or the lab VMs, and no attack tool is run. You need the two captures that earlier lessons rebuilt from text: `~/m22lab/msf/msf-run.pcap` from [Metasploit in the lab](22-07_metasploit-in-the-lab.md) (Lesson 22.7) and `~/m22lab/mtr/mtr-run.pcap` from [Detecting and removing Meterpreter](22-09_detecting-and-removing-meterpreter.md) (Lesson 22.9). If either is missing, run the block in that lesson that rebuilds it.

The course ran every block on December 6, 2026, in WSL2 Ubuntu 24.04 from a fresh home folder, with Python 3.12.3, tcpdump 4.99.4 and GNU coreutils 9.4. The lab facts the blocks work from are the course's real runs of December 5 and 6, 2026, as the lessons from [Metasploit in the lab](22-07_metasploit-in-the-lab.md) (Lesson 22.7) to [Finding and removing Linux persistence](22-10_finding-and-removing-linux-persistence.md) (Lesson 22.10) printed them. The people are fictional.

Run the blocks in order: each one after the first uses files the earlier ones wrote. Every block is safe to run twice.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Name SP 800-115's four phases and say which lesson's work belongs to each.
- Turn a scope file into rules of engagement under the template's headings, without widening what was allowed.
- Keep an activity log and a hashed evidence index, and merge them into one timeline in UTC.
- Write a finding and a report from that evidence, and say which cleanup duties have a record and which don't.

## The plan on paper

### The problem

Naledi wants the test repeated after the image is rebuilt, and this time by the book. Jordan looks at what authorized the first round: two scope files, eight and eleven lines long. They named the target, the modules, when to stop and how to end. They were written before anything ran, which is the part that matters most. What would a full plan have had that they didn't?

### Four phases

SP 800-115, published in September 2008, describes penetration testing in four phases.

| Phase | What the guide says happens | Where this module did it |
| --- | --- | --- |
| Planning | Rules are identified, management approval is finalized and documented, and goals are set. No testing happens. | [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1), and the `scope.txt` at the top of [Metasploit in the lab](22-07_metasploit-in-the-lab.md) (Lesson 22.7) and [Meterpreter in the lab](22-08_meterpreter-in-the-lab.md) (Lesson 22.8) |
| Discovery | Information gathering and scanning, then comparing what was found with known vulnerabilities. | [Reconnaissance and enumeration](22-02_recon.md) (Lesson 22.2), and `recon.rc` in [Metasploit in the lab](22-07_metasploit-in-the-lab.md) (Lesson 22.7) |
| Attack | Verifying the possible vulnerabilities by trying to exploit them. | The module runs in [Metasploit in the lab](22-07_metasploit-in-the-lab.md) (Lesson 22.7) and [Meterpreter in the lab](22-08_meterpreter-in-the-lab.md) (Lesson 22.8) |
| Reporting | Logs are kept during the test, and a report at the end describes the vulnerabilities, rates the risk and guides the fix. | [Proving impact and reporting](22-05_pentest-reporting.md) (Lesson 22.5), and this lesson |

Two things in that table are easy to miss. The first phase contains no testing at all. And the last is not something done afterward: the guide says reporting occurs at the same time as the other three, in the form of a log. The defender's work in [Detecting and removing Meterpreter](22-09_detecting-and-removing-meterpreter.md) (Lesson 22.9) and [Finding and removing Linux persistence](22-10_finding-and-removing-linux-persistence.md) (Lesson 22.10) is not a phase of the test, but it produced the evidence for one thing a plan promises: that the machine is left clean.

![SP 800-115's four phases, planning, discovery, attack and reporting, with reporting also running as a log kept during the other three; the defender's work in the two lessons before this one is evidence that the machine was left clean.](assets/22-11-four-phases.svg)

### What the plan has to say

The guide calls the main document an **assessment plan**: the written answer to who is testing what, how, when and within what limits. It lists what the plan should address:

- which systems and networks are authorized, with a list of exclusions
- who is authorized to test
- the type and level of testing, and the activities that are forbidden
- logistics: hours, a call plan, the location, and the equipment and tools
- the addresses of the testing machines
- data handling: storage during and after the test, transmission and removal
- incident handling: who to contact, and when testing stops

Rules of engagement, the term from [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1), hold the same information, the guide says, and they also authorize activities that policy would normally forbid. Its Appendix B is a template with seven headings: introduction, logistics, communication strategy, target system or network, testing execution, reporting and a signature page.

One rule from [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1) governs this whole section: you can't write permission afterward. The scope files of [Metasploit in the lab](22-07_metasploit-in-the-lab.md) (Lesson 22.7) and [Meterpreter in the lab](22-08_meterpreter-in-the-lab.md) (Lesson 22.8) were the authorization for what was done. They stay exactly as they are, as evidence. The document you write now is for the next round. It may be tighter than they were. It may not be looser, and it permits nothing until someone signs it.

### Worked example: from two scope files to rules of engagement

The block writes the two scope files again, word for word, into an evidence folder. Then it writes rules of engagement for the next test under the template's headings and runs three checks.

**Linux**

```bash
# Make this lesson's folder in WSL2 Ubuntu, with a folder for evidence, and work in it
mkdir -p ~/m22lab/e2e/evidence && cd ~/m22lab/e2e
# Write the scope file from Lesson 22.7 again, word for word
cat > evidence/scope-22-7.txt <<'EOF'
Lab: Northstar Lesson 22.7, Metasploit in the lab
Network: VirtualBox internal network nslab-target only
Target: NSLAB-MS2 (Metasploitable 2), the one address the host scan below finds
Allowed: an nmap service scan, and the Metasploit modules scanner/ftp/ftp_version,
  scanner/ftp/ftp_anonymous, scanner/smb/smb_version, exploit/unix/ftp/vsftpd_234_backdoor
  and exploit/unix/misc/distcc_exec
Stop if: Kali has a default route, or an address outside 10.66.6.0/24 answers
End: power the target off and restore its clean snapshot
EOF
# Write the scope file from Lesson 22.8 again, word for word
cat > evidence/scope-22-8.txt <<'EOF'
Lab: Northstar Lesson 22.8, Meterpreter in the lab
Network: VirtualBox internal network nslab-target only
Target: NSLAB-MS2 (Metasploitable 2) at 10.66.6.100
Allowed: exploit/unix/ftp/vsftpd_234_backdoor with its default payload,
  cmd/linux/http/x86/meterpreter_reverse_tcp; Meterpreter commands that read;
  the post modules post/linux/gather/checkvm, enum_system and hashdump
Not allowed: uploads, persistence, changing the target's own files, and any
  use of the password hashes outside this lab
Stop if: Kali has a default route, or an address outside 10.66.6.0/24 answers
End: close every session, remove the payload files, power the target off and
  restore its clean snapshot
EOF
# Write roe.txt: rules of engagement for the next test, under the headings of NIST's template
cat > roe.txt <<'EOF'
RULES OF ENGAGEMENT for the next test of NSLAB-MS2 (the people are FICTIONAL)
Draft 1. It allows nothing that the scope files of Lessons 22.7 and 22.8 did not allow.
1. Introduction
1.1 Purpose: show the owner what a tester on nslab-target can do to NSLAB-MS2, what a
    defender can see of it, and that the machine is clean afterward.
1.2 Scope: one target, NSLAB-MS2. Every other address is out of scope.
1.3 Assumptions and limitations: the target is restored to its clean snapshot before
    each sitting. No denial of service, no password guessing, no uploads, no
    persistence, no change to the target's own files, no use of collected hashes.
1.4 Risks: a session left open; payload files left on the target; password hashes
    left on Kali; a cable plugged in that puts the target on another network.
2. Logistics
2.1 Personnel: tester jlee; system owner Naledi Dlamini; defender Imani Walker, who
    is not told the times; signer pwalsh.
2.2 Test schedule: NOT SET. Until the owner writes a start and an end here in UTC
    and signs, this document permits nothing.
2.3 Test site: the lab PC. Nothing leaves it.
2.4 Test equipment: the Kali lab VM at 10.66.6.101 with Metasploit Framework, Nmap
    and tcpdump. One capture runs for the whole sitting.
3. Communication strategy
3.1 General communication: the tester tells the owner before the first scan and
    after the last session is closed.
3.2 Incident handling and response: stop if Kali has a default route, if an address
    outside 10.66.6.0/24 answers, or if the target stops answering. The owner
    decides when testing resumes.
4. Target system/network: 10.66.6.100
5. Testing execution
5.1 Nontechnical test components: none.
5.2 Technical test components, the complete list: an nmap host scan of 10.66.6.0/24
    and an nmap service scan of the target; scanner/ftp/ftp_version,
    scanner/ftp/ftp_anonymous and scanner/smb/smb_version;
    exploit/unix/ftp/vsftpd_234_backdoor with the payload cmd/unix/reverse_netcat or
    cmd/linux/http/x86/meterpreter_reverse_tcp; exploit/unix/misc/distcc_exec;
    Meterpreter commands that read; post/linux/gather/checkvm,
    post/linux/gather/enum_system and post/linux/gather/hashdump.
5.3 Data handling: the tester keeps an activity log. Captures and console output are
    hashed the day they are made. A baseline of the target is recorded before the
    first scan. Password hashes stay on Kali and are deleted with the workspace
    before Kali is shut down. Evidence is deleted when the owner accepts the report.
6. Reporting: one report to the owner in Lesson 22.5's outline, each finding with
    its evidence, a fix and a retest status.
7. Signature page: pwalsh, Naledi Dlamini, jlee. NOT SIGNED.
EOF
# Count the template's seven main headings in roe.txt
grep -c -E '^[1-7]\. ' roe.txt
# For five things the template asks for, count the lines that mention them in each original scope file
for w in 'tester|owner|signer' 'schedule|UTC' 'stop if' 'hashes' 'report'; do
  # Print the words, then the count for Lesson 22.7's file and the count for Lesson 22.8's
  echo "$w: $(grep -c -i -E "$w" evidence/scope-22-7.txt) $(grep -c -i -E "$w" evidence/scope-22-8.txt)"
done
# List the modules that roe.txt names in full and neither original scope file does
comm -13 <(grep -h -o -E '(exploit|scanner|post)/[a-z0-9_/]+' evidence/scope-22-*.txt | sort -u) <(grep -o -E '(exploit|scanner|post)/[a-z0-9_/]+' roe.txt | sort -u)
```

```text
7
tester|owner|signer: 0 0
schedule|UTC: 0 0
stop if: 1 1
hashes: 0 1
report: 0 0
post/linux/gather/enum_system
post/linux/gather/hashdump
```

Read `roe.txt` once in full with `cat roe.txt`; it is 42 lines. The first check counted its main headings: 7, the template's seven.

The loop asks how much of that the original scope files said. For five things the template wants, it counts the lines that mention them in each file: who the tester, owner and signer are (0 and 0), a schedule (0 and 0), a stop rule (1 and 1), what happens to password hashes (0 and 1), and a report (0 and 0). The scope files were good on targets, techniques and stopping. They said nothing about people, time or reporting. In a lab of two machines that you own, with you in every role, that was enough. On someone else's network each of those zeros is a dispute waiting to happen. The courthouse testers in [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1) had a signed contract, and they were still arrested, because it was unclear who owned the buildings.

The last command is the check against widening. `comm -13` prints the lines that are only in its second input, so the command lists every module path in `roe.txt` that neither scope file contains. It printed two: `post/linux/gather/enum_system` and `post/linux/gather/hashdump`. Are they new permission? No, and it takes a person to see why. [Meterpreter in the lab](22-08_meterpreter-in-the-lab.md) (Lesson 22.8)'s scope allowed "the post modules post/linux/gather/checkvm, enum_system and hashdump". The last two were named in shorthand, and a text comparison can't know that. So the check did its job, which is to raise a flag for a person to settle, and it also found a real weakness in the old file. Shorthand in a scope is a place where two readers can disagree. The new document spells every module out.

Look at two more lines of `roe.txt`. Under 2.2 the schedule is not set: until the owner writes a start and an end in UTC and signs, the document permits nothing. And 5.3 has three duties that the rest of this lesson shows the first round needed: the tester keeps an activity log, evidence is hashed the day it is made, and a baseline of the target is recorded before the first scan.

### Check your understanding

1. Which of the four phases contains no testing, and which one runs alongside the other three?
2. The loop printed `tester|owner|signer: 0 0`. Why did that not matter in the lab, and why would it matter on a customer's network?
3. The last check printed two module names. Why were they not new permission, and what did the check still find?

## The activity log and the evidence

### The problem

Ask Jordan what time the root shell opened, and the honest answer is "let me scroll up". The console printed a time, in Kali's time zone. The capture has one too, in UTC, seven seconds earlier. The target's FTP log has a third. None of them was written down anywhere on purpose. And the console output itself lived on a VM that has since been restored. What is left of it is what the lessons happened to print.

### A log kept during the work, evidence hashed the same day

SP 800-115 asks the tester to keep an **activity log** while testing, and says what a hand-written one should hold at the least: the date and time, the assessor's name, the testing machine, the target, the tool, the command and comments. It also suggests a logging tool that records commands and keystrokes as you work. A log like that has two plain uses. If a server falls over at 14:05, the log says whether the test touched it at 14:04. If a finding is disputed, the log says exactly what was sent.

[Handling evidence you can defend](../17_Digital_forensics/17-01_evidence-handling.md) (Lesson 17.1)'s rules for evidence apply to a test's evidence without change. Record a hash when the evidence is collected. Work on copies. A matching hash says the bytes are the same as when the hash was recorded, and nothing about whether they were true then. The list of every evidence file with its hash is the **evidence index**, and in a report it becomes an appendix.

[Correlating evidence](../17_Digital_forensics/17-07_evidence-correlation.md) (Lesson 17.7)'s rules for timelines apply too: one time zone, every row naming its source, and no more precision claimed than the source had.

### Worked example: collect the evidence and index it

The block copies the two captures into the evidence folder, writes three text files of console output, and hashes all seven files into a manifest.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/e2e
# Copy the two captures from the folders where Lessons 22.7 and 22.9 rebuilt them
cp ~/m22lab/msf/msf-run.pcap ~/m22lab/mtr/mtr-run.pcap evidence/
# Write console-22-7.txt: lines of Kali's console output as Lesson 22.7 printed them
cat > evidence/console-22-7.txt <<'EOF'
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-05 15:52 -0500
[*] Nmap: Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-05 15:53 -0500
resource (vsftpd.rc)> check
[+] 10.66.6.100:21 - The target appears to be vulnerable. vsftpd 2.3.4 banner detected; backdoor may be present
resource (vsftpd.rc)> run -z
[+] 10.66.6.100:21 - Backdoor has been spawned!
[*] Command shell session 1 opened (10.66.6.101:4444 -> 10.66.6.100:34192) at 2026-12-05 15:54:14 -0500
resource (vsftpd.rc)> sessions -i 1 -c "id"
uid=0(root) gid=0(root)
resource (vsftpd.rc)> sessions -K
[*] 10.66.6.100 - Command shell session 1 closed.
resource (distcc.rc)> check
[+] 10.66.6.100:3632 - The target is vulnerable. Remote code execution via distcc confirmed
resource (distcc.rc)> run
[*] 10.66.6.100:3632 - stdout: uid=1(daemon) gid=1(daemon) groups=1(daemon)
2026-12-05 20:54:45 UTC  10.66.6.100  (3632/tcp)             {}        DistCC Daemon Command Execution          CVE-2004-2687,OSVDB-13378,URL-http://distcc.samba.org/security.html
[*] Nmap: Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-05 15:56 -0500
[*] Nmap: 21/tcp   closed ftp
[*] Nmap: 3632/tcp open   distccd?
[*] Nmap: 6200/tcp closed lm-x
resource (verify.rc)> check
[-] 10.66.6.100:21 - Check failed: The state could not be determined.
resource (verify.rc)> run -z
[*] Exploit completed, but no session was created.
resource (verify.rc)> check
[-] 10.66.6.100:3632 - Check failed: The state could not be determined.
resource (verify.rc)> run
[*] Exploit completed, but no session was created.
resource (verify.rc)> sessions -l
No active sessions.
EOF
# Write console-22-8-9.txt: lines of Kali's console output as Lessons 22.8 and 22.9 printed them
cat > evidence/console-22-8-9.txt <<'EOF'
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-05 18:50 -0500
[*] Meterpreter session 1 opened (10.66.6.101:4444 -> 10.66.6.100:47463) at 2026-12-05 18:50:56 -0500
[*] 10.66.6.100 - Meterpreter session 1 closed.
[*] Meterpreter session 1 opened (10.66.6.101:4444 -> 10.66.6.100:47465) at 2026-12-05 18:51:25 -0500
[*] Meterpreter session 1 opened (10.66.6.101:4444 -> 10.66.6.100:47467) at 2026-12-05 18:52:05 -0500
[+] Unshadowed Password File: /home/kali/.msf4/loot/20261205185225_nslab_10.66.6.100_linux.hashes_591465.txt
[*] Meterpreter session 1 opened (10.66.6.101:4444 -> 10.66.6.100:47469) at 2026-12-05 18:52:59 -0500
Current pid: 4728
[*] 10.66.6.100 - Meterpreter session 1 closed.  Reason: Died
No active sessions.
14
[*] Deleted workspace: nslab
0
EOF
# Write proof-22-10.txt: the two proof outputs as Lesson 22.10 printed them
cat > evidence/proof-22-10.txt <<'EOF'
 18:17:24 up 1 min,  1 user,  load average: 0.05, 0.02, 0.00
ls: cannot access /var/log/nslab-marker.log: No such file or directory
cron 2026-12-06 18:15:01
now  2026-12-06 18:17:24
inventory equals baseline
bac5fa5eb52ba4b498e948eb72d2e6189ca9047379a4934bfa62e8f5df908b32  base.txt
<hidden>@10.66.6.100: Permission denied (publickey,password).
ssh exit code 255
EOF
# Hash every evidence file into a manifest kept beside the folder, not inside it
( cd evidence && sha256sum * ) > manifest.sha256
# Show the manifest
cat manifest.sha256
# Check every file against the manifest
( cd evidence && sha256sum -c ../manifest.sha256 )
# Print the manifest's own hash; write it down somewhere off this machine
sha256sum manifest.sha256
```

```text
a1ec015a397d30f3c6f01385d66cafc92241f9fa33f084bc86820ff3a8e8b663  console-22-7.txt
afce4a9079fd7af22a162b5c85b31fec24fbed3226f55957e4ec24e7bfaef5ff  console-22-8-9.txt
6ccb31e7f29d9f57e766cf453eab1106681f5e42e4f9e718602ad07760616383  msf-run.pcap
67a9c9392223429c73133a5e9e8e4f7e5a15da1bb233bfb2d68f81c3d993a667  mtr-run.pcap
e10e9b85ec3f78059ba176263400515663801477188daee4bd47414f89158ed7  proof-22-10.txt
59bfa9d1d320b20c5ded501c156b1f69c6b1792b0fbfd9c0aa2f6b6799e54f8d  scope-22-7.txt
d6f1315425f977f41493b717384940f3d9272abdfa7249cc245df504bd47d42f  scope-22-8.txt
console-22-7.txt: OK
console-22-8-9.txt: OK
msf-run.pcap: OK
mtr-run.pcap: OK
proof-22-10.txt: OK
scope-22-7.txt: OK
scope-22-8.txt: OK
b5d49b2c4fb5c11200f81a0fd516c1df9c3f605751438593c7c2bf18859b1400  manifest.sha256
```

The manifest has seven lines, and `sha256sum -c` read it back and answered `OK` for each file. Look at what kind of evidence each line is, because they are not equal.

- **The two captures** carry the hashes that [Metasploit in the lab](22-07_metasploit-in-the-lab.md) (Lesson 22.7) and [Detecting and removing Meterpreter](22-09_detecting-and-removing-meterpreter.md) (Lesson 22.9) printed on December 5: `6ccb31e7...` and `67a9c939...`. That is a real chain. The hash was published the day the capture was made, and the file has the same hash today.
- **The two scope files** are the text those lessons wrote before anything ran, written out again.
- **The three text files** are different in kind, and the report will have to say so. They are lines copied from the output the lessons printed, put into files today. The manifest protects them from now on. It can't reach back: it says nothing about whether those lines are what Kali's console printed on December 5. On a real test you record the console to a file while it runs and hash that file the same day.

Notice what `console-22-8-9.txt` does not hold. It names the loot file where the seven password hashes were saved, and it copies none of them. [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1)'s rule was to keep what proves the claim and nothing more.

The manifest sits beside the evidence folder, not inside it, so that it does not have to list itself. The last line is the manifest's own hash, beginning `b5d49b2c`. As with the baseline in [Finding and removing Linux persistence](22-10_finding-and-removing-linux-persistence.md) (Lesson 22.10), that one value is worth writing down somewhere else: anyone who can change both a file and the manifest can make them agree again.

### Worked example: the log and the timeline

The block writes the activity log, converts every time in it to UTC, adds the connections the target opened in both captures, and prints one sorted table.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/e2e
# Write activity.log, one line per action: time as recorded | who | from | target | tool | action | result
cat > activity.log <<'EOF'
2026-12-05 15:52 -0500|jlee|10.66.6.101|10.66.6.0/24|nmap 7.99|host scan, nmap -sn|three hosts up
2026-12-05 15:53 -0500|jlee|10.66.6.101|10.66.6.100|msfconsole 6.4.135|recon.rc, service scan and three scanner modules|services stored in workspace nslab
2026-12-05 15:54:14 -0500|jlee|10.66.6.101|10.66.6.100|msfconsole 6.4.135|vsftpd.rc, vsftpd_234_backdoor with reverse_netcat|session from port 34192 as root, closed
2026-12-05 20:54:45 +0000|jlee|10.66.6.101|10.66.6.100|msfconsole 6.4.135|distcc.rc, distcc_exec with one command|id ran as daemon, no session
2026-12-05 15:56 -0500|jlee|10.66.6.101|10.66.6.100|msfconsole 6.4.135|verify.rc, both runs repeated after the owner's fix|no session
2026-12-05 18:50:56 -0500|jlee|10.66.6.101|10.66.6.100|msfconsole 6.4.135|session.rc, vsftpd_234_backdoor with its default payload|Meterpreter session from port 47463 as root, closed
2026-12-05 18:51:25 -0500|jlee|10.66.6.101|10.66.6.100|msfconsole 6.4.135|work.rc, Meterpreter commands that read|one file copied to Kali
2026-12-05 18:52:05 -0500|jlee|10.66.6.101|10.66.6.100|msfconsole 6.4.135|post.rc, checkvm, enum_system and hashdump|14 loot files, 7 password hashes on Kali
2026-12-05 18:52:59 -0500|jlee|10.66.6.101|10.66.6.100|msfconsole 6.4.135|hold.rc, one session held open|killed at the target by the defender
2026-12-06 18:17:24 -0500|Imani Walker|10.66.6.101|10.66.6.100|ssh|markers removed, restart, comparison|inventory equals baseline
EOF
# Convert each line's time to UTC and write it as a timeline line that names its source
while IFS='|' read -r t who from target tool action result; do
  # date reads the time with its offset (-d) and prints it in UTC (-u)
  echo "$(date -u -d "$t" '+%F %T')|log, $who|$action: $result"
done < activity.log > timeline.txt
# Add every connection the target opened, from both captures
for c in msf-run mtr-run; do
  # tcpdump prints date and time (-tttt) in UTC; awk keeps the time to the second, the capture's name and the two ends
  TZ=UTC tcpdump -tttt -n -r evidence/$c.pcap 'src host 10.66.6.100 and tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn' 2>/dev/null | awk -v c=$c '{sub(/:$/, "", $6); print $1" "substr($2, 1, 8)"|capture, "c".pcap|"$4" called "$6}' >> timeline.txt
done
# Sort by time and print as a table
sort timeline.txt | column -t -s '|'
```

```text
2026-12-05 20:52:00  log, jlee              host scan, nmap -sn: three hosts up
2026-12-05 20:53:00  log, jlee              recon.rc, service scan and three scanner modules: services stored in workspace nslab
2026-12-05 20:54:07  capture, msf-run.pcap  10.66.6.100.34192 called 10.66.6.101.4444
2026-12-05 20:54:14  log, jlee              vsftpd.rc, vsftpd_234_backdoor with reverse_netcat: session from port 34192 as root, closed
2026-12-05 20:54:45  log, jlee              distcc.rc, distcc_exec with one command: id ran as daemon, no session
2026-12-05 20:56:00  log, jlee              verify.rc, both runs repeated after the owner's fix: no session
2026-12-05 23:50:55  capture, mtr-run.pcap  10.66.6.100.39848 called 10.66.6.101.8080
2026-12-05 23:50:55  capture, mtr-run.pcap  10.66.6.100.47463 called 10.66.6.101.4444
2026-12-05 23:50:56  log, jlee              session.rc, vsftpd_234_backdoor with its default payload: Meterpreter session from port 47463 as root, closed
2026-12-05 23:51:25  log, jlee              work.rc, Meterpreter commands that read: one file copied to Kali
2026-12-05 23:52:05  log, jlee              post.rc, checkvm, enum_system and hashdump: 14 loot files, 7 password hashes on Kali
2026-12-05 23:52:59  log, jlee              hold.rc, one session held open: killed at the target by the defender
2026-12-06 23:17:24  log, Imani Walker      markers removed, restart, comparison: inventory equals baseline
```

`activity.log` has the guide's seven fields on every line. It was written today, from the evidence files, and that is the wrong day: a log is kept while the work happens. Writing it afterward is how you find out what was lost. Read the table for three things.

**One clock.** Kali's console printed its times with the offset `-0500`, and `date -u -d` converted each to UTC, which is what the captures already use. One line of the log came from Metasploit's `vulns` table, which prints UTC, so it is written with `+0000` and comes out unchanged. A timeline in two time zones is how a tester ends up arguing that the attack happened five hours before the scan.

**No more precision than the source.** Three rows end in `:00`. Nmap printed only the minute, and the seconds are an artifact of the format, not a measurement. `20:52:00` means some time during 20:52.

**Two rows, one connection.** At 20:54:07 the capture shows the target's port 34192 calling Kali's port 4444. At 20:54:14 the log says a session opened from port 34192. The port number ties the two rows to the same connection, and both times come from Kali's clock, so the seven seconds are not a clock error. They are two different events: the connection arriving, and the console announcing a session, most likely after it had finished testing that a shell was there. If Naledi asks when her machine was taken over, the capture's time is the answer. The console's time is when the tester's tool said so. The second sitting shows the same pair one second apart, at 23:50:55 and 23:50:56.

Now read the table for what is missing. Between 20:54 and 20:56 the owner switched off one service and restarted another by hand, and there is no row for it, because it was typed at the target's console and nothing recorded when. There is no row for the moment the defender killed the session, for the deleted payload files, for the deleted loot, or for either snapshot restore. The log has gaps exactly where work was done by hand at a console. Those gaps come back in the next section.

### Check your understanding

4. Two captures and three console text files are in the manifest. What does a matching hash show for the captures that it can't show for the text files?
5. The timeline shows `20:52:00` for the host scan. What is wrong with reading that as twenty fifty-two and zero seconds?
6. The capture shows the target calling Kali at 20:54:07 and the log shows the session at 20:54:14. Which time answers "when was the machine taken over", and why is neither time wrong?

## The report and the cleanup record

### The problem

Naledi asked three questions: what was done, what was found, and is the machine clean. The timeline answers the first. The second needs findings she can act on. The third needs more than Jordan's word. The scope files ended with duties: close every session, remove the payload files, restore the snapshot. Which of them can Jordan show were done?

### A finding from evidence

[Proving impact and reporting](22-05_pentest-reporting.md) (Lesson 22.5) gave a finding its fields: an identifier, a target, a title, steps, the expected and the observed behavior, an evidence file with its hash, a severity with its reason, a fix and a retest status. A lab test changes none of them. What it settles is where each one comes from: the target from the rules of engagement, the evidence from the index, the retest status from the log.

The retest status needs care here, because this lab did something a production server doesn't: it restored a snapshot. [Metasploit in the lab](22-07_metasploit-in-the-lab.md) (Lesson 22.7) switched the FTP service off, repeated the same run and got no session. That is a retest, and the status word is Retested. SP 800-115 makes the point [Metasploit in the lab](22-07_metasploit-in-the-lab.md) (Lesson 22.7) made: a retest verifies a fix only when it repeats the original test. Then the snapshot restore put the service back, and three hours later [Meterpreter in the lab](22-08_meterpreter-in-the-lab.md) (Lesson 22.8) went in through the same backdoor. So the honest line says both things: retested, the fix worked, the fix was not kept, the finding is open. A report that stopped at "Retested: no session" would be true in every word and would mislead its reader.

### Worked example: write F-01 and validate it

The block writes the first finding, then a validator, and runs the validator twice.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/e2e
# Write findings.json: finding F-01 in Lesson 22.5's fields, its evidence hash computed from the file itself
python3 - <<'PY'
import hashlib, json
from pathlib import Path
f = {'id': 'F-01', 'target': {'host': '10.66.6.100', 'port': 21},
     'title': 'Backdoored vsftpd 2.3.4 gives a root shell to anyone who can reach port 21',
     'steps': ['Restore NSLAB-MS2 to its clean snapshot on nslab-target',
               "Run Lesson 22.7's vsftpd.rc from Kali: one module, one payload, one session",
               'Read the answer to id through the session, then close the session'],
     'expected': 'An FTP connection never leads to a command shell',
     'observed': 'A shell on port 6200, then a session from the target in which id answered uid=0(root)',
     'evidence': 'msf-run.pcap',
     'sha256': hashlib.sha256(Path('evidence/msf-run.pcap').read_bytes()).hexdigest(),
     'severity': 'Critical (exercise judgment, not a calculated CVSS score)',
     'reason': 'Commands ran as root with no login, from the lab network; reach from any other network was not tested',
     'fix': 'Replace vsftpd with a build whose signature verifies; until then keep the FTP service switched off',
     'retest': 'Retested 2026-12-05: with the FTP service switched off by hand, port 21 was closed and the same run opened no session. The fix was not kept: the snapshot restore removed it, so the finding is open'}
Path('findings.json').write_text(json.dumps([f], indent=2) + '\n')
PY
# Write labreport.py: Lesson 22.5's validator, changed to read this test's target, manifest and status words
cat > labreport.py <<'PY'
"""Teaching validator for the lab report. It checks mechanics, not judgment."""
import hashlib, json, re, sys
from pathlib import Path

STATUS = ('Proposed', 'Implemented', 'Retested', 'Closed')
FIELDS = ('title', 'expected', 'observed', 'severity', 'reason', 'fix', 'retest')


def need(ok, why):
    if not ok:
        raise ValueError(why)


try:
    target = re.search(r'(?m)^4\. Target system/network: (\S+)$', Path('roe.txt').read_text()).group(1)
    manifest = dict(reversed(line.split()) for line in Path('manifest.sha256').read_text().splitlines())
    findings = json.loads(Path(sys.argv[1]).read_text())
    need(isinstance(findings, list) and findings, 'empty findings')
    lines, ids = [], set()
    for f in findings:
        need(f['id'] not in ids, 'duplicate finding ' + f['id'])
        ids.add(f['id'])
        need(f['target']['host'] == target, f['id'] + ': the target is not the one in roe.txt')
        need(f['evidence'] in manifest, f['id'] + ': the evidence is not in the manifest')
        raw = (Path('evidence') / f['evidence']).read_bytes()
        need(hashlib.sha256(raw).hexdigest() == f['sha256'] == manifest[f['evidence']], f['id'] + ': evidence hash mismatch')
        need(f['steps'] and all(isinstance(s, str) and s for s in f['steps']), f['id'] + ': missing steps')
        for k in FIELDS:
            need(isinstance(f[k], str) and f[k].strip(), f['id'] + ': missing ' + k)
        need('<' not in json.dumps(f), f['id'] + ': a placeholder is left')
        need('$1$' not in json.dumps(f), f['id'] + ': a password hash is in the finding')
        need(f['retest'].split()[0] in STATUS, f['id'] + ': retest must start with one of ' + ', '.join(STATUS))
        lines += ['### %s: %s' % (f['id'], f['title']), '', 'Target: %s port %s' % (target, f['target']['port']), '']
        lines += ['%d. %s' % (i, s) for i, s in enumerate(f['steps'], 1)] + ['']
        lines += ['%s: %s' % (k, f[k]) for k in ('expected', 'observed', 'evidence', 'sha256', 'severity', 'reason', 'fix', 'retest')] + ['']
    Path('report-findings.md').write_text('\n'.join(lines) + '\n')
    print('ACCEPTED:', len(findings), 'finding(s); target, manifest, evidence hash and status word checked')
    print('Still a person\'s job: clarity, severity, privacy, and whether each sentence is true')
except (ValueError, KeyError, TypeError, AttributeError, OSError) as e:
    print('REFUSED:', e)
    raise SystemExit(2)
PY
# Validate the finding and write the findings section
python3 labreport.py findings.json
# Copy the finding to claim.json with its retest line starting with a word that is not a status
sed 's/"retest": "Retested 2026-12-05/"retest": "Fixed 2026-12-05/' findings.json > claim.json
# Validate the copy; print the exit status of the refusal
python3 labreport.py claim.json || echo "exit status $?"
```

```text
ACCEPTED: 1 finding(s); target, manifest, evidence hash and status word checked
Still a person's job: clarity, severity, privacy, and whether each sentence is true
REFUSED: F-01: retest must start with one of Proposed, Implemented, Retested, Closed
exit status 2
```

`labreport.py` is [Proving impact and reporting](22-05_pentest-reporting.md) (Lesson 22.5)'s `report.py` with four changes.

- It reads the one allowed target from heading 4 of `roe.txt`, where that lesson's validator asked the scope gate from [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1).
- It requires the evidence file to be in the manifest, and three hashes to agree: the one in the finding, the one in the manifest, and the one it computes from the file now.
- It refuses a finding that still contains `<`, the mark of a placeholder, or `$1$`, the start of the password hashes [Meterpreter in the lab](22-08_meterpreter-in-the-lab.md) (Lesson 22.8) read. A hash must never travel in a report.
- It requires the retest line to start with one of [Proving impact and reporting](22-05_pentest-reporting.md) (Lesson 22.5)'s four status words. That lesson's Try it showed its validator accepting any text there.

It tests with a small function, `need`, that raises an error, where [Proving impact and reporting](22-05_pentest-reporting.md) (Lesson 22.5) used `assert`. That lesson's warning was that Python skips every `assert` when it is run with `-O`.

The first run accepted F-01 and wrote the findings section to `report-findings.md`. The second run was given a copy whose retest line began "Fixed 2026-12-05", and it refused with exit status 2. Fixed is not one of the four words, and it is the word people most want to write. The validator can force a status word. It can't know whether the word is true, and its last printed line says what else is still a person's job.

### The cleanup record

[Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1) said cleanup is part of the test, and the plan says what the cleanup consists of. Collect every duty the first round set itself. [Metasploit in the lab](22-07_metasploit-in-the-lab.md) (Lesson 22.7)'s scope: restore the target's clean snapshot. [Meterpreter in the lab](22-08_meterpreter-in-the-lab.md) (Lesson 22.8)'s scope: close every session, remove the payload files, restore the snapshot. [Detecting and removing Meterpreter](22-09_detecting-and-removing-meterpreter.md) (Lesson 22.9) deleted the collected hashes from Kali with the workspace. And in [Finding and removing Linux persistence](22-10_finding-and-removing-linux-persistence.md) (Lesson 22.10) Imani planted three markers on the owner's behalf and removed them.

For each duty the question is not whether it was done. Jordan was there; it was done. The question is what can be shown.

### Worked example: search for the records, then build the report

The block lists each duty with the evidence file that should hold its record and a piece of text that record would contain, searches for it, and then assembles the report.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/e2e
# Write cleanup.txt: each cleanup duty, the evidence file that should hold its record, and the text that record would hold
cat > cleanup.txt <<'EOF'
Close every session|console-22-8-9.txt|No active sessions.
Delete the collected hashes from Kali|console-22-8-9.txt|Deleted workspace: nslab
Remove the payload files from the target|console-22-8-9.txt|payload files left: 0
Restore the target's clean snapshot|console-22-8-9.txt|snapshot restored
Remove the owner's three markers|proof-22-10.txt|inventory equals baseline
EOF
# For each duty, search its evidence file; keep the answers in cleanup-record.txt and show them
while IFS='|' read -r duty file proof; do
  # Keep the number of the first matching line; empty if there is none
  hit=$(grep -n -F -- "$proof" evidence/$file | head -n 1 | cut -d: -f1)
  # Print the duty and where its record is, or NO RECORD
  [ -n "$hit" ] && echo "$duty: $file line $hit" || echo "$duty: NO RECORD"
done < cleanup.txt | tee cleanup-record.txt
# Write report-front.md: the summary and the scope and method, which a person writes
cat > report-front.md <<'EOF'
# FICTIONAL Northstar lab test report: NSLAB-MS2 (draft 1)

## Executive summary

On December 5, 2026 a tester on the lab network ran commands as root on NSLAB-MS2 with no password, through a backdoor in its FTP server. In a second sitting the same way in was used to copy the password hashes of seven accounts to the tester's machine. A defender who was not told in advance found that session and ended it. Switching the FTP service off stopped the attack when it was retested, but that change was lost when the machine was restored, so the finding is open. Its severity is Critical as an exercise judgment, not a calculated CVSS score.

## Scope and method

Authorization: the two scope files written before the sittings, kept as evidence. Target: 10.66.6.100 only, on the internal network nslab-target. Method: the four phases of NIST SP 800-115. Planning: the scope files. Discovery: an nmap host scan, an nmap service scan and three scanner modules. Attack: the modules the scope files name, run from Kali at 10.66.6.101. Reporting: this document, written from the activity log and the evidence in Appendix A.

EOF
# Write report-back.md: the limitations, which a person writes
cat > report-back.md <<'EOF'
## Limitations

Not tested: services other than FTP and distcc, password strength, and reach from outside nslab-target. The seven hashes were read and not cracked. The console files are lines copied from printed output, not files hashed on the day; only the two captures have hashes published at the time. The owner's fix on December 5 has no time in the activity log. Two cleanup duties have no record (Appendix B). No baseline of the target was recorded before the first sitting, so "clean afterward" rests on the snapshot restore.

EOF
# Write join.sh: the front, the findings, the limitations, then three appendices made from the files themselves
cat > join.sh <<'EOF'
{ cat report-front.md; echo '## Findings'; echo; cat report-findings.md report-back.md
  echo '## Appendix A: evidence index (SHA-256)'; echo; cat manifest.sha256; echo
  echo '## Appendix B: cleanup record'; echo; cat cleanup-record.txt; echo
  echo '## Appendix C: timeline (UTC)'; echo; sort timeline.txt; } > report.md
EOF
# Build the report
sh join.sh
# List the report's headings, then count its lines
grep '^#' report.md; wc -l < report.md
```

```text
Close every session: console-22-8-9.txt line 10
Delete the collected hashes from Kali: console-22-8-9.txt line 12
Remove the payload files from the target: NO RECORD
Restore the target's clean snapshot: NO RECORD
Remove the owner's three markers: proof-22-10.txt line 5
# FICTIONAL Northstar lab test report: NSLAB-MS2 (draft 1)
## Executive summary
## Scope and method
## Findings
### F-01: Backdoored vsftpd 2.3.4 gives a root shell to anyone who can reach port 21
## Limitations
## Appendix A: evidence index (SHA-256)
## Appendix B: cleanup record
## Appendix C: timeline (UTC)
66
```

Three duties have a record: a file and a line number that anyone can open. Two printed `NO RECORD`. The payload files were deleted at the target's console in [Detecting and removing Meterpreter](22-09_detecting-and-removing-meterpreter.md) (Lesson 22.9), and the count of zero was read off the screen. The snapshots were restored from PowerShell. Both things happened. Nothing saved the output of either, so neither can be shown.

Compare them with the fifth row. The removal in [Finding and removing Linux persistence](22-10_finding-and-removing-linux-persistence.md) (Lesson 22.10) has the strongest record in the whole test: a baseline hashed before anything changed, a comparison after a restart, and a key refused. The difference was not more care on the day. That lesson planned its proof before it changed anything. This is why `roe.txt` asks, under 5.3, for a baseline before the first scan. With one, "is the machine clean after the test?" gets the answer [Finding and removing Linux persistence](22-10_finding-and-removing-linux-persistence.md) (Lesson 22.10) could give. Without one, it rests on a snapshot restore that nobody recorded.

Then the report. `join.sh` puts the parts a person writes around the parts made from files. The executive summary and the scope and method are written by hand, in [Proving impact and reporting](22-05_pentest-reporting.md) (Lesson 22.5)'s outline. The findings section comes from the validator. The limitations are written by hand. The three appendices are not written at all: the evidence index is the manifest, the cleanup record is the search you just ran, and the timeline is the sorted file. Read the result with `cat report.md`; it is 66 lines.

The limitations paragraph is the most useful part of that report, and every sentence in it is something this lesson found: the console files were copied and not hashed on the day, the owner's fix has no time, two cleanup duties have no record, and no baseline was taken first. A report that hides its gaps is easier to write and worth less. The summary still says "draft 1" and covers one finding. Try it adds the second.

### The chain you didn't run here

This module never had you run a whole attack, from first scan to last step, unscripted, against a machine you had never seen. That is a real skill, and the course sends you elsewhere to practice it: to platforms built to give you the permission along with the target. Two well-known ones are Hack The Box and TryHackMe. Before you use either, read its rules the way you would read a scope, because that is what they are.

- **Hack The Box's platform rules**, as the course read them on December 6, 2026: hack only the address or entry point you are given on its network; not gateways or other machines on that network; not other members; no denial of service anywhere; don't connect from your everyday PC but from a VM or a separate machine kept for the purpose; and publish solutions only for retired content and the free items the page lists.
- **TryHackMe's acceptable use policy**, version 2.0, effective August 28, 2026: use what you learn only against the labs it assigns you, or against systems you own or have documented, current, written authorization to test; nothing on the platform counts as permission for anything outside it; don't use its machines to reach anything else; if you find yourself outside a lab, stop, disconnect and report it; and don't publish write-ups of active content.

Each list is a set of rules of engagement: targets, exclusions, forbidden techniques, a stop rule and a rule about publishing. Bring the rest of this lesson with you. Keep a log, hash what you collect, and write the finding. One rule of this course's own applies as well. If you use your Kali lab VM for a platform, it needs its internet cable, so power NSLAB-MS2 off first. The target and the internet never share Kali.

### Check your understanding

7. F-01's retest line starts with Retested and ends by saying the finding is open. Why does it need both?
8. Two cleanup duties printed `NO RECORD` although both were done. What should have been saved, and when?
9. Name three things in Hack The Box's or TryHackMe's rules that have a counterpart in `roe.txt`.

## Common mistakes

**Writing the plan after the test.** A document written afterward can describe what happened. It can't authorize it. Keep the original scope as evidence, unchanged, and write the fuller document for the next round.

**Using shorthand in a scope.** "enum_system and hashdump" took a person to interpret. Spell out every target, module and limit, so that a text comparison and a second reader both get the same answer.

**Rebuilding the log afterward.** This lesson's log was made from what earlier lessons happened to print, and it has no row for the fix, the kill or the restores. Keep the log while you work, including the work done by hand.

**Calling a finding fixed because one retest passed.** The fix here was gone at the next restore. Say what was rerun, when, and whether the fix was kept.

**Cleaning up and keeping no record of it.** Two duties were done and can't be shown. Decide before the test what the proof of cleanup will be, and save it when you do the work.

## Try it

This exercise takes about 35 minutes. Everything runs in WSL2 Ubuntu in `~/m22lab/e2e`, after the worked examples, which wrote the files the parts use. Nothing needs sudo, the network or the lab VMs. Parts 3 and 4 are written.

**Part 1: Catch a change in a working copy**

Purpose: see the evidence index do its job, on a copy, so that the evidence itself is never touched.

Do: copy the evidence folder, change one word in the copy, and check both folders against the manifest.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/e2e
# Make a fresh working copy of the evidence folder
rm -rf work && cp -r evidence work
# In the working copy only, change one word of the console record
sed -i 's/uid=0(root)/uid=1(daemon)/' work/console-22-7.txt
# Check the working copy against the manifest, then print the check's exit status
( cd work && sha256sum -c ../manifest.sha256 ); echo "exit status $?"
# Check the evidence folder itself, printing only problems (--quiet)
( cd evidence && sha256sum -c --quiet ../manifest.sha256 ) && echo "evidence matches the manifest"
```

```text
console-22-7.txt: FAILED
console-22-8-9.txt: OK
msf-run.pcap: OK
mtr-run.pcap: OK
proof-22-10.txt: OK
scope-22-7.txt: OK
scope-22-8.txt: OK
sha256sum: WARNING: 1 computed checksum did NOT match
exit status 1
evidence matches the manifest
```

Expected: one `FAILED` line among six `OK` lines, a warning that one checksum did not match, exit status 1, and then the message that the evidence folder still matches. Which file was changed, and what does the check tell you about what changed in it? The word that was changed turned root into an ordinary account: what would that edit have done to finding F-01 if nobody had checked? And what would the check have said if someone had changed the file and the manifest together?

**Part 2: Write finding F-02**

Purpose: write the second finding yourself, from the evidence, and get it past the validator.

Do: run the block. It writes `findings-draft.json` with F-01 and a skeleton for F-02, the open distcc service from [Metasploit in the lab](22-07_metasploit-in-the-lab.md) (Lesson 22.7), and validates it. The skeleton's target, evidence, hash and severity are filled in. Everything in angle brackets is yours to write.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/e2e
# Write findings-draft.json: F-01 plus a skeleton for F-02; its target, evidence, hash and severity are filled in for you
python3 - <<'PY'
import json
from pathlib import Path
fs = json.loads(Path('findings.json').read_text())
f = dict(fs[0], id='F-02', target={'host': '10.66.6.100', 'port': 3632},
         title='<what is wrong, in one line>',
         steps=['Restore NSLAB-MS2 to its clean snapshot on nslab-target',
                '<the one script to run, and from where>', '<what to read in its output>'],
         expected='<what the service should do with a job from another machine>',
         observed='<what it did, and the account the command ran as>',
         severity='High (exercise judgment, not a calculated CVSS score)',
         reason='<what was shown, and what was not tested>',
         fix='<the cause, and the change that removes it>',
         retest='<status word, date, what was rerun, and whether the fix was kept>')
Path('findings-draft.json').write_text(json.dumps(fs + [f], indent=2) + '\n')
PY
# Validate the draft; it is refused until every placeholder is replaced
python3 labreport.py findings-draft.json || echo "exit status $?"
```

```text
REFUSED: F-02: a placeholder is left
exit status 2
```

The validator refused the draft, as it should. Now open `findings-draft.json` in a text editor, for example with `nano findings-draft.json`, and replace every piece of text in angle brackets. Take the facts from `evidence/console-22-7.txt`, from the timeline, and from the fix and retest in [Metasploit in the lab](22-07_metasploit-in-the-lab.md) (Lesson 22.7). Run `python3 labreport.py findings-draft.json` again until it prints `ACCEPTED: 2 finding(s)`. Then open `report-front.md`, rewrite the executive summary so that it covers both findings, take "(draft 1)" out of the title, and run `sh join.sh`.

When you have your own version, run the next block to see the course's.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/e2e
# Write findings-model.json: F-01 plus the course's version of F-02
python3 - <<'PY'
import json
from pathlib import Path
fs = json.loads(Path('findings.json').read_text())
f = dict(fs[0], id='F-02', target={'host': '10.66.6.100', 'port': 3632},
         title='distccd accepts jobs from any address and runs their commands',
         steps=['Restore NSLAB-MS2 to its clean snapshot on nslab-target',
                "Run Lesson 22.7's distcc.rc from Kali: one module, one command, no session",
                'Read the stdout line the console prints'],
         expected='A job from an address that is not on an allowed list is refused',
         observed='The command id ran on the target and answered uid=1(daemon)',
         severity='High (exercise judgment, not a calculated CVSS score)',
         reason='A command ran as the daemon account with no login, from the lab network; what that account can reach was not explored',
         fix='Start distccd with --allow naming only the addresses that may send jobs, in the place the next boot reads',
         retest='Retested 2026-12-05: with distccd restarted by hand with --allow 127.0.0.1, the same run printed no output. The fix was not kept: the service script still starts it open and the snapshot restore removed the change, so the finding is open')
Path('findings-model.json').write_text(json.dumps(fs + [f], indent=2) + '\n')
PY
# Validate both findings and rewrite the findings section
python3 labreport.py findings-model.json
# Build the report again
sh join.sh
# Count the findings in the report
grep -c '^### F-' report.md
```

```text
ACCEPTED: 2 finding(s); target, manifest, evidence hash and status word checked
Still a person's job: clarity, severity, privacy, and whether each sentence is true
2
```

Expected: the first block prints `REFUSED: F-02: a placeholder is left` and exit status 2. Your own draft, once complete, is accepted with 2 findings, and so is the course's. Compare your F-02 with `findings-model.json`: does your retest line say what was rerun, and whether the fix was kept? Does your reason say what was not tested? The second block also rebuilt `report.md` from the course's findings, so run `sh join.sh` again after validating your own draft if you want your version back.

**Part 3: Plan the cleanup record**

Purpose: turn the two `NO RECORD` lines into a plan for the next test.

Do: for each of the two duties that had no record, write one line saying what you would save next time: which output, from which machine, at what moment, and under what file name it goes into the evidence index. Then write a third line: what you would record before the first scan, so that "clean afterward" can be shown and not only said.

Expected: three lines. The first two each name a concrete output and the moment it is saved. The third names the baseline and where its hash is kept.

**Part 4: Read a platform's rules as a scope**

Purpose: practice reading someone else's rules of engagement before you rely on them.

Do: open one of the two rules pages listed under Sources. Write five lines from it: the targets you may test, what is out of scope, the forbidden techniques, what to do if something goes wrong, and what you may publish. Then write one line naming something `roe.txt` has that the page does not give you.

Expected: five lines taken from the page you read, each one traceable to a sentence there, and one line of your own. If the page has changed since December 6, 2026, your lines follow the page, not this lesson.

## Summary

- SP 800-115 describes a penetration test as planning, discovery, attack and reporting; planning contains no testing, and reporting runs alongside the other three as a log.
- A plan written afterward authorizes nothing: the original scope stays as evidence, and the fuller rules of engagement are for the next round and may only be tighter.
- An activity log is kept while the work happens, with a time, a person, a testing machine, a target, a tool, a command and a comment on every line.
- An evidence index protects files from the day they are hashed and says nothing about what came before; captures hashed on the day are stronger evidence than text copied later.
- A timeline puts every source on one clock, names the source of each row and claims no more precision than the source had.
- A finding's retest line says what was rerun and whether the fix was kept, and a cleanup duty counts as shown only when its record was saved.

### Key terms

- **Assessment plan:** The written answer, agreed before testing, to who is testing what, how, when and within what limits.
- **Activity log:** The tester's own record, kept during the work, of each action with its time, target, tool and command.
- **Evidence index:** The list of every evidence file with its hash; in a report it is an appendix.

## Check your answers

1. **Planning has no testing, and reporting runs alongside the other three.** In planning the rules and the approval are settled and written down. Reporting starts as a log kept during the work and ends as the report.
2. **In the lab you were the tester, the owner and the signer, on machines you own.** On a customer's network those are different people, and a scope that doesn't name them leaves open who may permit the test and who must be told.
3. **[Meterpreter in the lab](22-08_meterpreter-in-the-lab.md) (Lesson 22.8)'s scope already allowed them, in shorthand.** The check compared text, so it flagged the two full names for a person to settle, and in doing so it found that the old scope could be read two ways.
4. **For the captures, the hash was published the day they were made, so a match shows they are unchanged since then.** The text files were written today, so a match shows only that they are unchanged since today, not that they are what the console printed.
5. **Nmap printed only the minute.** The zeros come from the time format. The scan happened at some point during 20:52.
6. **The capture's 20:54:07, when the target's connection arrived.** The console's 20:54:14 is when the tool announced the session. Both came from the same clock and describe two different events on the same connection.
7. **Retested is true, and without the ending it would mislead.** The same run was repeated and failed, so the fix worked. But the snapshot restore removed the fix, and the backdoor was used again three hours later.
8. **The output of the count at the target's console and the output of the restore command, each saved to a file when it ran.** A record made at the moment of the work is evidence; a memory of having done it is not.
9. **Any three of: the targets you may test, what is out of scope, the forbidden techniques, the rule for when something goes wrong, the rule about publishing.** In `roe.txt` those are the scope and target lines, the limitations, the incident handling line and the data handling and reporting lines.

**Try it answers.**

1. The real run printed `console-22-7.txt: FAILED`, six `OK` lines, the warning, `exit status 1` and `evidence matches the manifest`. **The check names the file and nothing else: it can't say which line changed or why. The edit turned `uid=0(root)` into `uid=1(daemon)`, which would have turned the proof of a root shell into proof of a much smaller problem. If the file and the manifest had been changed together, the check would have printed `OK`; only the manifest's own hash, kept somewhere else, would show it.**
2. The real run printed `REFUSED: F-02: a placeholder is left` and `exit status 2`, and for the course's version `ACCEPTED: 2 finding(s)` and `2`. **A good F-02 says that distccd took a job from another machine and ran its command, that `id` answered `uid=1(daemon)`, that only the lab network was tried and the account's reach was not explored, that the cause is a service started open to every address, and that the retest passed with the service restarted by hand but the fix was not kept. A good summary now names two ways in, says both were closed by hand and retested, and says both findings are open because neither fix survived the restore.**
3. **For example: "Payload files: the output of the count of mode-700 files in / at the target, saved through an SSH login from Kali right after the delete, as cleanup-payload.txt." "Snapshot: the output of the restore command on the PC, saved when it runs, as cleanup-restore.txt." "Before the first scan: a baseline of the target made with [Finding and removing Linux persistence](22-10_finding-and-removing-linux-persistence.md) (Lesson 22.10)'s inventory script, its hash written into the activity log."**
4. **For Hack The Box, for example: only the address or entry point given to you; not gateways, other machines or other members; no denial of service; if you break something by accident, tell the platform's team at once; solutions only for retired content. For TryHackMe: only the labs assigned to you; not the platform itself or other users' labs; no using its machines to reach anything else; if you end up outside a lab, stop, disconnect and report; write-ups only for retired content. What `roe.txt` has and neither page gives you: a named owner who is waiting for your report, and a schedule.**

## Sources and further reading

Sources and facts checked as of December 6, 2026. The three web pages were read again on December 21, 2026; every tool fact was read from the tool or its manual page in the course's WSL2 Ubuntu 24.04.

- NIST, [SP 800-115: Technical Guide to Information Security Testing and Assessment](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-115.pdf) (September 2008): section 5.2.1 for the four phases and reporting alongside them; section 6 for what an assessment plan and rules of engagement address; section 7 for the activity log and its minimum fields; section 8 for retesting; Appendix B for the rules of engagement template and its seven headings. The lab's roles, addresses and duties are this course's own.
- Hack The Box, [Hack The Box Platform Rules](https://help.hackthebox.com/en/articles/12325897-hack-the-box-platform-rules): permitted and prohibited targets, denial of service, the advice about which machine to connect from, and what may be published.
- TryHackMe, [Acceptable Use Policy](https://tryhackme.com/legal/acceptable-use-policy), version 2.0, effective August 28, 2026: where the techniques may be used, the written-authorization wording, the rules for its lab machines and for write-ups.
- The lessons from [Metasploit in the lab](22-07_metasploit-in-the-lab.md) (Lesson 22.7) to [Finding and removing Linux persistence](22-10_finding-and-removing-linux-persistence.md) (Lesson 22.10) of this course: the scope files, the console lines, the two captures and their hashes, and the proof outputs, all from the course's runs of December 5 and 6, 2026.
- WSL2 Ubuntu 24.04, read on December 6, 2026: the manual pages of `sha256sum` (`-c`, `--quiet`), `comm` (`-1`, `-3`), `date` (`-d`, `-u`), `tcpdump` (`-r`, `-n`, `-tttt`), `column` (`-t`, `-s`) and `grep` (`-c`, `-o`, `-h`, `-F`, `-n`).

---

Previous: [Finding and removing Linux persistence](22-10_finding-and-removing-linux-persistence.md) (Lesson 22.10)

[Module 22 overview](00_Module_overview.md)

Next: [Reading a module's source](22-12_reading-a-modules-source.md) (Lesson 22.12)

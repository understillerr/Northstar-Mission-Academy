# Mission C: Run a technique in the lab, catch it in the logs, block it, and prove the block holds

Elective C: Attack and defense pairs

## Briefing

Northstar's SOC lead wants evidence, not opinions. For one ATT&CK technique, she wants to see the attack work in a lab, the log lines it left, a detection that fires on those lines, a control that makes the same attack fail, and proof that the detection still sees the attempt once the control is on. She also wants to know what the control doesn't cover.

You pick one pair from this elective: scheduled-task persistence (T1053.005, Lesson C.1), recovery deletion (T1490, Lesson C.2), credential dumping from LSASS (T1003.001, Lesson C.3), Kerberoasting (T1558.003, Lesson C.4, which needs the lab domain from Mission 11), data staging and exfiltration (T1074.001 and T1030, Lesson C.5, which needs a second lab VM as the receiver) or command and control beaconing over DNS (T1071.004, Lesson C.6, which needs the lab domain and a second lab VM). You run it end to end in your own isolated lab, the way the lessons did, and hand in a short purple-team report with the evidence behind every claim. Then you test one procedure for the same technique that the lesson didn't run, and report honestly whether your control and your detection hold against it.

This Mission is a draft: it has no checker script. Check your work gives the questions a reviewer asks, and the lessons' recorded outputs to compare with.

## Before you start

Complete the lesson for the pair you choose: [Persistence with scheduled tasks](C-01_persistence-with-scheduled-tasks.md) (Lesson C.1), [Ransomware precursors: inhibiting recovery](C-02_ransomware-precursors-inhibiting-recovery.md) (Lesson C.2), [Credential dumping from LSASS](C-03_credential-dumping-from-lsass.md) (Lesson C.3), [Kerberoasting end to end](C-04_kerberoasting-end-to-end.md) (Lesson C.4), [Data staging and exfiltration](C-05_data-staging-and-exfiltration.md) (Lesson C.5) or [Command and control beaconing over DNS](C-06_command-and-control-beaconing-over-dns.md) (Lesson C.6). The safe-run rules (isolated VM, snapshot first, read every test, revert afterwards) come from [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5), and Sysmon and `auditpol` from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5).

You need a Windows 11 lab VM with Sysmon, an ordinary user account and an administrator account, and Invoke-AtomicRedTeam installed as Lesson 15.5 shows. Take a snapshot after the install and disconnect the VM's network before you run anything. For C.5 and C.6 you also need a Linux VM on the same host-only network, and Zeek in WSL from Lesson 6.6 for the network view. For C.4 and C.6 you also need the Mission 11 domain controller, with both VMs snapshotted while powered off; an unactivated Windows Server evaluation shuts itself down after an hour once its first 10 days have passed, so plan the domain controller's part to fit in an hour. Plan about three hours. If you can't run a Windows VM, see the last section.

## Your tasks

1. Choose your pair and read its atomic tests again: the commands, whether they need administrator rights, the prerequisites and the cleanup. Write down, before running anything, what you expect each test to do as your ordinary user and as an administrator.
2. Take a snapshot. Run the attack the way the lesson did and confirm its effect yourself (`schtasks /query` or `Get-ScheduledTask` for C.1; `vssadmin list shadows` and `bcdedit /enum` for C.2; `Test-Path` on the dump file for C.3, deleting it at once if it exists; `klist` for C.4; the rebuilt file's hash on the receiver for C.5; the listener's output on the receiver for C.6). Don't trust the framework's exit code.
3. Find the trail. Record every relevant event in a table: time, event ID, user, integrity level, command line or task name, and which program wrote it. If an event you expected is missing, find out why (an audit policy, a log that's off, a Sysmon configuration that doesn't collect it) and say so.
4. Write the detection and show it firing on your run. Keep its allowlist or filter as narrow as you can, and run it once more over a period with no attack to see what it says when nothing happened.
5. Apply the control. Test it before enforcing it where you can (`Test-AppLockerPolicy` for C.1; `whoami /groups` for the account in C.2; for C.3 read `RunAsPPL` and WinInit event 12 first, because the control may already be on; for C.4 the inventory of user accounts with SPNs; for C.5 a list of what the VM legitimately sends, so the allow list keeps it; for C.6 a check that no legitimate client uses the domain you block), then run the same attack again and record the failure and the evidence the control left.
6. Run one procedure for the same technique that the lesson didn't: another atomic test in the same file, or another built-in way to do the same thing, read first and run only in the VM. Record whether the control stopped it and whether the detection saw it.
7. Clean up with the tests' cleanup commands, then revert the VM to the snapshot you took in task 2, and note that you did.

## What to hand in

Put these in `06_My_Work/C_Attack_and_defense_pairs`:

- `report.md`, one to two pages: the technique and procedures you ran, what the attack did, the trail, the detection, the control, task 6's result, what the control doesn't cover, and the revert.
- `evidence.csv`: the table from task 3, with one row per event and a column saying which run it came from.
- Your detection as a file (`detect.ps1`, or `outbound.py` or `beacon.py` for C.5 and C.6), and for C.1 the AppLocker policy file you applied.
- Screenshots or saved console output for the attack, the blocked attack and task 6, named so the report can refer to them.

Every value must come from your own VM. Where you couldn't observe something, the report says so instead of filling it in.

**Portfolio record.** When this Mission is finished, copy `report.md`, `evidence.csv` and your detection to a folder named `module-C` in your portfolio repository (Lesson 28.3), with a `README.md` saying what it is, how to reproduce it in a lab VM, and what it doesn't show. Publish the report and the detection, not the atomic test files or anything that could work as attack tooling, and check that no real name, password or key appears anywhere.

## Check your work

1. Compare your run with the lesson's recorded outputs. The shape should match: for C.1, the task created as an ordinary user, Sysmon Event ID 1 and 11, a 4698 only after the audit policy is on, then "This program is blocked by group policy" and 8004 events after the policy; for C.2, the shadow copy gone and recovery off as administrator, then permission errors as the ordinary user, with RULE3 matching both; for C.3, refusals from AMSI, Defender and LSA protection, no Event ID 10 for a refused attempt, and the SAM hives saved with LSA protection on; for C.4, one RC4 ticket among AES ones, one alert for the sweep, a failed request after the control, and no alert for a single AES request; for C.5, a rebuilt file with the staged file's hash, no Event ID 11 for the zip, one `outbound.py` line, then one firewall drop per chunk after the policy; for C.6, every query reaching the receiver from the domain controller's address, Event ID 22 with status 9002 and then 9005 after the policy, and one `BEACON` line. Times, IDs and counts will differ.
2. Read your report as the SOC lead would. Every claim about what happened points to a row in `evidence.csv` or a screenshot; every "blocked" has the blocked output beside it; task 6 says plainly whether the control held.
3. Run your detection over a quiet period and write down how many alerts it raised. If it alerts on routine administration, narrow it and say how.
4. Self-assessment rubric. Score each line 0, 1 or 2, then ask someone who hasn't seen your run to read the report and tell you what they'd question first:
   - The attack's effect was confirmed directly, not from the framework's summary.
   - Every expected event is present, or its absence is explained.
   - The detection names who, what and when, and its allowlist is justified.
   - The control was tested before it was enforced, and the attack's failure is shown.
   - Task 6 reports what the control and the detection did against a procedure the lesson didn't run.
   - The VM was cleaned up and reverted, and the report says so.

## If your computer can't run a VM

Work from the recorded evidence instead. Use the lessons' worked-example outputs and the Try it data files (`~/mClab/tasks`, `~/mClab/recovery`, `~/mClab/lsass`, `~/mClab/roast`, `~/mClab/exfil` or `~/mClab/beacon`) as your evidence, and write `report.md` and `evidence.csv` from them, marking every row "recorded run, November 26, 2026" rather than your own. For task 4, write the detection as the lesson's `jq` filter (or, for C.3 Part 1, C.5 and C.6, its Python script) and show its output on the data files. For task 6, use Try it Part 2 of the lesson you chose, which tests procedures the lab didn't run, and say what you would need to confirm in a VM. A reviewer should be able to tell at a glance that nothing in the report was observed by you.

---

[Elective C overview](00_Module_overview.md)

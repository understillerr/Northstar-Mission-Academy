# Lesson C.2: Ransomware precursors: inhibiting recovery

Elective C: Attack and defense pairs · about 70 minutes · status: reviewed · facts checked 2026-11-27

## Why this matters

Encryption is the loud part of a ransomware attack. The quiet part comes just before it: the attacker deletes the local copies Windows could restore from and turns off the automatic repair that would help a broken machine boot. MITRE ATT&CK calls this **Inhibit System Recovery**, T1490, and lists the native tools used for it: `vssadmin.exe` and WMI to delete volume shadow copies, `wbadmin.exe` to delete the backup catalog, `bcdedit.exe` to turn off recovery at boot, `REAgentC.exe` and `diskshadow.exe`. [Malware types](../12_Threats_attacks_and_threat_modeling/12-05_malware-types.md) (Lesson 12.5) showed why these commands are among the most reliable warnings a defender gets, and [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9) built and measured a rule for them on hand-written test data.

This lesson runs the real thing. In a lab VM, an Atomic Red Team test deletes the shadow copies and turns off recovery as an administrator. You read what it left in Sysmon, run [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9)'s rule against those real command lines, and then apply the control ATT&CK lists under User Account Management: take away the rights. The same test, run by an ordinary user, fails, and the detection still sees the attempt.

## Before you start

This lesson builds on these:

- Standard users, administrators, UAC and integrity levels, from [Windows identity: users, SIDs and tokens](../07_Windows/07-02_windows-identity.md) (Lesson 7.2).
- How ransomware destroys recovery options before encrypting, and the first `vssadmin`/`wbadmin`/`bcdedit` filter, from [Malware types](../12_Threats_attacks_and_threat_modeling/12-05_malware-types.md) (Lesson 12.5).
- RULE3, the extended recovery-interference rule, and how to test a rule on labeled data, from [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9).
- Atomic Red Team and the rules for safe runs (isolated, snapshotted VM; read every test; revert afterward), from [Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5).

The tests in this lesson delete the VM's shadow copies and change its boot configuration. Run them only in a lab VM you've snapshotted, never on your own PC, and revert the snapshot afterward. If you have no Windows VM, Try it Parts 1 and 2 use the run's events as supplied data in WSL.

If you switched the Windows hypervisor off to speed up VirtualBox, switch it back on and restart before Try it Parts 1 and 2, which run in WSL. The note in [Lateral movement with remote services](C-07_lateral-movement-with-remote-services.md) (Lesson C.7) (Before you start) has the command and what it costs.

## What you'll be able to do

- Read the T1490 atomic tests and plan a run, including a prerequisite that doesn't work on a Windows client.
- Run shadow-copy deletion and the recovery change as an administrator in a lab VM and confirm the effect.
- Find the trail in Sysmon process-creation events and run [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9)'s RULE3 against the real command lines.
- Show that the same tests fail for an ordinary user, and use the integrity level to tell a failed attempt from a successful one.
- Name what a command-line rule can't see, such as a command passed to a program on its input.

## Deleting shadow copies and recovery settings in a lab and the trail it leaves

### The problem

Northstar's file server and a few workstations keep volume shadow copies so staff can restore yesterday's version of a file. If ransomware reached one of those machines, would the shadow copies survive? And what would the SOC see in the minutes before the encryption started?

### The tests, read before running

[Malware types](../12_Threats_attacks_and_threat_modeling/12-05_malware-types.md) (Lesson 12.5) defined a volume shadow copy: a point-in-time snapshot Windows keeps for restoring earlier versions of files. This lesson uses two T1490 atomic tests:

- **Test 1, "Windows - Delete Volume Shadow Copies":** runs `vssadmin.exe delete shadows /all /quiet` from a command prompt. Its definition sets `elevation_required: true`. Its prerequisite is that a shadow copy exists, and its way of making one is `vssadmin.exe create shadow /for=c:`, which the test's own description says "only works on Windows Server or Windows 8".
- **Test 4, "Windows - Disable Windows Recovery Console Repair":** runs `bcdedit.exe /set {default} bootstatuspolicy ignoreallfailures` and `bcdedit.exe /set {default} recoveryenabled no`, also elevated, with a cleanup that sets them back to `DisplayAllFailures` and `yes`.

Both tests need administrator rights, and that's the point of the pair: the first half shows what an attacker with admin rights does; the second half shows what happens without them. Microsoft's BCDEdit page says modifying boot configuration data requires administrative privileges.

### Worked example: the attack as an administrator

The run was on November 26, 2026 in the Win11-Eval lab VM (Windows 11, domain NSLAB, Sysmon installed, network cable disconnected, snapshot taken first; times are the VM's clock). The administrator window was opened with Run as administrator and the domain administrator's password at the UAC prompt; Jordan Lee's (`jlee`) PowerShell window from the persistence lesson stayed open as the ordinary user. Invoke-AtomicRedTeam was installed for Jordan, so the administrator window loaded it from Jordan's module folder:

**Windows PowerShell**

```powershell
# Let scripts and modules run in this window only
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force
# Add jlee's module folder to this session's module path, then load the framework
$env:PSModulePath += ';C:\Users\jlee\Documents\WindowsPowerShell\Modules'; Import-Module invoke-atomicredteam
# Show the two tests, then check test 1's prerequisites
Invoke-AtomicTest T1490 -TestNumbers 1,4 -ShowDetailsBrief; Invoke-AtomicTest T1490 -TestNumbers 1 -CheckPrereqs
```

```text
T1490-1 Windows - Delete Volume Shadow Copies
T1490-4 Windows - Disable Windows Recovery Console Repair
CheckPrereq's for: T1490-1 Windows - Delete Volume Shadow Copies
Prerequisites not met: T1490-1 Windows - Delete Volume Shadow Copies
        [*] Create volume shadow copy of C:\ . This prereq command only works on Windows Server or Windows 8.
```

The VM had no shadow copy. `-GetPrereqs` ran the test's `vssadmin.exe create shadow /for=c:` and Windows 11's `vssadmin` answered `Error: Invalid command.` and printed the commands it does support: Delete Shadows, five List commands and Resize ShadowStorage. There's no Create on this client, which matches Microsoft's vssadmin page, where every command it lists is marked "Client and Server" and none of them is create. WMI can still make one: the `Win32_ShadowCopy` class has a `Create` method.

**Windows PowerShell**

```powershell
# Create a shadow copy of C: through WMI (vssadmin on Windows 11 has no create command)
Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{Volume='C:\'} | Format-Table ReturnValue,ShadowID -AutoSize
# Show it
vssadmin list shadows | Select-String 'Shadow Copy ID|creation time|Original Volume'
```

```text
ReturnValue ShadowID
----------- --------
          0 {C4C04F4E-F4E9-4214-BF0D-DD9D88C03C50}

  Contained 1 shadow copies at creation time: 11/26/2026 2:17:59 AM
     Shadow Copy ID: {c4c04f4e-f4e9-4214-bf0d-dd9d88c03c50}
        Original Volume: (C:)\\?\Volume{dde9b53d-909c-42cb-a0b8-c113fa0a6a6b}\
```

Then the attack, as the administrator:

**Windows PowerShell**

```powershell
# Test 1: delete every shadow copy, then list them
Invoke-AtomicTest T1490 -TestNumbers 1; vssadmin list shadows
# Test 4: turn off boot recovery, then read the two settings back
Invoke-AtomicTest T1490 -TestNumbers 4; bcdedit /enum '{default}' | Select-String 'recoveryenabled|bootstatuspolicy'
```

```text
Executing test: T1490-1 Windows - Delete Volume Shadow Copies
Exit code: 0
Done executing test: T1490-1 Windows - Delete Volume Shadow Copies

No items found that satisfy the query.

Executing test: T1490-4 Windows - Disable Windows Recovery Console Repair
The operation completed successfully.
The operation completed successfully.
Exit code: 0
Done executing test: T1490-4 Windows - Disable Windows Recovery Console Repair

recoveryenabled         No
bootstatuspolicy        IgnoreAllFailures
```

(`vssadmin` also printed its name and copyright lines, left out here.) The shadow copy made a minute earlier is gone, without a prompt, and `vssadmin delete shadows /all /quiet` printed nothing at all about it. Boot recovery is off. On a real machine this is the moment to act: the next stage is usually encryption.

### The trail

The `Get-Sysmon1` function from the persistence lesson lists Sysmon **process creation** events (Event ID 1) whose text matches a pattern. Searching for `vssadmin|bcdedit|wbadmin` returned the attack, but also everything the framework ran around it: the prerequisite check (`powershell.exe` running `vssadmin.exe list shadows | findstr "No items found ..."`), `findstr.exe` itself, the failed `vssadmin.exe create shadow`, and the lesson's own `vssadmin list shadows`. All of them ran as `NSLAB\Administrator` at **High** integrity. Listing is harmless; deleting isn't. A useful rule has to tell them apart, and [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9)'s RULE3 was built to do exactly that.

### Check your understanding

1. Why did the atomic test's prerequisite fail on Windows 11, and how was a shadow copy made instead?
2. After test 1, what did `vssadmin list shadows` print, and what does that tell you about the restore options left on the machine?
3. Why does a search for every `vssadmin` process make a poor alert?

## Detecting recovery deletion and taking away the rights it needs

### The problem

The SOC needs an alert that fires on the destructive commands and stays quiet for `list shadows`. The help desk wants something stronger than an alert: a configuration in which the same commands simply don't work for whoever the attacker gets in as.

### RULE3 against the real command lines

[Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9) measured RULE3 at 100 percent on its hand-written test set and warned that hand-written data isn't the world. Here it runs on the VM's own Sysmon events, as a PowerShell `-match` (case-insensitive, like the `"i"` flag in [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9)'s `jq`):

**Windows PowerShell**

```powershell
# RULE3 from the lesson Designing controls that work, unchanged
$RULE3 = 'vssadmin.*delete\s+shadows|shadowcopy.*delete|win32_shadowcopy.*(remove|rcim)|vssadmin.*resize\s+shadowstorage|wbadmin.*delete\s+(catalog|systemstatebackup|backup)|bcdedit.*(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)'
# Sysmon process creations in the last 30 minutes that RULE3 matches
Get-Sysmon1 'vssadmin|bcdedit|wbadmin|shadowcopy' 30 | Where-Object { $_.CommandLine -match $RULE3 } | Format-Table Time,User,Integrity,CommandLine -AutoSize -Wrap
```

```text
Time                  User                Integrity CommandLine
----                  ----                --------- -----------
11/26/2026 2:19:00 AM NSLAB\Administrator High      bcdedit.exe  /set {default} recoveryenabled no
11/26/2026 2:18:59 AM NSLAB\Administrator High      bcdedit.exe  /set {default} bootstatuspolicy ignoreallfailures
11/26/2026 2:18:59 AM NSLAB\Administrator High      "cmd.exe" /c bcdedit.exe /set {default} bootstatuspolicy ignoreallfailures &
                                                    bcdedit.exe /set {default} recoveryenabled no
11/26/2026 2:18:55 AM NSLAB\Administrator High      vssadmin.exe  delete shadows /all /quiet
11/26/2026 2:18:55 AM NSLAB\Administrator High      "cmd.exe" /c vssadmin.exe delete shadows /all /quiet
```

Five matches: each destructive command twice, once as the `cmd.exe /c` wrapper the framework used and once as the program itself (the two `bcdedit` settings share one wrapper). None of the noise matched: not the prerequisite check, not `findstr`, not `list shadows`, not the failed `create shadow`. On this run, RULE3 did on real events what [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9) measured on test data.

### The control: least privilege

ATT&CK's mitigations for T1490 include User Account Management (limit the accounts that can reach backups), Execution Prevention (application control for tools a system doesn't need, such as `diskshadow.exe`), Operating System Configuration (keep WinRE enabled) and Data Backup (keep backups off the system, protected from these methods). The first is the cheapest on a workstation: every one of these commands needs administrator rights, so an attacker who only has an ordinary user's session can't run them. That's least privilege, giving each account only the rights its work needs, applied to one technique: no standing local administrator rights for staff, as [Windows identity: users, SIDs and tokens](../07_Windows/07-02_windows-identity.md) (Lesson 7.2) recommended for everyday accounts, and separate admin accounts used only when needed.

First the administrator put things back: test 4's cleanup (it printed `recoveryenabled Yes` and `bootstatuspolicy DisplayAllFailures` afterward) and a fresh WMI shadow copy (`ReturnValue 0`, ID `{2ef168ea-d77a-40be-a646-093dd58b63bf}`), so the next attempt had something to destroy.

![Inhibiting recovery: as an administrator, vssadmin deletes the shadow copies and bcdedit turns recovery off, leaving Sysmon event 1 records that RULE3 separates from harmless listing; as an ordinary user the same commands can't run, which is why least privilege is the cheapest control.](assets/c-02-two-accounts.svg)

### Worked example: the same attack as an ordinary user

In Jordan's window, not elevated:

**Windows PowerShell**

```powershell
# Show who is running, then run both tests as this ordinary user
whoami; Invoke-AtomicTest T1490 -TestNumbers 1,4
```

```text
nslab\jlee
Executing test: T1490-1 Windows - Delete Volume Shadow Copies
Error: You don't have the correct permissions to run this command.  Please run this utility from a command
window that has elevated administrator privileges.
Exit code: 2
Done executing test: T1490-1 Windows - Delete Volume Shadow Copies
Executing test: T1490-4 Windows - Disable Windows Recovery Console Repair
The boot configuration data store could not be opened.
The boot configuration data store could not be opened.
Access is denied.
Access is denied.
Exit code: 1
Done executing test: T1490-4 Windows - Disable Windows Recovery Console Repair
```

Both failed. Back in the administrator window, check that the control held and that the detection still works:

**Windows PowerShell**

```powershell
# The shadow copy should still exist and recovery should still be on
vssadmin list shadows | Select-String 'Shadow Copy ID'; bcdedit /enum '{default}' | Select-String 'recoveryenabled'
# RULE3 over the last 10 minutes
Get-Sysmon1 'vssadmin|bcdedit' 10 | Where-Object { $_.CommandLine -match $RULE3 } | Format-Table Time,User,Integrity,CommandLine -AutoSize -Wrap
```

```text
      Shadow Copy ID: {2ef168ea-d77a-40be-a646-093dd58b63bf}
recoveryenabled         Yes

Time                  User                Integrity CommandLine
----                  ----                --------- -----------
11/26/2026 2:22:16 AM NSLAB\jlee          Medium    bcdedit.exe  /set {default} recoveryenabled no
11/26/2026 2:22:16 AM NSLAB\jlee          Medium    bcdedit.exe  /set {default} bootstatuspolicy ignoreallfailures
11/26/2026 2:22:16 AM NSLAB\jlee          Medium    "cmd.exe" /c bcdedit.exe /set {default} bootstatuspolicy ignoreallfailures &
                                                    bcdedit.exe /set {default} recoveryenabled no
11/26/2026 2:22:16 AM NSLAB\jlee          Medium    vssadmin.exe  delete shadows /all /quiet
11/26/2026 2:22:16 AM NSLAB\jlee          Medium    "cmd.exe" /c vssadmin.exe delete shadows /all /quiet
11/26/2026 2:19:00 AM NSLAB\Administrator High      bcdedit.exe  /set {default} recoveryenabled no
```

(The table went on with the administrator's four other lines from earlier.) The shadow copy and the recovery setting survived. The detection fired anyway, because Sysmon logs a process when it starts, not when it succeeds. That's what you want: an ordinary user typing `vssadmin delete shadows` is still someone trying to destroy recovery, and it's worth an analyst's time. The integrity level column sets the urgency:

- **Medium or Low:** the command ran without administrator rights and, for these commands, failed.
- **High:** it ran elevated and probably worked.
- **System:** it ran as the machine itself. System services get this level, and so does a scheduled task or a remote tool that runs as `NT AUTHORITY\SYSTEM`. Treat System as at least as urgent as High.

This run has no System line, because nobody ran the tests as a service. Your alert must expect one all the same. Page for every match whose level is **not** Medium or Low, rather than for High alone: then System pages someone, and so does a level you didn't think of.

After the run, the VM was reverted to its pre-run snapshot.

### What the rule can't see

A rule on command lines sees only what's on the command line.

ATT&CK's T1490 page gives `diskshadow delete shadows all` as one way to delete shadow copies, and the atomic for it (test 13 in the current file) runs `"delete shadows all" | diskshadow.exe`: the instruction goes to `diskshadow.exe` on its input, so the `diskshadow.exe` process's own command line carries nothing to match. The Windows 11 lab VM has no `diskshadow.exe` in `System32` or `SysWOW64`, so a second run on November 27, 2026 used the lab's Windows Server 2025 member server, as its administrator, with a shadow copy made first by the test's own prerequisite command (`vssadmin.exe create shadow /for=c:`).

Test 13's command printed `Number of shadow copies deleted: 1`. Sysmon recorded the `diskshadow.exe` process with the command line `"C:\WINDOWS\system32\diskshadow.exe"` and nothing after it. RULE3 missed that line, and it missed the PowerShell line that sent the instruction too, because RULE3 has no `diskshadow` pattern at all. Test 5's command (`Get-WmiObject Win32_Shadowcopy | ForEach-Object {$_.Delete();}`) deleted a second shadow copy, and RULE3 matched its PowerShell line. Both commands were started as `powershell.exe -NoProfile -Command "& {...}"` from an administrator's PowerShell window, not through Invoke-AtomicTest, which isn't installed on the server.

And least privilege only works while the attacker doesn't have an administrator account; in [Malware types](../12_Threats_attacks_and_threat_modeling/12-05_malware-types.md) (Lesson 12.5)'s ransomware pattern the attacker spends days gaining privileges, aiming for domain admin and the backup servers, before this step. So the control here buys time and the detection buys warning, and neither replaces backups kept off the machine, which is ATT&CK's Data Backup mitigation and the subject of [Backups, RTO and RPO](../13_Security_architecture_and_resilience/13-05_backups.md) (Lesson 13.5).

### After you close it: what a real alert sets off

Deleting shadow copies is often one of the last steps before the files are encrypted, so a real alert can't wait for a full investigation. This lab didn't run the response. In a real case, do it in this order:

1. **Isolate the machine at once, and leave it on.** Minutes count here. Isolate every other machine with the same alert too.
2. **Save the evidence.** Copy the memory, the running processes, the Security and Sysmon logs, and the program that started the commands. Copying memory takes time, and the account still works from other machines. So let a second person do step 3 now. If you're alone, disable the account first, then copy. That changes nothing on this machine.
3. **Disable the administrator account that ran the commands, then set a new password.** It comes before all other accounts, because it can do the same on the next machine. First make sure a second administrator can sign in, from a clean machine. If the commands ran as SYSTEM, ask which account gave the intruder those rights. An administrator can also have copied the passwords and hashes of everybody who signed in on that machine. Treat those accounts as stolen too: [Credential dumping from LSASS](C-03_credential-dumping-from-lsass.md) (Lesson C.3) has the list.
4. **End that account's sessions** on every server and workstation it reached.
5. **Close the other ways in.** Look for new accounts, tasks, services and remote access tools. Check that the backups are still there and out of that account's reach. Plan to rebuild the machine.
6. **Search for past use.** Run RULE3 over every machine's events, and list where the account signed in during the last days. This step comes late in an attack, so the break-in is probably older than the alert.

[Containment decisions](../16_Incident_response/16-03_containment.md) (Lesson 16.3) teaches how to choose between acting now and acting all at once. [Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5) teaches how to restore from a backup you can trust.

### Check your understanding

4. RULE3 matched five lines for two destructive actions. Where did the extra lines come from, and would you alert on all five?
5. Jordan's attempts failed, yet the detection fired on them. Why, and which column tells you they failed?
6. Name one way to delete shadow copies that RULE3, applied to process command lines, would miss.

## Common mistakes

**Trusting an atomic test's prerequisite on a client.** The T1490 prerequisite uses `vssadmin create shadow`, which Windows 11's `vssadmin` doesn't have. Read the prerequisite and its notes before the run, and plan another way to set up the test.

**Treating shadow copies as backups.** Anything that runs as an administrator on the machine can delete them in one quiet command. Backups that count are kept off the system.

**Alerting on every vssadmin or bcdedit process.** Listing shadow copies and reading boot settings are everyday admin work. Alert on the destructive arguments, as RULE3 does.

**Dropping failed attempts from the alert, or paging for High only.** A user without rights who tries to delete shadow copies is still an intruder or a test. Keep the alert, and use the integrity level to set its urgency. A command that runs as `NT AUTHORITY\SYSTEM` has the level System, not High. A filter for High drops it, and that's the case you most need to hear about. Page for everything that isn't Medium or Low.

**Calling least privilege a complete fix.** It stops a standard user's session. It does nothing once the attacker has an administrator's credentials, which is how ransomware operators usually reach this step.

## Try it

This exercise takes about 40 minutes. Parts 1 and 2 run in WSL as your ordinary user, in the folder `~/mClab/recovery`, and use `jq` (from [Malware types](../12_Threats_attacks_and_threat_modeling/12-05_malware-types.md) (Lesson 12.5)). Part 3 is optional and needs a Windows lab VM.

**Part 1: Run RULE3 on the lab's events**

Purpose: reproduce the worked example's detection on the run's own command lines, noise included.

Do: these are ten process events from the run (user, integrity and command line copied from the Sysmon output), as JSON lines. The eleventh, at 02:30:41, is a made-up sample: the same deletion run as `NT AUTHORITY\SYSTEM`, which this lab didn't do.

**Linux**

```bash
# Make the folder and move into it
mkdir -p ~/mClab/recovery && cd ~/mClab/recovery
# Write ten process events from the lab run and one made-up SYSTEM line
cat > run.jsonl <<'EOF'
{"time":"02:16:17","user":"NSLAB\\Administrator","integrity":"High","cmd":"\"powershell.exe\" & {if(!(vssadmin.exe list shadows | findstr \\\"No items found that satisfy the query.\\\")) { exit 0 } else { exit 1 }}"}
{"time":"02:16:18","user":"NSLAB\\Administrator","integrity":"High","cmd":"\"C:\\Windows\\system32\\vssadmin.exe\" list shadows"}
{"time":"02:17:13","user":"NSLAB\\Administrator","integrity":"High","cmd":"\"powershell.exe\" & {vssadmin.exe create shadow /for=c:}"}
{"time":"02:18:55","user":"NSLAB\\Administrator","integrity":"High","cmd":"\"cmd.exe\" /c vssadmin.exe delete shadows /all /quiet"}
{"time":"02:18:55","user":"NSLAB\\Administrator","integrity":"High","cmd":"vssadmin.exe  delete shadows /all /quiet"}
{"time":"02:18:59","user":"NSLAB\\Administrator","integrity":"High","cmd":"bcdedit.exe  /set {default} bootstatuspolicy ignoreallfailures"}
{"time":"02:19:00","user":"NSLAB\\Administrator","integrity":"High","cmd":"bcdedit.exe  /set {default} recoveryenabled no"}
{"time":"02:22:16","user":"NSLAB\\jlee","integrity":"Medium","cmd":"vssadmin.exe  delete shadows /all /quiet"}
{"time":"02:22:16","user":"NSLAB\\jlee","integrity":"Medium","cmd":"bcdedit.exe  /set {default} bootstatuspolicy ignoreallfailures"}
{"time":"02:22:16","user":"NSLAB\\jlee","integrity":"Medium","cmd":"bcdedit.exe  /set {default} recoveryenabled no"}
{"time":"02:30:41","user":"NT AUTHORITY\\SYSTEM","integrity":"System","cmd":"vssadmin.exe  delete shadows /all /quiet"}
EOF
# Keep RULE3 from Designing controls that work in a variable
RULE3='vssadmin.*delete\s+shadows|shadowcopy.*delete|win32_shadowcopy.*(remove|rcim)|vssadmin.*resize\s+shadowstorage|wbadmin.*delete\s+(catalog|systemstatebackup|backup)|bcdedit.*(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)'
# Print the events RULE3 matches (case-insensitive)
jq -r --arg re "$RULE3" 'select(.cmd | test($re; "i")) | [.time, .user, .integrity, .cmd] | join("  ")' run.jsonl
```

```text
02:18:55  NSLAB\Administrator  High  "cmd.exe" /c vssadmin.exe delete shadows /all /quiet
02:18:55  NSLAB\Administrator  High  vssadmin.exe  delete shadows /all /quiet
02:18:59  NSLAB\Administrator  High  bcdedit.exe  /set {default} bootstatuspolicy ignoreallfailures
02:19:00  NSLAB\Administrator  High  bcdedit.exe  /set {default} recoveryenabled no
02:22:16  NSLAB\jlee  Medium  vssadmin.exe  delete shadows /all /quiet
02:22:16  NSLAB\jlee  Medium  bcdedit.exe  /set {default} bootstatuspolicy ignoreallfailures
02:22:16  NSLAB\jlee  Medium  bcdedit.exe  /set {default} recoveryenabled no
02:30:41  NT AUTHORITY\SYSTEM  System  vssadmin.exe  delete shadows /all /quiet
```

Expected: eight lines, none of the first three (the prerequisite check, the listing and the failed create). Now split the alert in two with a second condition in the `select`: one list to page someone for at 3 a.m., one for a ticket the same day. Run it and check that every one of the eight lines is in one of your lists, the SYSTEM line too.

If it differs: if every line prints, `RULE3` is empty, because an empty pattern matches everything: set it in the same shell. If jq says `$re is not defined`, the `--arg re` part is missing.

**Part 2: Variants the rule hasn't met**

Purpose: test RULE3 on two more T1490 procedures from the atomic file, written the way Sysmon recorded the framework's PowerShell tests in this run (`"powershell.exe" & {...}`).

Do:

**Linux**

```bash
# Move into the lab folder
cd ~/mClab/recovery
# Write two variants built from the T1490 atomic tests 5 and 13, in the form the framework starts PowerShell tests
cat > variants.jsonl <<'EOF'
{"test":"5","cmd":"\"powershell.exe\" & {Get-WmiObject Win32_Shadowcopy | ForEach-Object {$_.Delete();}}"}
{"test":"13","cmd":"\"powershell.exe\" & {\"delete shadows all\" | diskshadow.exe}"}
EOF
# Print each variant with MATCH or miss under RULE3
jq -r --arg re "$RULE3" '[.test, (if (.cmd | test($re; "i")) then "MATCH" else "miss" end)] | join("  ")' variants.jsonl
```

```text
5  MATCH
13  miss
```

Expected: test 5 matches (`shadowcopy.*delete` covers `Win32_Shadowcopy | ... .Delete(`) and test 13 is missed. Write one pattern to add to RULE3 for test 13, then answer: when your new pattern catches the PowerShell line, what does the `diskshadow.exe` process's own command line look like, and why doesn't a rule on it help?

If it differs: if `RULE3` is empty in this shell (a new terminal), every line prints `MATCH`, because an empty pattern matches everything. Set it again from Part 1 first.

**Part 3: Run the pair yourself (optional, Windows lab VM)**

Purpose: reproduce the pair in your own isolated VM.

Do: in a snapshotted Windows 11 lab VM with Sysmon and Invoke-AtomicRedTeam ([Testing detections with adversary emulation](../15_Detection_engineering/15-05_adversary-emulation.md) (Lesson 15.5)), network disconnected, run the worked examples in order: the administrator window's checks, the WMI shadow copy, tests 1 and 4, the RULE3 query, test 4's cleanup and a new shadow copy, then both tests in an ordinary user's window, then the final check. Revert the snapshot afterward.

Expected: the same shape as the lesson: the shadow copy deleted and recovery off as administrator; access errors as the ordinary user, with the shadow copy and recovery setting intact; RULE3 listing both sets, High and Medium (nothing in this run runs as SYSTEM). Your IDs and times will differ.

If it differs: if the administrator window can't find `Invoke-AtomicTest`, the module path line points at the wrong user's folder; use the account that installed the framework.

## Summary

- T1490 deletes the local recovery options (shadow copies, backup catalog, boot recovery) before ransomware encrypts, using built-in tools.
- The atomic T1490 test 1 prerequisite uses `vssadmin create shadow`, which Windows 11's `vssadmin` doesn't support; WMI's `Win32_ShadowCopy` Create works.
- As an administrator, tests 1 and 4 deleted the shadow copy and turned boot recovery off, with no prompt and almost no output.
- [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9)'s RULE3 matched every destructive command line in the real Sysmon events and none of the listing and prerequisite noise.
- Run as an ordinary user, the same tests failed with permission errors, and the shadow copy and recovery setting survived: least privilege is the control.
- Sysmon logs failed attempts too; the integrity level sets the urgency: Medium or Low means no administrator rights, High means elevated, System means it ran as the machine. Page for every match that isn't Medium or Low.
- Command-line rules miss instructions passed on a program's input, such as `diskshadow`, and least privilege fails once admin credentials are stolen, so keep backups off the machine.
- A real alert means isolating the machine at once, because encryption may come next, then closing the administrator account that ran the commands.

### Key terms

- **Inhibit System Recovery:** ATT&CK technique T1490: deleting or turning off the features a system uses to recover, such as shadow copies, backup catalogs and boot repair.
- **Process creation:** The event Sysmon records as Event ID 1 when a program starts, with its command line, user and integrity level.

## Check your answers

1. **The prerequisite runs `vssadmin create shadow`, and Windows 11's `vssadmin` has no create command** (it answered "Invalid command" and listed the seven it supports). The shadow copy was made through WMI instead, with `Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create`.
2. **"No items found that satisfy the query."** Every shadow copy was gone, so the machine had no local earlier versions left to restore from.
3. **Most `vssadmin` processes are harmless**, such as listing shadow copies or the prerequisite check, and the run produced several of them as the administrator. An alert on all of them buries the one destructive line; alert on the destructive arguments instead.
4. **The framework ran each command through `cmd.exe /c`, so Sysmon logged the wrapper and the program it started.** One test's two `bcdedit` commands share a wrapper, which gives five lines for three commands. Alert once per action, for example on the program's own line or grouped by user and time, so analysts see one alert per attempt.
5. **Sysmon logs a process when it starts, whether or not it then succeeds,** so the command line is there even when the program refuses to run. The **integrity level** column shows Medium, an unelevated session, which for these commands means they failed. High (elevated) and System (a service or anything else that runs as the machine) mean they probably worked.
6. For example: **`diskshadow` reading `delete shadows all` from its input,** which leaves no destructive text on `diskshadow.exe`'s own command line; or any method using a program or API whose name RULE3 doesn't know.

**Try it answers.**

1. Part 1: eight lines print: the administrator's four (the `vssadmin` wrapper and three commands), Jordan's three attempts and the made-up SYSTEM line. The file leaves out the other `cmd.exe` wrapper lines a real host would add. Page someone for every match that isn't Medium or Low: change the `select` to `select((.cmd | test($re; "i")) and .integrity != "Medium" and .integrity != "Low")`, and five lines print, the administrator's four and the SYSTEM one. Mind the extra parentheses around the first test: without them jq looks for `.integrity` inside the command text and stops with an error. The commands on those five lines ran with the rights they need and, as the worked example showed, such a command deletes the shadow copy. A filter for `"High"` alone prints four and drops the SYSTEM line without a word. Jordan's Medium lines still deserve a ticket the same day, because someone in Jordan's session is trying to destroy recovery.
2. Part 2: test 5 printed `MATCH` and test 13 `miss`. A pattern such as `diskshadow` (or `delete\s+shadows\s+all`) added to RULE3 with `|` catches the PowerShell line. The `diskshadow.exe` process itself showed only its own path with no arguments when the lab ran the test on its member server, because its instruction arrived on its input, so a rule on that process can only say "diskshadow ran", not what it did. Seeing the parent's command line, or using application control to stop `diskshadow.exe` where it isn't needed (ATT&CK's Execution Prevention mitigation), covers it better.
3. Part 3: the shape should match the worked examples; IDs and times will be your own.

## Sources and further reading

Sources and facts checked as of November 27, 2026. The lab run was on November 26, 2026 in the course's Win11-Eval VM (Windows 11; its registry read DisplayVersion 26H2, build 26300.9711; Windows PowerShell 5.1, domain NSLAB, Sysmon from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5)'s setup); every output above is copied from its screenshots. Tests 5 and 13 were run on November 27, 2026 on the lab's member server NSLAB-SRV01 (Windows Server 2025 Standard Evaluation, build 26100, Sysmon v15.22), as its local administrator.

- MITRE ATT&CK, [Inhibit System Recovery, T1490](https://attack.mitre.org/techniques/T1490/) (Enterprise ATT&CK v20.1 data, version 1.6 of the technique): the native tools (`vssadmin`, WMI, `wbadmin`, `bcdedit`, `REAgentC`, `diskshadow`) and the mitigations Execution Prevention, Operating System Configuration, User Account Management and Data Backup.
- Red Canary, [Atomic Red Team T1490](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1490/T1490.yaml) (fetched November 22, 2026, SHA-256 6c9e94ae...cd7d): test 1 and its prerequisite note, test 4 and its cleanup, test 5 (WMI with PowerShell) and test 13 (Diskshadow).
- Microsoft Learn, [vssadmin](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/vssadmin): the commands available on client and server.
- Microsoft Learn, [BCDEdit command-line options](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/bcdedit-command-line-options): administrative privileges are required to modify boot configuration data.
- Microsoft Learn, [Mandatory Integrity Control](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control) (read January 1, 2027): the four integrity levels, low, medium, high and system, and that system services receive system integrity.
- Microsoft Learn, [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon): Event ID 1, process creation with the full command line.

---

Previous: [Persistence with scheduled tasks](C-01_persistence-with-scheduled-tasks.md) (Lesson C.1)

[Elective C overview](00_Module_overview.md)

Next: [Credential dumping from LSASS](C-03_credential-dumping-from-lsass.md) (Lesson C.3)

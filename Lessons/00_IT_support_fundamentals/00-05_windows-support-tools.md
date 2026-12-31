# Lesson 0.5: Windows support tools

Module 0: IT support fundamentals · about 75 minutes · status: reviewed · facts checked 2026-11-28

## Why this matters

Most help desk tickets end up on a Windows PC, and the technician's first job is to see what that PC is doing: which version of Windows it runs, what is eating the processor, what Windows itself wrote down when things went wrong, and whether its own system files are intact. Windows ships the tools for all of this. Knowing which one answers which question is what turns "it's slow" into a ticket with evidence in it.

CompTIA's A+ Core 2 exam (220-1202) gives this its largest domain: Operating Systems is 28 percent of the exam. Three of its objectives matter here.

Objective 1.4 lists the Windows tools:

- Task Manager (Services, Startup, Performance, Processes, Users)
- Microsoft Management Console snap-ins: Event Viewer (`eventvwr.msc`), Disk Management, Task Scheduler, Device Manager (`devmgmt.msc`), Certificate Manager, Local Users and Groups, Performance Monitor and Group Policy Editor
- Additional tools such as System Information (`msinfo32.exe`), Resource Monitor (`resmon.exe`), System Configuration (`msconfig.exe`), Disk Cleanup, Disk Defragment and Registry Editor

Objective 1.5 lists command-line tools, including `hostname`, `whoami`, `winver`, `chkdsk`, `sfc`, `gpupdate` and `gpresult`. Objective 3.1 lists the Windows problems they are used on, among them degraded performance, applications crashing, services not starting, slow profile load and time drift.

This lesson covers the tools a level 1 technician uses most: the ones that show what is happening, and the few repair tools that are safe to run on one person's PC. Module 7 teaches the security side of the same places (processes, services, logs and permissions), and this lesson points there rather than repeating it.

## Before you start

You need [A troubleshooting method](00-02_troubleshooting-method.md) (Lesson 0.2): these tools are how you gather information (step 1) and test a theory (step 3), and its rules on changes and when to stop still apply.

Every output in this lesson was captured on November 28, 2026 on the course's lab PC: a Windows 11 Pro virtual machine named STUDENT, signed in as the domain user `jlee`, with a separate Administrator window where the lesson says so. Your PC will show different names and numbers. The Try it uses only a normal (not Administrator) window, so it changes nothing.

Northstar's rules on which repairs level 1 may run are made up for this course.

## What you'll be able to do

- Fill a ticket's device fields from hostname, whoami, winver, systeminfo and System Information.
- Use Task Manager's pages to find what is using the processor, memory, disk or network, and what starts at sign-in.
- Read the System log for errors and warnings, and connect them to a user's symptom.
- Run DISM, sfc and chkdsk checks in an Administrator window and read their results, and refresh Group Policy with gpupdate.

## Seeing what a PC is doing: Task Manager, Event Viewer and system information

### The problem

At 09:05 a user calls: "My mapped drives didn't come back this morning, and the PC feels slow." The technician could start clicking around, or could ask Windows. Windows has already counted what is using the processor, written down every service that failed and every time it couldn't reach a server, and recorded exactly which version of Windows the PC runs. The skill is knowing where each of those answers lives.

### The device fields

[The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1)'s ticket has a device field: the asset tag, the model, the operating system and its version. Windows answers most of it in one window. On the lab PC, in a normal PowerShell window:

**Windows PowerShell**

```powershell
# Show the PC's name, the signed-in account, its sign-in name, and the systeminfo lines a ticket needs
hostname; whoami; whoami /upn; systeminfo | Select-String "^OS Name","^OS Version","^System Manufacturer","^System Model","^Total Physical Memory","^Domain"
```

```text
Student
nslab\jlee
jlee@ad.lab.test

OS Name:                   Microsoft Windows 11 Pro
OS Version:                10.0.26300 N/A Build 26300
System Manufacturer:       innotek GmbH
System Model:              VirtualBox
Total Physical Memory:     4,077 MB
Domain:                    ad.lab.test
```

`hostname` prints the computer's name, `whoami` the domain and user signed in, and `whoami /upn` the user principal name, the email-style sign-in name. Microsoft's systeminfo page describes it as displaying detailed configuration information about a computer and its operating system. The manufacturer and model here are VirtualBox's because the lab PC is a virtual machine; on a real laptop they name the maker and model, which is what you need to find its manual and drivers.

Two windows give the same facts with less typing. `winver` opens About Windows, which on the lab PC said "Version 26H2 (OS Build 26300.9711)": the version name and the full build number, which the update history and Microsoft's release notes use. `msinfo32` opens **System Information**; its System Summary on the lab PC listed OS Name, Version, System Name STUDENT, the processor (Intel Core i9-9900K, 2 cores given to the VM), BIOS Mode UEFI and Secure Boot State On, with Hardware Resources, Components and Software Environment below for deeper questions.

### Task Manager

**Task Manager** shows what is running now and how much of the PC each thing uses. Run `taskmgr` to open it. On the lab PC (Windows 11, November 2026) it opened on the Processes page, and its left bar had seven pages:

| Page | What it answers |
|---|---|
| Processes | What is running, grouped into Apps and Background processes, with CPU, Memory, Disk and Network columns and an End task button |
| Performance | How busy the CPU, memory, disks and network are overall, with the hardware's names |
| App history | Resource use of apps since a date, for the current user |
| Startup apps | What starts when you sign in, with Publisher, Status (Enabled or Disabled) and Startup impact |
| Users | Who is signed in and what each uses |
| Details | Every process by name with its PID (process ID), status and user name |
| Services | Every service with its PID, description, status and group, and Start, Stop and Restart |

For a "slow" ticket, sort the Processes page by the column that is high. On the lab PC the Performance page showed memory at 2.1 of 4.0 GB (52%), and the largest memory figure in the visible part of the Processes list was the Microsoft Defender antimalware process at 187.3 MB, an expected cost of antivirus. For a "slow to start" ticket, the Startup apps page shows what runs at sign-in and how much each slows it. On the lab PC OneDrive was Enabled with High impact, and Copilot, Microsoft Teams and Terminal were Disabled. Disabling a startup app the user doesn't need is a change level 1 can usually make on one person's PC, with the user's agreement and a note in the ticket ([A troubleshooting method](00-02_troubleshooting-method.md) (Lesson 0.2)'s change rules).

Two security habits matter here. Ending a task loses whatever the program hadn't saved, so ask first. And a process or startup item that nobody recognizes, or one with a name that looks like a Windows component but runs from an odd folder, isn't yours to end or remove: write down its name and PID, and hand the ticket to the security team, as [A troubleshooting method](00-02_troubleshooting-method.md) (Lesson 0.2)'s "when the method stops" says. [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4) teaches how to judge a process by its parent and its path.

### Event Viewer and the System log

Windows writes events to logs as things happen: a service starts or fails, a driver loads, the PC can't reach a domain controller. **Event Viewer** (eventvwr.msc) is the window that shows them. On the lab PC it opened with Custom Views, Windows Logs, Applications and Services Logs and Subscriptions in its left tree. The System log, under Windows Logs, is where Windows itself reports problems with drivers, services and the network.

Each event has a level. Microsoft's event schema defines the levels as 1 Critical, 2 Error, 3 Warning, 4 Informational and 5 Verbose. The same log can be read from PowerShell, which is faster when you know what you want. Here are the newest eight System events on the lab PC, a few seconds after it started:

**Windows PowerShell**

```powershell
# Show the newest 8 events in the System log with their time, ID, level and source
Get-WinEvent -LogName System -MaxEvents 8 | Format-Table TimeCreated, Id, LevelDisplayName, ProviderName -AutoSize
```

```text
TimeCreated              Id LevelDisplayName ProviderName
-----------              -- ---------------- ------------
11/28/2026 11:16:50 AM   16 Information      Microsoft-Windows-Kernel-General
11/28/2026 11:16:36 AM 10016 Warning          Microsoft-Windows-DistributedCOM
11/28/2026 11:16:36 AM 10016 Warning          Microsoft-Windows-DistributedCOM
11/28/2026 11:16:36 AM 10016 Warning          Microsoft-Windows-DistributedCOM
11/28/2026 11:16:30 AM 1129 Error            Microsoft-Windows-GroupPolicy
11/28/2026 11:16:30 AM 1129 Error            Microsoft-Windows-GroupPolicy
11/28/2026 11:16:21 AM   16 Information      Microsoft-Windows-Kernel-General
11/28/2026 11:16:16 AM   16 Information      Microsoft-Windows-Kernel-General
```

Most of a busy log is information and harmless warnings. Filtering to levels 1 and 2 (Critical and Error) keeps the ones worth reading, and adding the Message column says what went wrong.

### Device Manager

**Device Manager** (devmgmt.msc) lists every piece of hardware Windows knows about, grouped into categories such as Network adapters, Display adapters, Keyboards and Universal Serial Bus controllers. Opened by a standard user on the lab PC, it first said: "You are logged on as a standard user. You can view device settings in Device Manager, but you must be logged on as an administrator to make changes." Microsoft's support page on updating drivers says that drivers mostly arrive through Windows Update, that Device Manager can update, reinstall (uninstall the device and restart) or roll back a driver, and that rolling back needs administrator permissions. It also says to avoid downloading drivers from any website other than the device manufacturer's. A device that stopped working right after an update is the classic case for a rollback.

### Worked example: the drives that didn't come back

The 09:05 call above is a story, and the course reproduced it on the lab PC, which had started while its domain controller was turned off. That's why the lab's event times are later than 09:05. The technician filtered the System log to Critical and Error:

**Windows PowerShell**

```powershell
# Show the newest 6 Critical (1) and Error (2) events in the System log, with their messages
Get-WinEvent -FilterHashtable @{LogName="System"; Level=1,2} -MaxEvents 6 | Format-Table TimeCreated, Id, ProviderName, Message -AutoSize -Wrap
```

```text
11/28/2026 11:14:44 AM  5719 NETLOGON   This computer was not able to set up a secure
                                        session with a domain controller in domain NSLAB
                                        due to the following:
                                        We can't sign you in with this credential because
                                        your domain isn't available. ...
```

(Shortened: the list held more lines, including the two GroupPolicy 1129 errors from the first output and two BitLocker-Driver 24641 errors.)

NETLOGON 5719 says the PC couldn't reach a domain controller for NSLAB at 11:14, and the GroupPolicy 1129 errors two minutes later point the same way. Drive mappings can be set by a sign-in script or by Group Policy (A+ objective 2.2 lists assigning log-in scripts and applying Group Policy among Active Directory tasks), so the symptom and the log agree: this isn't a broken PC, it's a PC that couldn't reach its domain controller. The user could still sign in (in the lab run, `jlee` signed in while the domain controller was off), which is why only the drives looked wrong. The next steps are network checks ([Network problems from the help desk chair](00-06_help-desk-network.md) (Lesson 0.6)) and, if several PCs report the same problem, an S1 ticket for level 2. The ticket's progress note quotes the event ID, the source and the time; that line saves level 2 ten minutes.

### Check your understanding

1. Which command prints the operating system's name and version in the PowerShell window, and which command opens a window with the full build number?
2. A user says their PC takes four minutes to be usable after sign-in. Which Task Manager page do you open first, and what do you look at?
3. You see one process you don't recognize using most of the network. What do you do with it?

## Repair and policy tools: DISM, sfc, chkdsk and gpupdate

### The problem

10:30. Another user's PC shows odd errors in several Windows features, and a settings page closes itself. A colleague suggests reinstalling Windows. Before you try anything that drastic, use the tools Windows has for checking its own files and its own disk, and a tool that re-applies the organization's settings. They are quick, and on a healthy PC they say so plainly.

### An Administrator window

These tools change, or can change, Windows itself, so they need an elevated window ("Run as administrator"). A+ objective 2.2 contrasts this with a standard user. On the lab PC, running `Start-Process powershell -Verb RunAs` from the normal window brought up User Account Control (UAC). Jordan Lee (`jlee`) is a standard user, so UAC asked for an administrator's user name and password. A technician typed them, and the new window's title read "Administrator: Windows PowerShell". *Windows permissions* explains UAC. Close an Administrator window when you are done with it.

### DISM and sfc: Windows checks its own files

The **System File Checker** (sfc) checks Windows' protected system files. Microsoft's command reference lists `/scannow`, which "scans the integrity of all protected system files and repairs files with problems when possible", and `/verifyonly`, which scans "without performing repairs". Microsoft's support article says `sfc /scannow` replaces corrupted files with a cached copy, and tells you to run DISM (Deployment Image Servicing and Management) first, because "DISM provides the files required to repair your corrupted files." DISM works on the **component store**, the place inside the Windows image where Windows keeps its own copies of system components. Its repair command is `DISM.exe /Online /Cleanup-image /Restorehealth`, which by default uses Windows Update as the source. Neither of its two checks repairs anything. Microsoft's DISM page gives them in this order: `/ScanHealth` scans the image for corruption, which takes several minutes, and `/CheckHealth` then reports whether any was detected and whether the image is healthy, repairable or non-repairable. `/CheckHealth` answers at once because it does no scan of its own. Microsoft's PowerShell reference says it "checks whether the image has been flagged as corrupted by a failed process", so without a scan before it, a clean answer only means that nothing has been flagged so far.

In the Administrator window, scan first:

**Windows PowerShell**

```powershell
# Scan the component store for damage; this takes some minutes and repairs nothing
DISM /Online /Cleanup-Image /ScanHealth
```

Then ask for the result. The course's run on the lab PC captured only this second, quick command:

**Windows PowerShell**

```powershell
# Report whether any damage has been recorded; quick, repairs nothing
DISM /Online /Cleanup-Image /CheckHealth
```

```text
Deployment Image Servicing and Management tool
Version: 10.0.26100.9549

Image Version: 10.0.26300.9711

No component store corruption detected.
The operation completed successfully.
```

**Windows PowerShell**

```powershell
# Check every protected system file without repairing anything
sfc /verifyonly
```

```text
Beginning system scan.  This process will take some time.

Beginning verification phase of system scan.
Verification 100% complete.

Windows Resource Protection did not find any integrity violations.
```

The sfc scan took under three minutes on the lab VM. Microsoft's support article lists the other results of `sfc /scannow`: "Windows Resource Protection found corrupt files and successfully repaired them."; "found corrupt files but was unable to fix some of them" (look at the details in the CBS.log file); and "could not perform the requested operation" (try it in safe mode). Each of those goes in the progress notes word for word. Microsoft's article also warns not to close the window until verification is 100 percent complete.

![In an Administrator window: DISM ScanHealth scans the component store and repairs nothing, DISM RestoreHealth repairs the component store from Windows Update and provides the files, then sfc scannow replaces corrupt files from a cached copy. Its four possible results each go in the notes word for word, and a PC showing signs of an attack isn't repaired at all.](assets/00-05-dism-then-sfc.svg)

### chkdsk: the disk's file system

`chkdsk` checks a volume's file system. Microsoft's command reference says `/f` fixes errors but needs the disk locked (on the system drive, Windows offers to check at the next restart), `/r` also locates bad sectors, and `/scan` runs an online scan of an NTFS volume while Windows keeps working. On the lab PC:

In the Administrator window:

**Windows PowerShell**

```powershell
# Scan the C: volume online, without taking it offline or fixing anything
chkdsk C: /scan
```

```text
Stage 1: Examining basic file system structure ...
  238848 file records processed.
...
Windows has scanned the file system and found no problems.
No further action is required.
...
        0 KB in bad sectors.
...
Total duration: 9.27 seconds (9279 ms).
```

(Shortened: stages 2 and 3, the USN journal check and the space summary are left out.)

A disk check that reports bad sectors is a hardware finding, not a software one. [Inside a PC: hardware and safe handling](00-03_pc-hardware-handling.md) (Lesson 0.3)'s symptoms table lists drive problems. Escalate it, and make sure the user's files are backed up.

### gpupdate and gpresult: the organization's settings

On a domain, many of a PC's settings come from Group Policy (*Group Policy* teaches it). Microsoft's reference says `gpupdate` refreshes policy settings and `/force` reapplies all of them, not just the changed ones, while `gpresult /r` displays a summary of the resulting set of policy (RSoP), the settings that actually applied. On the lab PC, as the standard user `jlee` once the domain controller was reachable:

**Windows PowerShell**

```powershell
# Reapply all Group Policy settings for this computer and user
gpupdate /force
```

```text
Updating policy...

Computer Policy update has completed successfully.
User Policy update has completed successfully.
```

`gpresult /r /scope user` then listed, among other lines, "Group Policy was applied from: dc01.ad.lab.test", the user's distinguished name, and the security groups Jordan belongs to. When a setting the user should have is missing, those lines answer "did policy apply, from where, and to whom".

### What level 1 may run

Northstar's rules (made up for this course):

| Tool | Level 1 may run it on one user's PC? |
|---|---|
| `DISM /ScanHealth`, `DISM /CheckHealth`, `sfc /verifyonly`, `chkdsk /scan`, `gpresult /r` | Yes: they only check |
| `gpupdate /force` | Yes |
| `sfc /scannow`, `DISM /RestoreHealth` | Yes, with the user's agreement and a progress note; they replace system files |
| `chkdsk /f` or `chkdsk /r` | Only after the user's files are backed up; it needs a restart |
| Any of these on a server | No: level 2, through change control |

And whatever the tool says, a PC showing signs of an attack ([A troubleshooting method](00-02_troubleshooting-method.md) (Lesson 0.2)'s list) isn't repaired at all: repairs can overwrite the evidence. It goes to the security team.

### Worked example: the self-closing settings page

The technician checked the 10:30 PC in order and wrote each result in the notes. DISM /ScanHealth, then /CheckHealth: "No component store corruption detected." sfc /verifyonly: "Windows Resource Protection did not find any integrity violations." chkdsk C: /scan: "found no problems", 0 KB in bad sectors. These clean results make damaged protected system files and a damaged file system unlikely, which is worth knowing even though nothing was fixed: the next theory is the app or the user's profile, not Windows, and reinstalling Windows would have been hours of work for nothing. They say nothing about an intruder, whose own files are not Windows files. The progress note lists the commands, their results and the time, and the ticket moves on to the next theory.

### Check your understanding

4. What is the difference between `sfc /scannow` and `sfc /verifyonly`?
5. Why does Microsoft's sfc article say to run DISM first?
6. A user's mapped drive should come from Group Policy but is missing. Which command shows whether policy applied, and from which server?

## Common mistakes

**Ending a process to make a ticket go away.** The user loses unsaved work, and if the process was something nobody recognized, you may have destroyed evidence. Ask first, and hand unknown processes to the security team.

**Reading only the newest log entries.** The newest are usually harmless information. Filter to Critical and Error, and look at the time the problem started.

**Running repairs before checks.** `sfc /verifyonly`, `DISM /ScanHealth` and `chkdsk /scan` cost minutes and change nothing; run them first and note the results.

**Downloading drivers from search results.** Use Windows Update or the manufacturer's own site, as Microsoft's support page says.

**Leaving an Administrator window open.** Anything typed into it runs with full rights. Close it when the check is done.

## Try it

This takes about 35 minutes. Use a normal (not Administrator) Windows PowerShell window on your own Windows PC; nothing here changes the PC. If you don't have Windows, or you're on a work PC you aren't allowed to experiment on, answer from the lesson's outputs. Your outputs show your PC's and account's names: keep them in your notebook, not anywhere public.

**Part 1: Fill the device fields**

Purpose: collect the device information a ticket needs in one step.

Do: run:

**Windows PowerShell**

```powershell
# Show the PC's name, the signed-in account, and the systeminfo lines a ticket needs
hostname; whoami; systeminfo | Select-String "^OS Name","^OS Version","^System Manufacturer","^System Model","^Total Physical Memory"
```

Then run `winver` and note the version and OS Build it shows. Write a device field for a ticket from what you found.

Expected: your PC's name, your account (PCNAME\user or DOMAIN\user), five systeminfo lines, and a version and build from winver such as the lab PC's "Version 26H2 (OS Build 26300.9711)".

If it differs: systeminfo takes a few seconds; wait for the prompt. If an "OS Name" line is missing, your Windows isn't in English: drop the filter (run `systeminfo` alone) and find the lines by eye.

**Part 2: Find the errors in your System log**

Purpose: filter a log to what matters and read one error.

Do: run:

**Windows PowerShell**

```powershell
# Show the newest 6 Critical (1) and Error (2) events in the System log, with their messages
Get-WinEvent -FilterHashtable @{LogName="System"; Level=1,2} -MaxEvents 6 | Format-Table TimeCreated, Id, ProviderName, Message -AutoSize -Wrap
```

Pick one event and write a progress-note line for it: time, ID, source, and in your own words what it says.

Expected: up to six events with a time, an ID, a source and a message. Most healthy PCs still have a few errors, often from startup or drivers.

If it differs: "No events were found that match the specified selection criteria." means your System log has no Critical or Error events: try `Level=3` to see warnings instead.

**Part 3: Read Task Manager like a technician**

Purpose: find what uses the PC's resources and what starts at sign-in.

Do: run `taskmgr`. On Processes, click the CPU column, then the Memory column, and write the top process for each. On Startup apps, write every app with High startup impact and whether it is Enabled. Don't end or disable anything.

Expected: a top CPU process, a top memory process, and a short list of startup apps with their impact and status, like the lab PC's OneDrive (Enabled, High).

If it differs: a PC that has just started often shows Startup impact "Not measured" for a while; restart later and look again.

## Summary

- hostname, whoami, winver, systeminfo and System Information (msinfo32) fill a ticket's device fields.
- Task Manager's pages show what runs, what uses the CPU, memory, disk and network, and what starts at sign-in; unknown processes go to the security team, not to End task.
- Event Viewer and Get-WinEvent read Windows' logs; filtering the System log to levels 1 and 2 (Critical and Error) shows what went wrong and when.
- Device Manager shows hardware and driver problems; a standard user can look, an administrator changes, and drivers come from Windows Update or the manufacturer.
- DISM /ScanHealth, sfc /verifyonly and chkdsk /scan check without repairing; sfc /scannow repairs, after DISM has repaired the component store it relies on.
- gpupdate /force reapplies Group Policy and gpresult /r shows what applied and from where.
- Checks before repairs, notes for every result, and no repairs on a PC that may be under attack.

### Key terms

- **Task Manager:** The Windows tool that shows running processes, performance, startup apps, users and services, and can end tasks.
- **Event Viewer:** The Windows tool for reading event logs, such as the System and Application logs.
- **Device Manager:** The Windows tool that lists hardware and its drivers, and updates, reinstalls or rolls back drivers.
- **System Information:** The Windows tool (msinfo32) that summarizes a PC's operating system, hardware and settings.
- **System File Checker:** The sfc command, which checks Windows' protected system files and can repair them.
- **Component store:** The Windows image's store of system components, which DISM checks and repairs.

## Check your answers

1. **`systeminfo` prints them (its OS Name and OS Version lines); `winver` opens About Windows**, which shows the version and full build, such as 26H2 and 26300.9711.
2. **Startup apps.** Look at what is Enabled with High startup impact, and ask whether the user needs each one at sign-in.
3. **Don't end it.** Write down its name and PID (from the Details page), and hand the ticket to the security team, as [A troubleshooting method](00-02_troubleshooting-method.md) (Lesson 0.2) says for possible security issues.
4. **`/scannow` repairs what it can; `/verifyonly` only checks.** Microsoft's reference: /scannow "scans the integrity of all protected system files and repairs files with problems when possible", /verifyonly scans "without performing repairs".
5. **Because sfc's repairs need good copies, and DISM supplies them.** In Microsoft's words, "DISM provides the files required to repair your corrupted files."
6. **`gpresult /r`** (for the user, `gpresult /r /scope user`). It shows the applied Group Policy Objects and the line "Group Policy was applied from:" with the domain controller's name.

**Try it answers.**

1. Part 1: your device field, for example from the lab PC: "Device: STUDENT, VirtualBox virtual machine (innotek GmbH), Windows 11 Pro 26H2, OS build 26300.9711, 4 GB memory; user nslab\jlee." Yours names your PC, model and build.
2. Part 2: a line such as the lab PC's "11:14:44 NETLOGON 5719: couldn't set up a secure session with a domain controller in NSLAB because the domain wasn't available." Yours is any one of your events, with its time, ID and source.
3. Part 3: your top CPU and memory processes and your High-impact startup apps. On a PC that's just started, the top CPU process is often an antivirus scan or Windows Update; that's normal.

## Sources and further reading

Sources and facts checked as of November 28, 2026. Every output comes from the course's lab PC (Windows 11 Pro, build 26300.9711) on November 28, 2026. Northstar's rules on which repairs level 1 may run, and the tickets, are made up for this course.

- CompTIA, [A+ Core 2 (220-1202) V15 Certification Exam Objectives](https://lecbyo.files.cmp.optimizely.com/download/cefedfb2b8a511ef809306d06d323538) (Exam Objectives Document Version 4.0): Operating Systems is 28 percent; objective 1.4 (Task Manager, MMC snap-ins including Event Viewer and Device Manager, System Information, Resource Monitor, System Configuration), 1.5 (command-line tools including hostname, whoami, winver, chkdsk, sfc, gpupdate, gpresult), 2.2 (Run as administrator vs. standard user; UAC), 3.1 (common Windows issues).
- Microsoft Learn, Windows commands: [systeminfo](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/systeminfo), [hostname](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/hostname), [whoami](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/whoami), [msinfo32](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/msinfo32), [sfc](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sfc) (/scannow and /verifyonly), [chkdsk](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/chkdsk) (/f, /r, /scan), [gpupdate](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/gpupdate) (/force), [gpresult](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/gpresult) (/r, /scope).
- Microsoft Learn, [Repair a Windows Image](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/repair-a-windows-image): /ScanHealth scans for corruption and takes several minutes; /CheckHealth reports whether any was detected and whether the image is healthy, repairable or non-repairable; /RestoreHealth repairs it. The [Repair-WindowsImage](https://learn.microsoft.com/en-us/powershell/module/dism/repair-windowsimage) reference describes the same two checks.
- Microsoft Support, [Use the System File Checker tool to repair missing or corrupted system files](https://support.microsoft.com/en-us/topic/use-the-system-file-checker-tool-to-repair-missing-or-corrupted-system-files-79aa86cb-ca52-166a-92a3-966e85d4094e): run DISM /Restorehealth first, Windows Update as its default source, the sfc result messages and the CBS.log details.
- Microsoft Support, [Update drivers through Device Manager in Windows](https://support.microsoft.com/en-us/windows/update-drivers-through-device-manager-in-windows-ec62f46c-ff14-c91d-eead-d7126dc1f7b6): Windows Update as the usual source, reinstall and roll back, administrator permissions for rollback, manufacturer's site only.
- Microsoft Learn, [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1) (FilterHashtable keys including Level) and [LevelType](https://learn.microsoft.com/en-us/windows/win32/wes/eventmanifestschema-leveltype-complextype) (levels 1 Critical, 2 Error, 3 Warning, 4 Informational, 5 Verbose).

---

Previous: [Accounts, passwords and access requests](00-04_account-support.md) (Lesson 0.4)

[Module 0 overview](00_Module_overview.md)

Next: [Network problems from the help desk chair](00-06_help-desk-network.md) (Lesson 0.6)

# Lesson 7.1: PowerShell fundamentals

Module 7: Windows · about 145 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

Northstar's staff laptops run Windows 11. When the IT lead asks "is Defender actually running on every laptop, and is the event log service up?", nobody clicks through forty Settings windows. Someone types one line of PowerShell and gets the answer as data they can sort, count and save.

Attackers use the same tool for the same reason. MITRE ATT&CK, the public catalog of attacker techniques, lists PowerShell as technique T1059.001 and opens with the sentence "Adversaries may abuse PowerShell commands and scripts for execution." It's built into every copy of Windows, it can reach almost every part of the system, and it doesn't need anything installed first.

So a Windows defender needs PowerShell twice over: to audit machines quickly, and to recognize what an attacker's PowerShell is doing. This lesson teaches how PowerShell thinks (in objects, not text), and then takes apart a setting that many people wrongly believe stops malicious scripts: the execution policy.

## Before you start

This lesson uses one idea from earlier:

- In Bash, a pipe (`|`) sends one command's text output to the next command's input, and tools like `grep` and `cut` work on that text, from [The shell and the filesystem](../03_Linux_fundamentals/03-01_linux-shell.md) (Lesson 3.1). PowerShell has pipes too, but they carry something different.

You need a Windows 11 PC or a Windows 11 evaluation VM. (Windows 10 also has Windows PowerShell 5.1, but Microsoft ended Windows 10 support on October 14, 2025.) Every command in the first section only reads information, so it's safe on your own machine. Open **Windows PowerShell** from the Start menu (a normal window is fine; nothing here needs Administrator).

**You already use PowerShell at work?** Answer the Check your understanding questions in "Cmdlets, objects and the pipeline" first. If they're easy, start at "Execution policy and why it is not a security boundary".

## What you'll be able to do

- Read a cmdlet name and predict roughly what it does from its verb and noun.
- Explain why PowerShell pipes pass objects, and use `Get-Member` to see an object's properties.
- Filter, select, sort, group and count objects with `Where-Object`, `Select-Object`, `Sort-Object`, `Group-Object` and `Measure-Object`.
- Read an execution policy list and work out which policy applies.
- Explain, with evidence, why the execution policy doesn't stop a determined user or attacker, and name the controls that do.

## Cmdlets, objects and the pipeline

### The problem

On Linux you learned to pull facts out of text: run a command, pipe its output to `grep`, cut out a column. That works, but it's fragile. If a program changes its column widths or adds a heading, your `cut -c1-9` silently grabs the wrong characters.

Here's the Linux way, from a real run on the course's Linux test machine, picking service names out of a small block of text:

**Linux**

```bash
# Print three name/status lines, keep those containing Running (grep), then cut each to its first 9 characters (cut -c1-9)
printf 'EventLog  Running\nSpooler   Running\nWinDefend Running\n' | grep Running | cut -c1-9
```

```text
EventLog 
Spooler  
WinDefend
```

It worked here because every name happened to fit in nine characters. A longer name would be cut in half. Windows administration needed something sturdier.

### Windows PowerShell and its commands

**Windows PowerShell** is the command-line shell and scripting language built into Windows. The version included in Windows is 5.1. Microsoft also publishes **PowerShell 7**, a newer, open-source version that runs on Windows, macOS and Linux and installs side by side with it. Microsoft's documentation says Windows PowerShell 5.1 runs on .NET Framework (.NET is Microsoft's programming platform; more on it below) and uses `powershell.exe`, while PowerShell 7 runs on the newer .NET and uses `pwsh.exe`. As of December 2026, the newest stable PowerShell 7 release is 7.7, and 7.6 is the long-term support (LTS) release, supported until November 14, 2028; 7.4 and 7.5 reached end of support on November 10, 2026. This lesson uses 5.1, because it's the one every Windows machine already has.

Here's the version on the course's Windows test machine (a Windows 11 Pro PC, as of October 2026):

**Windows PowerShell**

```powershell
# Show the built-in table of this PowerShell's version details (PSVersion, PSEdition, ...)
$PSVersionTable
```

```text
Name                           Value
----                           -----
PSVersion                      5.1.26100.9711
PSEdition                      Desktop
PSCompatibleVersions           {1.0, 2.0, 3.0, 4.0...}
BuildVersion                   10.0.26100.9711
CLRVersion                     4.0.30319.42000
WSManStackVersion              3.0
PSRemotingProtocolVersion      2.3
SerializationVersion           1.1.0.1
```

`$PSVersionTable` isn't a cmdlet. The `$` marks a variable: a named container that holds a value. This one is built in and filled in by PowerShell when it starts, and typing a variable's name on its own displays what it holds.

`PSVersion` 5.1 and `PSEdition` Desktop tell you this is Windows PowerShell, not PowerShell 7 (which reports `Core`).

PowerShell's built-in commands are called **cmdlets** (pronounced "command-lets"). Every cmdlet name follows **Verb-Noun naming**: an action, a hyphen, and the thing it acts on. `Get-Service` gets services. `Stop-Process` stops a process. `New-LocalUser` creates a local user. Microsoft's documentation recommends this format with an approved verb because it makes command names "consistent, predictable, and easier to use." You can list the approved verbs with `Get-Verb`, and the cmdlets that use one with `Get-Command`. A word that starts with a hyphen, like `-Verb`, is a parameter: a named option, followed by its value (here `Get`). Piping the result to `Measure-Object` counts what comes through:

**Windows PowerShell**

```powershell
# Count every command whose verb is Get (Measure-Object counts what comes down the pipe)
Get-Command -Verb Get | Measure-Object
# Count the approved verbs PowerShell knows
Get-Verb | Measure-Object
```

```text
Count
-----
  498

Count
-----
   98
```

On the test machine, 498 commands use the verb `Get` alone, and `Get-Verb` lists 98 approved verbs in total. Your counts will differ, because they depend on what's installed. You don't memorize them. You guess the verb and noun, and check with `Get-Command` or `Get-Help`.

### Objects, not text

Here is the core idea. When a cmdlet produces output, it doesn't produce text. It produces **objects**: structured pieces of data, each with named fields called **properties**. A service object has a `Name`, a `Status`, a `StartType` and more. The table you see on screen is just PowerShell's way of displaying those objects at the end of the line.

PowerShell's pipe, the **object pipeline**, passes those objects whole from one cmdlet to the next. The next cmdlet doesn't parse columns; it asks the object for a property by name. That's why it can't grab half a name the way `cut` did.

To see what an object contains, pipe it to `Get-Member`:

**Windows PowerShell**

```powershell
# Get the EventLog service object and list only its properties (Get-Member -MemberType Property)
Get-Service -Name EventLog | Get-Member -MemberType Property
```

```text
   TypeName: System.ServiceProcess.ServiceController

Name                MemberType Definition
----                ---------- ----------
CanPauseAndContinue Property   bool CanPauseAndContinue {get;}
CanShutdown         Property   bool CanShutdown {get;}
CanStop             Property   bool CanStop {get;}
Container           Property   System.ComponentModel.IContainer Container {get;}
DependentServices   Property   System.ServiceProcess.ServiceController[] DependentServices {get;}
DisplayName         Property   string DisplayName {get;set;}
MachineName         Property   string MachineName {get;set;}
ServiceHandle       Property   System.Runtime.InteropServices.SafeHandle ServiceHandle {get;}
ServiceName         Property   string ServiceName {get;set;}
ServicesDependedOn  Property   System.ServiceProcess.ServiceController[] ServicesDependedOn {get;}
ServiceType         Property   System.ServiceProcess.ServiceType ServiceType {get;}
Site                Property   System.ComponentModel.ISite Site {get;set;}
StartType           Property   System.ServiceProcess.ServiceStartMode StartType {get;}
Status              Property   System.ServiceProcess.ServiceControllerStatus Status {get;}
```

Read it line by line:

- `TypeName` is the object's type: a `ServiceController`, from .NET, the programming platform PowerShell is built on.
- Each row is one property, with its data type. `DisplayName` is a `string`. `Status` is a `ServiceControllerStatus`, a fixed set of named values such as `Running` and `Stopped`.
- `{get;}` means you can only read the property. `{get;set;}` means a program can also assign a new value to it on this object. That doesn't always change the real thing: Microsoft's .NET documentation says changing `ServiceName` "causes the ServiceController instance to bind to another service." The object just points somewhere else; the service itself isn't touched. To change a service, you use a cmdlet built for it, such as `Set-Service`.

Objects also have **object methods**: actions you can call on them. A date, for example, has methods for adding days and hours. The parentheses in `(Get-Date)` tell PowerShell to run that command first and use its result, the current date and time, as an object:

**Windows PowerShell**

```powershell
# Get the current date object, list its methods, and keep the first 5 (Select-Object -First 5)
(Get-Date) | Get-Member -MemberType Method | Select-Object -First 5
```

```text
   TypeName: System.DateTime

Name            MemberType Definition
----            ---------- ----------
Add             Method     datetime Add(timespan value)
AddDays         Method     datetime AddDays(double value)
AddHours        Method     datetime AddHours(double value)
AddMilliseconds Method     datetime AddMilliseconds(double value)
AddMinutes      Method     datetime AddMinutes(double value)
```

The picture puts the two pipelines side by side: Bash hands each command plain text to re-read, while PowerShell hands each cmdlet whole objects and only turns them into a table at the end.

![Two pipelines compared. Top, Bash: printf sends lines of text, grep keeps the lines that contain Running, and cut keeps the first nine characters of each line, so a longer name would be cut in half. Bottom, PowerShell: Get-Service sends whole service objects, each with properties such as Name, Status and StartType. Where-Object asks each object for its Status property and keeps the Running ones, Select-Object keeps two properties, and only at the end does PowerShell format the objects as a table on screen.](assets/07-01-object-pipeline.svg)

### Five cmdlets that shape any output

Because everything is objects, a small set of cmdlets works on the output of any other cmdlet:

| Cmdlet | What it does | Linux habit it replaces |
| --- | --- | --- |
| `Where-Object` | keeps only objects that match a condition | `grep` |
| `Select-Object` | keeps chosen properties, or the first N objects | `cut`, `head` |
| `Sort-Object` | orders objects by a property | `sort` |
| `Group-Object` | groups objects that share a value, and counts each group | `sort` piped to `uniq -c` |
| `Measure-Object` | counts objects (and can sum or average numbers) | `wc -l` |

`Select-Object` can also build a **calculated property**: a new column you define with a name and an expression, written `@{n="Name";e={ ... }}`. Taken piece by piece:

- `@{ }` is a hash table: a list of `key=value` pairs separated by semicolons. Here `n` is short for name (the column heading) and `e` for expression (how to work out the value).
- The braces `{ }` after `e=` hold a block of code that PowerShell runs once for each object. PowerShell calls this a script block; *Windows logging and Sysmon* comes back to it.
- Inside that block, `$_` is a built-in variable that stands for the current object coming down the pipe, so `$_.WorkingSet64` means "this object's `WorkingSet64` property."

Step 3 of the next worked example builds one.

### Worked example: is protection running on this laptop?

Northstar's IT lead wants to know, for one staff laptop, whether Microsoft Defender Antivirus and the Windows Event Log service are running. Both matter for security: one blocks malware, and the other records the evidence you'd need after an incident.

**Step 1: ask for exactly those services.**

**Windows PowerShell**

```powershell
# Show three named services with their status and display name
Get-Service -Name WinDefend, EventLog, Spooler
```

```text
Status   Name               DisplayName
------   ----               -----------
Running  EventLog           Windows Event Log
Running  Spooler            Print Spooler
Running  WinDefend          Microsoft Defender Antivirus Service
```

`WinDefend` is Defender's service name, and `EventLog` is the event log service. Both are `Running`. The Print Spooler is included for comparison. It's running too, and on a laptop that never prints, that's attack surface: a part of the system an attacker could target that the user doesn't need. Someone may want to review it.

**Step 2: count what's running.** Filter by the `Status` property and count:

**Windows PowerShell**

```powershell
# Keep only services whose Status equals (-eq) Running, then count them
Get-Service | Where-Object Status -eq Running | Measure-Object
# Group all services by Status and show each group's name and how many are in it
Get-Service | Group-Object Status | Select-Object Name, Count
```

```text
Count
-----
  152

Name    Count
----    -----
Stopped   192
Running   152
```

`Where-Object Status -eq Running` keeps service objects whose `Status` property equals `Running`. `-eq` is PowerShell's equals operator. PowerShell writes comparisons as words that start with a hyphen, not symbols: `-ne` is not equal, `-gt` and `-lt` are greater than and less than, and `-like` matches a pattern with `*` wildcards. Text comparisons ignore upper and lower case unless you use the case-sensitive versions, such as `-ceq`. No column counting was involved: `Group-Object` did the same job in one step, showing 152 running and 192 stopped services, 344 in total.

**Step 3: find the biggest memory users among three processes.** `WorkingSet64` is a process property holding its memory use in bytes. A calculated property turns it into megabytes:

**Windows PowerShell**

```powershell
# Get three named processes (skip silently any not running), largest memory first, top 5, with a computed WorkingSetMB column (bytes / 1MB, rounded to 1 decimal)
Get-Process -Name explorer, lsass, svchost -ErrorAction SilentlyContinue | Sort-Object WorkingSet64 -Descending | Select-Object -First 5 Name, Id, @{n="WorkingSetMB";e={[math]::Round($_.WorkingSet64/1MB,1)}}
```

```text
Name        Id WorkingSetMB
----        -- ------------
explorer 15196        484.3
svchost   5764         57.8
svchost  10756         47.5
svchost   5776         43.8
svchost  23832         41.8
```

Three new pieces appear in that command. `-ErrorAction SilentlyContinue` tells `Get-Process` not to print an error if one of the names isn't running, and to carry on. `1MB` is PowerShell shorthand for 1,048,576 bytes (1024 times 1024), so dividing by it turns bytes into megabytes. `[math]::Round(number, 1)` calls the `Round` method of .NET's `Math` class to round to one decimal place.

`Sort-Object` sorted by the raw number, then `Select-Object` kept the first five and built the `WorkingSetMB` column. `lsass` didn't make the top five, which is why it's missing. (`lsass.exe` handles logons and holds credentials in memory; you'll meet it again in [Processes, services and persistence points](07-04_windows-services.md) (Lesson 7.4).)

**Step 4: save the answer as data.** Objects convert straight to formats other tools read. JSON (JavaScript Object Notation, a plain-text format for structured data that many tools read) is one line away:

**Windows PowerShell**

```powershell
# Pick four properties of the EventLog service and print them as JSON text
Get-Service -Name EventLog | Select-Object Name, Status, StartType, DisplayName | ConvertTo-Json
```

```text
{
    "Name":  "EventLog",
    "Status":  4,
    "StartType":  2,
    "DisplayName":  "Windows Event Log"
}
```

Notice that `Status` became `4` and `StartType` became `2`. On screen PowerShell showed the names, but underneath they are **enumeration values**: named numbers. Microsoft's .NET documentation lists `ServiceControllerStatus` value 4 as `Running` and `ServiceStartMode` value 2 as `Automatic`. If you export data for another tool, convert those to names first, or the report will say "4" where a reader expects "Running."

### Check your understanding

1. A colleague's script uses `Get-Service | Out-String | Select-String Running` to find running services. Why is `Where-Object Status -eq Running` the better choice?
2. A colleague has never used `Get-LocalUser` and asks how to see what properties its objects carry. Explain how to find out.
3. A JSON report like the one in step 4 shows `"StartType": 4` for a service. What does that mean, and where would you check?

## Execution policy and why it is not a security boundary

### The problem

PowerShell scripts are just text files ending in `.ps1`. If double-clicking or typing a script name ran it with no questions, a user could be tricked into running something malicious from an email attachment. Windows has a setting that controls whether scripts run, and many people treat it as a security wall. It isn't, and an analyst who believes it is will misjudge both risk and evidence.

### What the execution policy is

The **execution policy** is a PowerShell setting that decides whether script files may run and whether they must be signed. Microsoft's `about_Execution_Policies` documentation defines these policies, among others:

- **Restricted**: "Permits individual commands, but doesn't allow scripts." This is the default on Windows client PCs.
- **RemoteSigned**: scripts downloaded from the internet need a digital signature from a trusted publisher (a cryptographic stamp that proves who published the file; Module 9 covers signatures); scripts written on the local computer don't. This is the default on Windows Server. Windows knows a file came from the internet because browsers such as Microsoft Edge add an alternate data stream to downloaded files, often called the Mark of the Web. Microsoft notes that other download methods, such as `curl.exe` or `Invoke-WebRequest`, may not add that mark, and RemoteSigned then treats the file as local.
- **Bypass**: "Nothing is blocked and there are no warnings or prompts."
- **Undefined**: no policy is set at that level.

A policy can be set at several **execution policy scopes**, and the most specific one that's defined wins. Group Policy scopes (`MachinePolicy`, `UserPolicy`) come first when set. Group Policy is how an organization pushes settings to many Windows machines from one place; Module 11 covers it. After those, `Process` (this PowerShell session only, held in memory and lost when it closes) beats `CurrentUser`, which beats `LocalMachine`. If every scope is `Undefined`, the default applies.

Here is the list on the test machine, taken inside a session that was started with `-ExecutionPolicy Bypass`:

**Windows PowerShell**

```powershell
# Show the execution policy set at each of the five scopes
Get-ExecutionPolicy -List
```

```text
        Scope ExecutionPolicy
        ----- ---------------
MachinePolicy       Undefined
   UserPolicy       Undefined
      Process          Bypass
  CurrentUser       Undefined
 LocalMachine       Undefined
```

Read it from the top. No Group Policy is set. `Process` is `Bypass`, so this session runs anything. In a normal window on the same PC, `Process` would also be `Undefined`, every scope would be empty, and the Windows client default, Restricted, would apply.

The key sentence in Microsoft's documentation is this one: "The execution policy isn't a security boundary, it's defense in depth." It exists to stop *accidents*, like a user unknowingly running a script. It was never designed to stop someone who wants to run code. Unless Group Policy sets it, any user can choose a different policy for their own session. Even when Group Policy sets it, code can be passed as a command instead of a script file.

### Worked example: three ways to run one script under Restricted

Here is the demonstration from the test machine. The file `C:\NorthstarLab\hello.ps1` contains one line: `Write-Output "hello from a script file"`. To make it yourself, run these two harmless commands; the cleanup is in Try it.

**Windows PowerShell**

```powershell
# Create the lab folder and print nothing
New-Item -ItemType Directory -Force -Path C:\NorthstarLab | Out-Null
# Write the one-line script into it
Set-Content -Path C:\NorthstarLab\hello.ps1 -Value 'Write-Output "hello from a script file"'
```

`New-Item -ItemType Directory` creates the folder, and `-Force` stops it complaining if the folder already exists. `| Out-Null` throws away the object `New-Item` returns, so nothing prints. `Set-Content` writes the text given in `-Value` into the file, replacing anything already there.

Each attempt starts a fresh `powershell.exe` with its policy forced to Restricted. The flags mean:

- `-NoProfile` skips your personal startup script, so nothing extra loads.
- `-ExecutionPolicy Restricted` sets the policy for that new session only, which is the `Process` scope.
- `-File` runs a script file.
- `-Command` runs the text after it as commands.

**Attempt 1: run the file.**

**Windows PowerShell**

```powershell
# Attempt 1: start a new PowerShell (no profile, policy Restricted for that process) and try to run the script file (-File)
powershell.exe -NoProfile -ExecutionPolicy Restricted -File C:\NorthstarLab\hello.ps1
```

```text
File C:\NorthstarLab\hello.ps1 cannot be loaded because running scripts is disabled on this system. For more
information, see about_Execution_Policies at https:/go.microsoft.com/fwlink/?LinkID=135170.
    + CategoryInfo          : SecurityError: (:) [], ParentContainsErrorRecordException
    + FullyQualifiedErrorId : UnauthorizedAccess
```

(Trimmed: the capture also showed wrapper lines added by the script that recorded it.) The policy did its job. `UnauthorizedAccess` and `SecurityError` describe a script *file* that wasn't allowed to load.

**Attempt 2: pass the script's text as the command.** Restricted "permits individual commands," so read the file and hand its contents to `-Command`. `Get-Content -Raw` reads the whole file as one string (without `-Raw` you get one string per line), and the parentheses run it first so its result becomes the argument:

**Windows PowerShell**

```powershell
# Attempt 2: read the file as one string (-Raw) and pass its text as commands (-Command) to a new Restricted PowerShell
powershell.exe -NoProfile -ExecutionPolicy Restricted -Command (Get-Content C:\NorthstarLab\hello.ps1 -Raw)
```

```text
hello
from
a
script
file
```

It ran. The output came out one word per line because the outer PowerShell passed the file's text to the new process as several separate arguments, with the quotes lost, so the inner `Write-Output` received five words instead of one string. The formatting broke, but the code executed under a Restricted policy.

**Attempt 3: pipe the script into PowerShell's input.** With `-Command -`, Microsoft's documentation for Windows PowerShell 5.1 (`about_PowerShell_exe`) says "the command text is read from standard input." The PowerShell 7 page, `about_Pwsh`, says the same:

**Windows PowerShell**

```powershell
# Attempt 3: pipe the file's lines into a new Restricted PowerShell that reads its commands from standard input (-Command -)
Get-Content C:\NorthstarLab\hello.ps1 | powershell.exe -NoProfile -ExecutionPolicy Restricted -Command -
```

```text
hello from a script file
```

The whole script ran, exactly as written, with the policy still set to Restricted.

**What this proves.** The execution policy checks *script files*. Code that arrives as a command, or through standard input, isn't a script file, so the policy never sees it. That's why attackers' PowerShell so often arrives on the command line rather than as a `.ps1` file, and why "our execution policy is Restricted" is not a finding about security.

**What actually stops or catches it.** Two controls do the real work, and the next lessons cover both:

- Application control (AppLocker or App Control for Business, both covered in *Endpoint protection and application control*) decides what code may run at all. When it's enforced, PowerShell switches itself into **Constrained Language Mode**, which Microsoft describes as allowing basic language elements while limiting the object types scripts can use and blocking arbitrary code through `Add-Type`. On the test machine, with no such policy, `$ExecutionContext.SessionState.LanguageMode` reported `FullLanguage`, the normal unrestricted mode.
- **Logging**, once someone turns it on (through Group Policy or a registry setting), records the code that ran, including the text of piped and command-line scripts, so a defender can see attempts 2 and 3 after the fact. Check that it's actually turned on before you rely on it.

You'll go deeper into PowerShell logging in [Windows logging and Sysmon](07-05_windows-logging.md) (Lesson 7.5).

One old escape route is now closed. Attackers used to start the PowerShell 2.0 engine (`powershell.exe -Version 2`), which predates the newer logging, so their code ran without being recorded; MITRE ATT&CK lists this as a downgrade attack. Microsoft removed PowerShell 2.0 from Windows 11, version 24H2, in releases starting in August 2025, and from Windows Server 2025 in September 2025. A script that asks for version 2 now gets the default, 5.1.

### Check your understanding

4. Explain to a colleague why a session runs under Bypass when `Get-ExecutionPolicy -List` shows `LocalMachine` as `RemoteSigned` and `Process` as `Bypass`, and what happens when the window closes.
5. A colleague worries about attempt 2 printing one word per line. Explain why it happened and why it isn't a security issue.
6. A manager says, "We set the execution policy to AllSigned on every laptop, so malicious PowerShell can't run." What would you tell them, and what would you suggest instead?

## Common mistakes

**Parsing PowerShell output as text.** Piping to `Out-String` and searching the words throws away the structure that makes PowerShell reliable. Filter on properties with `Where-Object` instead, and check property names with `Get-Member`.

**Guessing property names from the table.** The table on screen shows only a few properties, sometimes with friendlier headings. `Get-Member` (or `Select-Object *` on one object) shows what's really there.

**Exporting enumeration numbers by accident.** `ConvertTo-Json` and some CSV exports write `Status` as `4`, not `Running`. Select the property as text first (for example `@{n="Status";e={"$($_.Status)"}}`, where `"$( )"` puts the value inside a string, so it exports as text) when someone else will read the result.

**Treating the execution policy as a security control.** It stops script *files* in their default setting, and only for users who don't override it. Report on application control and logging, not on the execution policy.

**Running unfamiliar commands as Administrator by habit.** Most auditing works in a normal window. Open an Administrator window only when a command needs it, and close it when you're done.

## Try it

This takes about 95 minutes. Every part uses read-only commands in a normal (not Administrator) Windows PowerShell window on your own PC, except parts 8 and 11, which create and then delete one harmless test file in `C:\NorthstarLab`. Write your answers down as you go; they're checked under "Check your answers".

**Part 1: Confirm which PowerShell you're running**

Purpose: make sure you're in Windows PowerShell 5.1, the version this lesson uses.

Do: run:

**Windows PowerShell**

```powershell
# Show this PowerShell's version details
$PSVersionTable
```

Expected: `PSVersion` starts with 5.1 and `PSEdition` is `Desktop`, as in the test machine's output earlier in the lesson.

If it differs: `PSEdition` `Core` with a 7.x version means you opened PowerShell 7 (`pwsh`). Close it and open **Windows PowerShell** from the Start menu instead.

**Part 2: Predict commands from their names**

Purpose: practice reading Verb-Noun names, including telling which commands only read and which change something.

Do: before you run anything, write down three commands you'd expect to exist for services, and which of them only read. Then run:

**Windows PowerShell**

```powershell
# List every command whose noun is Service
Get-Command -Noun Service
```

Expected: a table of commands whose names end in `-Service`. On the course's test machine (November 12, 2026):

```text
CommandType     Name                                               Version    Source
-----------     ----                                               -------    ------
Cmdlet          Get-Service                                        3.1.0.0    Microsoft.PowerShell.Management
Cmdlet          New-Service                                        3.1.0.0    Microsoft.PowerShell.Management
Cmdlet          Restart-Service                                    3.1.0.0    Microsoft.PowerShell.Management
Cmdlet          Resume-Service                                     3.1.0.0    Microsoft.PowerShell.Management
Cmdlet          Set-Service                                        3.1.0.0    Microsoft.PowerShell.Management
Cmdlet          Start-Service                                      3.1.0.0    Microsoft.PowerShell.Management
Cmdlet          Stop-Service                                       3.1.0.0    Microsoft.PowerShell.Management
Cmdlet          Suspend-Service                                    3.1.0.0    Microsoft.PowerShell.Management
```

If it differs: extra rows can appear if a module you installed adds its own service commands. That's fine; sort them by verb the same way.

**Part 3: Check the two protection services**

Purpose: answer the IT lead's question from the first worked example on your own PC.

Do: run:

**Windows PowerShell**

```powershell
# Show the status of the WinDefend and EventLog services
Get-Service -Name WinDefend, EventLog
```

Expected: two rows, `EventLog` and `WinDefend`, both `Running`.

If it differs: with a third-party antivirus installed, Defender usually steps aside, so `WinDefend` may show `Stopped`; note which product is installed instead. If `EventLog` isn't running on any PC, that's a real problem: on a work PC, tell IT.

**Part 4: Look inside an object**

Purpose: use `Get-Member` to find property names instead of guessing them from the table.

Do: run the first line, read the property list, then run the second:

**Windows PowerShell**

```powershell
# List the properties of a local user object
Get-LocalUser | Get-Member -MemberType Property
# Show each local account's name and whether it is enabled
Get-LocalUser | Select-Object Name, Enabled
```

Expected: first a `TypeName` line and a list of properties with their types, then a two-column table of the accounts stored on this PC.

If it differs: on a work PC where you sign in with a work or school account, your own sign-in may be missing, because `Get-LocalUser` lists only accounts stored on this PC. *Windows identity: users, SIDs and tokens* explains the account types.

**Part 5: Filter, count and group services**

Purpose: practice `Where-Object`, `Select-Object` and `Group-Object` on real data.

Do: run:

**Windows PowerShell**

```powershell
# Keep services whose StartType equals Disabled and show their name and status
Get-Service | Where-Object StartType -eq Disabled | Select-Object Name, Status
# Count services per start type (Automatic, Manual, Disabled)
Get-Service | Group-Object StartType | Select-Object Name, Count
```

Expected: a short list of disabled services, all `Stopped`. Then one row per start type (`Automatic`, `Manual`, `Disabled`) with a count.

If it differs: in a normal window, PowerShell may not be allowed to read one service's start type. On the clean test VM, the second command printed a red error about one service it couldn't open, and the grouped table had an extra row with an empty name and a count of 1. On the course's test machine, neither command printed that error. That's a permissions limit in a normal window, not a fault, and the other counts are still right.

**Part 6: Sort and build a calculated property**

Purpose: practice `Sort-Object`, `Select-Object -First` and a calculated property on every process.

Do: run:

**Windows PowerShell**

```powershell
# All processes, largest working set first, top 5, with a computed WorkingSetMB column rounded to 1 decimal
Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 5 Name, Id, @{n="WorkingSetMB";e={[math]::Round($_.WorkingSet64/1MB,1)}}
```

Expected: five rows, largest memory user first, with a `WorkingSetMB` column rounded to one decimal place.

If it differs: names and numbers change from PC to PC and minute to minute, so yours won't match the lesson. A red error that mentions a missing brace or quote means a typing slip: copy the line again.

**Part 7: Read the execution policy list**

Purpose: work out which policy applies, and from which scope.

Do: run:

**Windows PowerShell**

```powershell
# Show the execution policy at each scope
Get-ExecutionPolicy -List
```

Expected: five scopes. On a home PC with nothing configured, all five show `Undefined`.

If it differs: a work PC may show `MachinePolicy` or `UserPolicy` set by Group Policy, and those win over everything else. If `LocalMachine` or `CurrentUser` shows a policy, someone or some software set it. Use the precedence order from the lesson to work out which one applies.

**Part 8: Make the test script**

Purpose: create the one-line script the second worked example uses, inside a lab folder.

Do: run:

**Windows PowerShell**

```powershell
# Create the folder C:\NorthstarLab (-Force: no error if it exists); Out-Null hides the object it returns
New-Item -ItemType Directory -Force -Path C:\NorthstarLab | Out-Null
# Write the one-line script into hello.ps1 (replaces the file's content)
Set-Content -Path C:\NorthstarLab\hello.ps1 -Value 'Write-Output "hello from a script file"'
# Print the file to check its one line
Get-Content C:\NorthstarLab\hello.ps1
```

Expected: the first two lines print nothing. The third prints the file's one line: `Write-Output "hello from a script file"`.

If it differs: if you get an access-denied error, your PC (often a managed work PC) doesn't let you create folders at the top of `C:`. Skip parts 8, 9 and 11 and use the worked example's outputs instead.

**Part 9: Run the script two ways under Restricted**

Purpose: collect your own evidence that the execution policy checks script files, not code.

Do: run attempt 1, then attempt 3:

**Windows PowerShell**

```powershell
# Attempt 1: run the script file in a new PowerShell forced to Restricted (expect UnauthorizedAccess)
powershell.exe -NoProfile -ExecutionPolicy Restricted -File C:\NorthstarLab\hello.ps1
# Attempt 3: pipe the file into a new Restricted PowerShell that reads commands from standard input (-Command -)
Get-Content C:\NorthstarLab\hello.ps1 | powershell.exe -NoProfile -ExecutionPolicy Restricted -Command -
```

Expected: attempt 1 fails with the "cannot be loaded because running scripts is disabled on this system" error and `UnauthorizedAccess`. Attempt 3 prints `hello from a script file`.

If it differs: if attempt 1 runs, Group Policy has set a policy in `MachinePolicy` or `UserPolicy` that overrides `-ExecutionPolicy Restricted`; check part 7. If attempt 3 is blocked, or your antivirus warns, a security product or application control stepped in. Write down what you saw and use the lesson's outputs for the rest.

**Part 10: Check the language mode**

Purpose: see whether application control is limiting PowerShell on your PC.

Do: run:

**Windows PowerShell**

```powershell
# Show which language mode this session runs in (FullLanguage, ConstrainedLanguage, ...)
$ExecutionContext.SessionState.LanguageMode
```

Expected: one word. On the course's test machine (November 12, 2026):

```text
FullLanguage
```

If it differs: `ConstrainedLanguage` means an application control policy is enforced, which is common on managed work PCs. That's the control that limits what code like attempt 3 can do.

**Part 11: Clean up**

Purpose: remove the test folder and confirm it's gone.

Do: run:

**Windows PowerShell**

```powershell
# Delete the lab folder and everything in it (-Recurse) without asking (-Force)
Remove-Item -Path C:\NorthstarLab -Recurse -Force
# Check the folder is gone (prints False)
Test-Path C:\NorthstarLab
```

Expected: the first line prints nothing. `Test-Path` prints `False`, as it did on the clean test VM.

If it differs: `True` means the folder is still in use. Close any window or File Explorer view open in it, then run both lines again.

**Without a Windows PC:** answer parts 1, 3, 7, 9 and 10 from the test machine's output in this lesson, read the answers to parts 2, 5 and 6, and write down what you'd expect to differ on another PC.

## Summary

- Windows PowerShell 5.1 is built into Windows; PowerShell 7 (`pwsh`) is the newer cross-platform version that installs alongside it.
- Cmdlets use Verb-Noun names, so you can guess them and confirm with `Get-Command` and `Get-Help`.
- Cmdlets output objects with properties, and the object pipeline passes whole objects between commands.
- `Get-Member` shows an object's type, properties and methods.
- `Where-Object`, `Select-Object`, `Sort-Object`, `Group-Object` and `Measure-Object` shape any output without parsing text.
- Some properties are enumeration values that export as numbers, such as service status 4 for Running.
- The execution policy only governs script files and, unless Group Policy sets it, can be overridden per session; Microsoft calls it defense in depth, not a security boundary.
- Application control (which also forces Constrained Language Mode) and logging are the controls that actually limit and record PowerShell.

### Key terms

- **Windows PowerShell:** The command-line shell and scripting language built into Windows, version 5.1.
- **PowerShell 7:** Microsoft's newer, open-source, cross-platform PowerShell, run as `pwsh`, which installs alongside Windows PowerShell.
- **Cmdlets:** PowerShell's built-in commands, named in Verb-Noun form.
- **Verb-Noun naming:** The convention that a cmdlet's name is an approved action verb, a hyphen and the thing it acts on.
- **Objects:** Structured pieces of data that cmdlets output, each with properties and methods.
- **Properties:** The named fields of an object, such as a service's `Status`.
- **Object pipeline:** PowerShell's pipe, which passes whole objects from one cmdlet to the next.
- **Object methods:** Actions you can call on an object, such as a date's `AddDays`.
- **Calculated property:** A column you define in `Select-Object` with a name and an expression.
- **Enumeration values:** Named numbers, such as `Running` (4), that display as names but may export as numbers.
- **Execution policy:** The PowerShell setting that decides whether script files may run and whether they must be signed.
- **Execution policy scopes:** The levels where a policy can be set (Group Policy, Process, CurrentUser, LocalMachine); the most specific defined one wins.
- **Constrained Language Mode:** A restricted PowerShell mode, enforced by application control policies, that limits the types scripts can use.

## Check your answers

1. **Because it filters on the property, not the words.** `Out-String` turns the whole table into one single string, so `Select-String` finds "Running" somewhere in it and returns the entire table, stopped services included. Even with `Out-String -Stream`, which sends one line at a time, it would match any service whose name or display name contains "Running", and it breaks if the display changes. `Where-Object Status -eq Running` asks each object for its `Status` value and is exact.
2. **Pipe it to `Get-Member`.** `Get-LocalUser | Get-Member -MemberType Property` lists every property and its type. `Get-Help Get-LocalUser` explains the cmdlet itself.
3. **The service is Disabled.** `StartType` is a `ServiceStartMode` value, and Microsoft's .NET documentation lists 4 as `Disabled` (2 is Automatic, 3 is Manual). Check the enumeration's documentation, or convert to text before exporting.
4. **Bypass.** `Process` has higher precedence than `LocalMachine`, so the session-level Bypass wins. When that window closes, the setting is gone and RemoteSigned applies again.
5. **The text was split into separate arguments.** Passing `(Get-Content ... -Raw)` to a new `powershell.exe` lost the quotes, so `Write-Output` received five words and printed one per line. It doesn't matter for security because the point is that code *ran* under Restricted; a real attacker would simply quote or encode it properly.
6. **That it isn't a security boundary.** AllSigned only affects script files, any user can override the policy for a session unless Group Policy sets it, and code passed as a command or piped into `powershell.exe -Command -` isn't a script file at all. Suggest application control (AppLocker or App Control for Business, which also enforces Constrained Language Mode) and PowerShell logging, covered in the next lessons.

**Try it answers.**

1. On a current Windows 11 PC you should see `PSVersion` 5.1.x and `PSEdition` `Desktop`. The test machine showed 5.1.26100.9711.
2. Only `Get-Service` just reads. Verbs such as `Start`, `Stop`, `Set` and `New` change a service, so you can tell from the name alone which commands are safe to run while you're only auditing.
3. Both should say `Running`. If `WinDefend` is missing or stopped, another antivirus product may be installed; note which one.
4. You'll see properties such as `Name`, `Enabled`, `SID`, `LastLogon` and `PasswordLastSet`. The `Select-Object Name, Enabled` list should include built-in accounts like `Administrator` and `Guest`, normally disabled.
5. Your list will differ. A clean Windows 11 Pro test VM (November 9, 2026) listed 10 disabled services, all `Stopped`, among them `RemoteRegistry` and `ssh-agent`. A disabled service can't be started until someone changes its start type, so one that shows `Running` was disabled after it started and is worth a second look. In a normal window the same VM grouped its services as `Manual` 172, `Disabled` 10 and `Automatic` 61, plus one unnamed row of 1: the service whose start type it wasn't allowed to read.
6. Your process names and numbers will differ. Check that the first row has the largest `WorkingSetMB` and that the values have one decimal place.
7. On a home PC with nothing configured, every scope shows `Undefined`, so the Windows client default, Restricted, applies. A work PC may show a `MachinePolicy` set by Group Policy, which wins over every other scope.
8. `Get-Content` showing the one line proves the file exists and holds what you expect, so the results in part 9 are about the policy, not a missing file.
9. Attempt 1 fails with the `UnauthorizedAccess` error, and attempt 3 prints `hello from a script file`. Attempt 3's code arrived through standard input, not as a script file, so the policy never checked it. That's the evidence that the policy isn't a security boundary, and why application control and logging are the controls to report on.
10. On a PC with no application control policy, such as the course's test machine, you'll see `FullLanguage`. `ConstrainedLanguage` means AppLocker or App Control for Business is enforced.
11. `Test-Path` prints `False`, so the folder and the script are gone.

## Sources and further reading

Sources and facts checked as of October 30, 2026, except where a line gives a later date. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.

- Microsoft Learn, [about_Execution_Policies (PowerShell 5.1)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies?view=powershell-5.1): policy definitions, scopes and precedence, defaults, and "isn't a security boundary, it's defense in depth", accessed October 30, 2026.
- Microsoft Learn, [about_Language_Modes (PowerShell 5.1)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_language_modes?view=powershell-5.1): FullLanguage, ConstrainedLanguage and enforcement by AppLocker and App Control, accessed October 30, 2026.
- Microsoft Learn, [about_Pwsh](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pwsh?view=powershell-7.6): `-Command -` reads command text from standard input, accessed October 30, 2026.
- Microsoft Learn, [Differences between Windows PowerShell 5.1 and PowerShell 7.x](https://learn.microsoft.com/en-us/powershell/scripting/whats-new/differences-from-windows-powershell): .NET Framework vs .NET, `powershell.exe` vs `pwsh.exe`, accessed October 30, 2026.
- Microsoft Learn, [Get-Verb](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/get-verb?view=powershell-5.1): the Verb-Noun recommendation and approved verbs, accessed October 30, 2026.
- Microsoft Learn, [Pipelines (PowerShell 101)](https://learn.microsoft.com/en-us/powershell/scripting/learn/ps101/04-pipelines): passing objects between commands and using `Get-Member`, accessed October 30, 2026.
- Microsoft Learn, [ServiceControllerStatus enum](https://learn.microsoft.com/en-us/dotnet/api/system.serviceprocess.servicecontrollerstatus) and [ServiceStartMode enum](https://learn.microsoft.com/en-us/dotnet/api/system.serviceprocess.servicestartmode): Running = 4, Automatic = 2, Disabled = 4, accessed November 9, 2026.
- MITRE ATT&CK, [T1059.001 Command and Scripting Interpreter: PowerShell](https://attack.mitre.org/techniques/T1059/001/), accessed October 30, 2026.
- Microsoft Learn, [about_PowerShell_exe (PowerShell 5.1)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe?view=powershell-5.1): `-Command -` reads command text from standard input in Windows PowerShell 5.1, and the `-NoProfile`, `-ExecutionPolicy` and `-File` parameters, accessed November 12, 2026.
- Microsoft Support, [PowerShell 2.0 removal from Windows](https://support.microsoft.com/en-US/servicing/os/windows/docs/2025/08/powershell-2-0-removal-from-windows): removal from Windows 11, version 24H2 starting August 2025 and Windows Server 2025 in September 2025, and version 2 requests launching 5.1, accessed November 12, 2026.
- MITRE ATT&CK, [Downgrade Attack](https://attack.mitre.org/techniques/T1689/): running an older PowerShell that doesn't support script block logging to avoid detection, accessed November 12, 2026.
- Microsoft Learn, [PowerShell Support Lifecycle](https://learn.microsoft.com/en-us/powershell/scripting/install/powershell-support-lifecycle): PowerShell 7.6 LTS, its November 14, 2028 end of support, and the November 10, 2026 end of support for 7.4 and 7.5, read December 23, 2026. The page did not list 7.7 as stable yet that day; the PowerShell project's [release metadata](https://github.com/PowerShell/PowerShell/blob/master/tools/metadata.json), read the same day, gives 7.7.1 as the stable release and 7.6.11 as the LTS release.
- Microsoft Learn, [about_Logging (Windows PowerShell 5.1)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging?view=powershell-5.1): script block logging is turned on through Group Policy (Turn on PowerShell Script Block Logging) or the EnableScriptBlockLogging registry value, accessed November 17, 2026. The about_Logging_Windows page covers PowerShell 7.
- Microsoft Learn, [ServiceController.ServiceName Property](https://learn.microsoft.com/en-us/dotnet/api/system.serviceprocess.servicecontroller.servicename): changing the property binds the object to another service, accessed November 12, 2026.
- Microsoft Learn, [Out-String (PowerShell 5.1)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/out-string?view=powershell-5.1): by default returns a single string; `-Stream` returns one line at a time, accessed November 12, 2026.
- Microsoft Learn, [about_Comparison_Operators (PowerShell 5.1)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_comparison_operators?view=powershell-5.1): `-eq`, `-ne`, `-gt`, `-lt`, `-like` and case-insensitive string comparison, accessed November 12, 2026.
- Microsoft Learn, [about_Numeric_Literals (PowerShell 5.1)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_numeric_literals?view=powershell-5.1): the `mb` multiplier (1024 times 1024), accessed November 12, 2026.
- Microsoft Learn, [about_CommonParameters (PowerShell 5.1)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_commonparameters?view=powershell-5.1): `-ErrorAction SilentlyContinue` suppresses the error message and continues, accessed November 12, 2026.
- Microsoft Support, [Windows 10 support has ended on October 14, 2025](https://support.microsoft.com/en-US/Windows/Deployment/updates-lifecycle/windows-10-support-has-ended-on-october-14-2025), accessed November 12, 2026.

---

[Module 7 overview](00_Module_overview.md)

Next: [Windows identity: users, SIDs and tokens](07-02_windows-identity.md) (Lesson 7.2)

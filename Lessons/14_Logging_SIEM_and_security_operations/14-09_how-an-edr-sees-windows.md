# Lesson 14.9: How an EDR sees Windows

Module 14: Logging, SIEM and security operations · about 100 minutes · status: reviewed · facts checked 2026-12-19

## Why this matters

An EDR alert is the last step of a long chain: something happened on the host, a sensor in the operating system noticed it, the agent recorded it, and a rule turned the record into an alert. When an EDR stays silent, the chain broke somewhere, and "the EDR saw nothing" can mean that nothing happened, that no sensor was placed to see it, or that the agent's own rules threw it away. An analyst who knows where the sensors sit can tell those apart. An analyst who doesn't will trust a silence that means nothing.

Windows gives security products a fixed set of places to watch from. A few are in the monitored program's own memory, where they are easy to install and easy to remove. Most are in the kernel, registered through interfaces Microsoft documents: notifications when a process starts or a handle opens, filters on every file and named pipe operation, and filters in the network stack. This lesson looks at each from the defender's side, on a real Windows 11 lab machine: what the mechanism reports, what you can check on your own host, and where its view ends.

It's December 2026, and Pat Walsh (`pwalsh`) has asked Jordan Lee (`jlee`) a direct question before Northstar renews its endpoint contract: "If something runs on a laptop, what exactly do we see, and how do we know the agent is still looking?" This lesson answers the first half. [Protecting the sensor](14-10_protecting-the-sensor.md) (Lesson 14.10) answers the second.

## Before you start

- Recall from [SIEM, EDR, NDR and XDR](14-03_siem-and-edr.md) (Lesson 14.3): an EDR records what runs on each endpoint and sends it on for detection; it saw the program and the files in that lesson's intrusion, and missed what happened on other machines.
- Recall from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5): Sysmon is a Microsoft service and driver that writes process creation (event 1), registry changes (12 to 14) and more to its own log, filtered by an include-or-exclude configuration you write.
- Recall from [Endpoint protection and application control](../07_Windows/07-06_endpoint-protection.md) (Lesson 7.6): Microsoft Defender Antivirus, its real-time protection and tamper protection, and the event IDs it writes.
- Recall from [The kernel boundary](../02_How_computers_work/02-04_kernel-and-syscalls.md) (Lesson 2.4): user mode and kernel mode, and the system call, the one door a program uses to ask the kernel for anything.

The worked examples run in an Administrator PowerShell on the Windows 11 lab VM that the PC & lab setup page "Windows 11 lab VM" builds, with Sysmon (a newer version than the 15.22 printed here is fine) installed with the published configuration, as [What to log and why](14-01_log-sources.md) (Lesson 14.1) shows and the network cable disconnected; take a snapshot first. If its 90-day evaluation has run out, see [When the 90 days are over](../../Reference_Library/Lab_Setup/70_windows11.md#when-the-90-days-are-over). No block changes a setting that outlives the block: the lab Run value and the lab pipe are removed again, and Notepad is closed. The course's run was on December 5, 2026, on Win11-Eval (Windows 11 Pro build 26300, 1 vCPU) with Microsoft Defender Antivirus (platform 4.18.26100.4, tamper protection on) and Sysmon 15.22 using the lab configuration `C:\NorthstarLab\sysmonconfig-export.xml`. The blocks ran through VirtualBox's guest control as the domain administrator, `NSLAB\Administrator`, at high integrity; times are the VM's clock. Your counts, process IDs and times will differ. If you have no Windows VM, read the outputs here and do Try it, which runs in WSL2 on the run's own data.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Describe the parts of an EDR and say which ones run in the monitored process, which in the kernel and which in a service.
- Check whether a process's copy of `ntdll.dll` has been changed in memory, and explain why user-mode hooks are a weak sensor.
- Name the kernel callbacks behind process, thread, handle, image-load and registry telemetry, and match them to Sysmon's event IDs.
- List a host's minifilters and network callouts, read their altitudes and layers, and explain how named pipe activity is seen.
- Predict which device group a device joins and what automated remediation will do on it, and name the advanced features, rules and custom collection settings an EDR console adds.

## User-mode hooks and their limits

### The problem

Pat's question starts with a simpler one: where does an EDR sit? The marketing answer is "everywhere". The real answer is a short list of places, and each one sees a different slice of the host. The first place on the list, and the oldest, is inside the monitored program itself.

### The parts of an EDR

Most EDR products have the same parts. A kernel driver registers for the notifications described in the next two concepts and passes what it collects up to a service. The service, running as a privileged process, adds context (which user, which parent process, what the file's hash and signature are), applies the product's rules and sends the result to a central console or cloud. Some products also load a DLL into each process they watch, so that they can see calls inside it. Each record they produce is telemetry. A detection is a rule over telemetry, and an alert is a detection that fired.

The difference matters when you judge a detection. A rule that names one tool's file name or one string is brittle: it stops matching when the attacker renames the file. A rule built on what a technique has to do, such as opening a handle to LSASS with the right to read its memory, is robust, because the attacker can't do the technique without doing that. Robust rules need telemetry from places the attacker can't easily avoid.

![Where an EDR's sensors sit on Windows: in user mode an optional DLL hooks ntdll.dll inside the program's own memory, where it can be undone or skipped; in the kernel the driver collects from kernel callbacks, minifilters ordered by altitude and WFP callouts, and passes it to a privileged service that adds context, applies rules and reports to the console.](assets/14-09-edr-sensors.svg)

### Hooks in the process

A program on Windows doesn't call the kernel directly. It calls documented functions in DLLs such as `kernel32.dll`, and those end in `ntdll.dll`, whose small functions named `Nt...` hold the system call itself. A product that wants to see those calls can patch them in memory. Microsoft's own library for this, Detours, describes the method: it overwrites the first instructions of the target function with an unconditional jump to the product's function, and copies the instructions it removed into a **trampoline**, a small piece of code that runs them and jumps back to the rest of the original. The product's function looks at the arguments, then calls the trampoline so the original still runs. The change is made only in the running process's memory.

That location is also its weakness. The hook lives in memory the monitored program owns. Code in that program, including an attacker's, can read the hook, overwrite it with the original bytes, or skip `ntdll.dll` and make the system call itself. A user-mode hook is therefore a useful sensor for programs that don't fight back, and an unreliable one for those that do. That is why the rest of this lesson is about the kernel.

The defender's half of this is checking. If a function's first bytes in memory differ from the same bytes in the DLL file on disk, something patched it: the EDR's hook, or an attacker's patch of a security function. Either way you want to know.

### Worked example: comparing ntdll.dll in memory with the file

The block defines one small C# method through `Add-Type`. For a function name, it finds the function's address in this PowerShell process, reads its first 16 bytes, works out where the same bytes sit in the DLL file on disk (the section table maps the address to a file offset), reads them there, and prints `same` or `DIFFERENT`. It only reads. Run it in the Administrator PowerShell on the VM:

**Windows PowerShell**

```powershell
# Define [NsCheck]::Bytes: a function's first 16 bytes in this process's memory, compared with the same bytes in the DLL file
Add-Type -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices;
public static class NsCheck {
  [DllImport("kernel32", CharSet = CharSet.Unicode)] static extern IntPtr GetModuleHandleW(string name);
  [DllImport("kernel32", CharSet = CharSet.Unicode)] static extern IntPtr LoadLibraryW(string name);
  [DllImport("kernel32", CharSet = CharSet.Ansi)] static extern IntPtr GetProcAddress(IntPtr module, string name);
  public static string Bytes(string dll, string fn) {
    IntPtr h = GetModuleHandleW(dll);
    if (h == IntPtr.Zero) h = LoadLibraryW(dll);
    IntPtr p = GetProcAddress(h, fn);
    long rva = p.ToInt64() - h.ToInt64();
    byte[] mem = new byte[16];
    Marshal.Copy(p, mem, 0, 16);
    byte[] f = File.ReadAllBytes(Path.Combine(Environment.SystemDirectory, dll));
    int pe = BitConverter.ToInt32(f, 0x3c);
    int nsec = BitConverter.ToUInt16(f, pe + 6);
    int sec = pe + 24 + BitConverter.ToUInt16(f, pe + 20);
    long off = -1;
    for (int i = 0; i < nsec; i++) {
      int s = sec + 40 * i;
      uint vs = BitConverter.ToUInt32(f, s + 8), va = BitConverter.ToUInt32(f, s + 12), raw = BitConverter.ToUInt32(f, s + 20);
      if (rva >= va && rva < va + vs) off = rva - va + raw;
    }
    byte[] disk = new byte[16];
    Array.Copy(f, off, disk, 0, 16);
    string m = BitConverter.ToString(mem).Replace("-", " ");
    string d = BitConverter.ToString(disk).Replace("-", " ");
    return String.Format("{0,-24} {1,-9} {2}", fn, m == d ? "same" : "DIFFERENT", m) + (m == d ? "" : "  disk: " + d);
  }
}
'@
# Check six ntdll.dll functions that an EDR watches (or hooks) and one it doesn't need to
foreach ($f in 'NtOpenProcess', 'NtReadVirtualMemory', 'NtWriteVirtualMemory', 'NtAllocateVirtualMemory', 'NtProtectVirtualMemory', 'NtCreateThreadEx', 'NtClose') { [NsCheck]::Bytes('ntdll.dll', $f) }
```

The course's run printed:

```text
NtOpenProcess            same      4C 8B D1 B8 26 00 00 00 F6 04 25 08 03 FE 7F 01
NtReadVirtualMemory      same      4C 8B D1 B8 3F 00 00 00 F6 04 25 08 03 FE 7F 01
NtWriteVirtualMemory     same      4C 8B D1 B8 3A 00 00 00 F6 04 25 08 03 FE 7F 01
NtAllocateVirtualMemory  same      4C 8B D1 B8 18 00 00 00 F6 04 25 08 03 FE 7F 01
NtProtectVirtualMemory   same      4C 8B D1 B8 50 00 00 00 F6 04 25 08 03 FE 7F 01
NtCreateThreadEx         same      4C 8B D1 B8 C9 00 00 00 F6 04 25 08 03 FE 7F 01
NtClose                  same      4C 8B D1 B8 0F 00 00 00 F6 04 25 08 03 FE 7F 01
```

Every function matched the file, so nothing had patched them in this process, although Microsoft Defender Antivirus and Sysmon were both running. The bytes have the same shape each time: `4C 8B D1` moves the first argument into the register the system call uses, and `B8` loads a number into EAX. That number is the system call number, `26` hexadecimal for `NtOpenProcess` on this build and `0F` for `NtClose`; the stub passes it to the kernel. Try it Part 1 decodes these bytes in WSL2 and compares them with a made-up hooked copy.

On a machine with a hooking EDR, some lines would print `DIFFERENT`, and that is expected. What matters is knowing which differences your own product makes, so a new one stands out.

### Check your understanding

1. Name the parts of a typical EDR and say where each one runs.
2. Why is a hook in a process's own copy of `ntdll.dll` easy for malicious code in that process to defeat?
3. The block printed `same` for every function. What does that tell you, and what doesn't it tell you?

## Kernel callbacks

### The problem

If a hook in the process can be undone by the process, the sensor has to sit where the process can't reach: in the kernel. Windows offers drivers documented registration points there, each of which calls the driver back when something happens.

### What the kernel tells a driver

A **kernel callback** is a routine a driver registers with Windows so that the kernel calls it each time a certain kind of event happens. Microsoft's driver documentation describes five that EDRs depend on.

- **Process creation and exit.** `PsSetCreateProcessNotifyRoutineEx` registers a routine that runs when a process is created or exits. At creation it receives a structure with the new process's parent, the process and thread that actually created it (Microsoft notes that the parent and the creator aren't necessarily the same), the executable's file name and the command line. The driver can also set an error code in that structure to stop the process from being created. Registration fails unless the driver's image was built with the flag that forces signature checking.
- **Thread creation.** `PsSetCreateThreadNotifyRoutine` calls a routine when any thread in the system is created or deleted, with the process ID and thread ID. Sysmon's event 8, CreateRemoteThread, records a thread one process starts in another.
- **Handles to processes and threads.** `ObRegisterCallbacks` registers routines for handle operations on processes, threads and desktops; the callbacks must be in a signed kernel image. Microsoft's description of the pre-operation information says the routine can change the access granted "to restrict the access that is granted", and can never add rights. An **object callback** of this kind can see that a program asked for read access to LSASS's memory, and can take that right off the handle before the program gets it.
- **Image loads.** `PsSetLoadImageNotifyRoutine` calls a routine whenever an image is mapped into memory: a driver, an EXE or a DLL. Microsoft's callback page says it runs after the image is mapped and before its entry point runs, and that the process ID is zero when the image is a driver.
- **Registry operations.** A registry filtering driver registers a callback with `CmRegisterCallbackEx` and is told about each registry operation before the configuration manager processes it. Microsoft's page says such a driver can handle the operation itself, redirect it, or change its result.

These callbacks see the action itself, not a program's description of it, so code in user mode can't skip them by avoiding `ntdll.dll`. They aren't unlimited. They report these kinds of event, not every operation one process performs on another's memory, which [Protecting the sensor](14-10_protecting-the-sensor.md) (Lesson 14.10)'s Threat-Intelligence provider covers. They depend on the kernel staying trustworthy, which is why Windows guards which drivers may load, also in [Protecting the sensor](14-10_protecting-the-sensor.md) (Lesson 14.10). And the product still has to keep and forward what the callbacks report, so the agent's own filtering decides what you see.

### Sysmon is a callback driver

Sysmon is a convenient way to watch this kind of telemetry, because Microsoft documents what each of its event IDs records, and you write its filter yourself. Its driver, `SysmonDrv`, installs as a boot-start driver, as Microsoft's Sysmon page says, so that it can record activity from early in the boot. Its process events (1, and 5 for exit), its remote-thread event (8), its handle event (10, ProcessAccess), its driver and image events (6 and 7) and its registry events (12 to 14) record the same kinds of activity as the five callbacks above. The configuration file then decides which of them are written to the log.

### Worked example: watching the callbacks through Sysmon

The block lists the event types in the lab's Sysmon configuration and whether each one includes or excludes what matches its rules. Then it starts Notepad, adds a Run value that would start Notepad at sign-in, removes it, closes Notepad, and asks Sysmon what it recorded. The Run value is a lab value and is gone before the block ends; the key it lives in is the one persistence uses, which is why the configuration watches it. In the Administrator PowerShell:

**Windows PowerShell**

```powershell
# List the event types in the lab's Sysmon configuration and whether each one includes or excludes what matches
Select-Xml -Path C:\NorthstarLab\sysmonconfig-export.xml -XPath '//EventFiltering//*[@onmatch]' | ForEach-Object { '{0,-24} {1,-8} {2} rules' -f $_.Node.LocalName, $_.Node.onmatch, $_.Node.ChildNodes.Count } | Sort-Object -Unique
# Remember the time, so the searches below start here
$t0 = Get-Date
# Start Notepad and keep its process object
$n = Start-Process notepad.exe -PassThru
# Create this account's Run key if it isn't there yet (a new profile may not have one)
if (-not (Test-Path HKCU:\Software\Microsoft\Windows\CurrentVersion\Run)) { New-Item HKCU:\Software\Microsoft\Windows\CurrentVersion\Run | Out-Null }
# Add a Run value that would start Notepad at sign-in (a lab value, removed again below)
Set-ItemProperty -Path HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name NorthstarLabTest -Value notepad.exe
# Remove the value
Remove-ItemProperty -Path HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name NorthstarLabTest
# Stop Notepad, then give Sysmon 5 seconds to write its events
Stop-Process -Id $n.Id; Start-Sleep 5
# Count Sysmon's events since $t0 by event ID
Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; StartTime = $t0 } | Group-Object Id | Sort-Object { [int]$_.Name } | Select-Object Name, Count | Format-Table -AutoSize
# Show the Notepad creation and the registry events: time, ID and the fields that matter
Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; StartTime = $t0; Id = 1, 5, 12, 13 } | Where-Object { $_.Message -match 'notepad|NorthstarLabTest' } | Sort-Object TimeCreated | ForEach-Object { $m = $_.Message; '{0:HH:mm:ss} {1,2} {2}' -f $_.TimeCreated, $_.Id, (($m -split "`r?`n" | Where-Object { $_ -match '^(EventType|Image|ParentImage|TargetObject|Details):' }) -join ' | ') }
```

The course's run printed:

```text
CreateRemoteThread       exclude  21 rules
DnsQuery                 exclude  769 rules
DriverLoad               exclude  13 rules
FileCreate               exclude  53 rules
FileCreate               include  212 rules
FileCreateStreamHash     exclude  1 rules
FileCreateStreamHash     include  77 rules
FileCreateTime           exclude  35 rules
FileCreateTime           include  13 rules
ImageLoad                include  3 rules
NetworkConnect           exclude  41 rules
NetworkConnect           include  345 rules
PipeEvent                include  27 rules
ProcessAccess            include  3 rules
ProcessCreate            exclude  493 rules
ProcessTerminate         exclude  1 rules
ProcessTerminate         include  9 rules
RawAccessRead            include  3 rules
RegistryEvent            exclude  235 rules
RegistryEvent            include  515 rules
WmiEvent                 exclude  3 rules

Name Count
---- -----
1        7
11       2
12       1
13       1

08:42:33  1 Image: C:\Windows\System32\notepad.exe | ParentImage: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
08:42:33 13 EventType: SetValue | Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe | TargetObject: HKU\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Run\NorthstarLabTest | Details: notepad.exe
08:42:33 12 EventType: DeleteValue | Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe | TargetObject: HKU\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Run\NorthstarLabTest
```

Every action reached the kernel's callbacks; the configuration decided what was kept. `ProcessCreate exclude` keeps every new process except 493 known noisy ones, so Notepad's creation is event 1, with PowerShell as its parent. `RegistryEvent include` keeps only changes under the 515 listed keys, and the Run key is one of them, so the value's creation is event 13 (`SetValue`) and its deletion event 12 (`DeleteValue`). Notepad's exit left no event 5, because `ProcessTerminate include` lists only nine programs. `ProcessAccess include` has three rules, so a handle to most processes is never logged: the object callback saw it, and the configuration discarded it. [Credential dumping from LSASS](../C_Attack_and_defense_pairs/C-03_credential-dumping-from-lsass.md) (Lesson C.3) adds a rule for exactly that reason.

The run's key path starts `HKU\.DEFAULT`, not your own security identifier, because the course's run had no user profile loaded; that is also why the block creates the Run key when it's missing. In your own Administrator window, `HKCU` is your account and the path shows your SID.

### Check your understanding

4. A program reads LSASS's memory without ever calling `ntdll.dll`. Which kernel callback still sees it, and what can a product do in that callback?
5. Notepad's start was recorded and its exit wasn't. Was the exit invisible to Sysmon's driver? Explain.
6. Why does a process-creation callback receive both a parent process ID and a creating process ID?

## Minifilters, named pipes and network filters

### The problem

Callbacks cover processes, threads, handles, images and the registry. They don't cover reading and writing files, the named pipes programs use to talk to each other, or network connections. Each of those has its own filtering layer, and each has its own way to list who is attached.

### Minifilters and altitudes

File operations pass through the Filter Manager, a Windows driver that is active once a file system filter is loaded. A **minifilter** is a driver that registers with the Filter Manager for the file operations it wants, with a routine that runs before the operation, after it, or both. Antivirus scanning on open, logging of file creation and ransomware protection all work this way.

Several minifilters can watch the same volume, so their order matters. Each has an **altitude**, a number Microsoft assigns from ranges reserved for each kind of filter. Microsoft's page says the routines that run before an operation are called from the highest altitude down, and those that run after it from the lowest up. It lists the ranges by load order group, including FSFilter Anti-Virus (320000 to 329999) and FSFilter Activity Monitor (360000 to 389999), whose filters "observe and report on file I/O".

### Named pipes

A **named pipe** is a channel one process (the server) creates and others connect to, on the same computer or, through the Server service, across the network. Its name has the form `\\.\pipe\name`. Windows' own services use pipes constantly (the run's list includes `lsass`, `srvsvc` and `eventlog`), and Microsoft's Sysmon page notes that malware often uses named pipes to talk between its processes. It also says event 17 is logged when a pipe is created and 18 when a client connects.

Pipes live in their own file system, `\Device\NamedPipe`, and a minifilter can attach to it like any volume. That is how a product sees them.

### Network filters

Network activity goes through the **Windows Filtering Platform (WFP)**, which Microsoft describes as the platform for firewalls, intrusion detection, antivirus and network monitoring tools, with filtering at several layers of the network stack. Windows Defender Firewall is built on it. A product adds filters, and for anything more than allow or block it adds a **callout**: driver code that WFP calls at a chosen layer, which can inspect, log or modify the traffic. Microsoft's callout page names deep inspection, packet and stream modification and data logging.

### Worked example: who is attached to this host

The block lists the minifilters and their altitudes, shows which are attached to the pipe file system, creates a lab pipe and checks whether Sysmon logged it, then saves WFP's state and counts its callouts. In the Administrator PowerShell:

**Windows PowerShell**

```powershell
# List the minifilters: name, how many volumes each is attached to, and its altitude
fltmc filters
# Show which filters are attached to the named pipe file system
fltmc instances | Select-String 'NamedPipe'
# Remember the time
$t0 = Get-Date
# Create a lab named pipe, northstar-lab-pipe, and keep it open for 3 seconds
$p = New-Object System.IO.Pipes.NamedPipeServerStream('northstar-lab-pipe'); Start-Sleep 3
# Confirm the pipe exists among the machine's pipes, then close it
Get-ChildItem \\.\pipe\ | Where-Object Name -eq 'northstar-lab-pipe' | Select-Object -ExpandProperty FullName; $p.Dispose()
# Wait, then look for a Sysmon pipe event (17 created, 18 connected) about it; no error if none
Start-Sleep 3; Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; StartTime = $t0; Id = 17, 18 } -ErrorAction SilentlyContinue | Where-Object Message -match 'northstar' | Select-Object TimeCreated, Id; 'pipe events found: ' + @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; StartTime = $t0; Id = 17, 18 } -ErrorAction SilentlyContinue | Where-Object Message -match 'northstar').Count
# Save the Windows Filtering Platform's state (filters, callouts, providers) to an XML file
netsh wfp show state file=C:\NorthstarLab\wfpstate.xml
# Count the callouts (only a callout has an applicableLayer), then list Microsoft Defender's (names begin windefend_)
([regex]::Matches((Get-Content C:\NorthstarLab\wfpstate.xml -Raw), '<applicableLayer>')).Count; ([regex]::Matches((Get-Content C:\NorthstarLab\wfpstate.xml -Raw), '<name>(windefend_[^<]+)</name>') | ForEach-Object { $_.Groups[1].Value }) -join ', '
```

The course's run printed:

```text
Filter Name                     Num Instances    Altitude    Frame
------------------------------  -------------  ------------  -----
bindflt                                 1       409800         0
UCPD                                    4       385250.5       0
SysmonDrv                               3       385201         0
WdFilter                                4       328010         0
applockerfltr                           3       265000         0
storqosflt                              0       244000         0
wcifs                                   0       189900         0
CldFlt                                  0       180451         0
bfs                                     6       150000         0
FileCrypt                               0       141100         0
luafv                                   1       135000         0
UnionFS                                 0       130850         0
npsvctrig                               1        46000         0
Wof                                     1        40700         0
FileInfo                                4        40500         0

SysmonDrv             \Device\NamedPipe                         385201     Sysmon Instance           0     00000004
bfs                   \Device\NamedPipe                         150000     bfs                       0     0000000f
npsvctrig             \Device\NamedPipe                          46000     npsvctrig                 0     00000008
\\.\pipe\northstar-lab-pipe
pipe events found: 0
Data collection successful; output = C:\NorthstarLab\wfpstate.xml

91
windefend_stream_v4, windefend_stream_v4, windefend_stream_v6, windefend_stream_v6, windefend_datagram_v4, windefend_datagram_v4, windefend_datagram_v6, windefend_datagram_v6, windefend_resource_assignment_v4, windefend_resource_assignment_v4, windefend_resource_assignment_v6, windefend_resource_assignment_v6, windefend_auth_recv_accept_v4, windefend_auth_recv_accept_v4, windefend_flow_established_v4, windefend_flow_established_v4, windefend_flow_established_v6, windefend_flow_established_v6
```

`WdFilter`, Microsoft Defender Antivirus's minifilter, sits at 328010, inside the Anti-Virus range, and is attached to four volumes. `SysmonDrv` sits at 385201, in the Activity Monitor range, three volumes, one of them `\Device\NamedPipe`. Because Defender is lower than Sysmon, Sysmon's routine sees an operation before Defender's does, and Defender's after-operation routine runs first. A minifilter with zero instances, such as `wcifs` here, is loaded but attached to nothing.

The lab pipe existed: `\\.\pipe\northstar-lab-pipe` was in the machine's list. Sysmon's driver was attached where it could see it, and still no event was written, because the configuration's `PipeEvent include` lists 27 rules for known pipe names and this one isn't among them. That is the same lesson as Notepad's exit, and it's the answer to half of Pat's question: the sensor saw it, and the rule chose not to keep it.

WFP had 91 callouts. Defender's are named `windefend_` and sit at the stream, datagram, connection setup and established-flow layers, in IPv4 and IPv6 versions; each name prints twice because the state file lists it under its layer as well. Those are the places Defender's network protection is attached inside the host's network stack.

### Check your understanding

7. Why must altitudes be unique and assigned, rather than chosen freely by each product?
8. A rule should alert whenever a process creates a pipe named like a known remote-control tool's. The lab pipe in the run wasn't logged. What would you change, and where?
9. An analyst says "Defender can't see this connection, it's encrypted". Which part of the run's output suggests otherwise, and what is the limit?

## Configuring the EDR: device groups, automation and rules

### The problem

The sensor decides what an EDR can see. The console decides what happens next: which analysts see which devices, whether the product removes a malicious file by itself or waits for a person, which alerts are hidden, and what extra telemetry is collected. Those choices sit in a few settings pages, they are made once and then forgotten, and a wrong one either leaves a domain controller to automation nobody approved or leaves malware waiting a week for an approval nobody saw. Microsoft Defender for Endpoint is the example here, because its settings are documented in detail; the course has no tenant, so the lab models the rules rather than clicking through them.

### Device groups and automation levels

A **device group** in Defender for Endpoint is a set of devices, chosen by conditions on device name, domain, tag and OS platform, that gets its own automated remediation level and its own list of Microsoft Entra user groups who can see its alerts and data. Microsoft's device group page gives the rules. A device must match all of a group's conditions; several values of one condition are joined by OR. When a device matches more than one group it joins only the highest ranked one, where rank 1 is highest. A device that matches none lands in Ungrouped devices (default), which can't be deleted or re-ranked but does have its own remediation level. Access can be given only to Entra groups that already hold an RBAC role, and a group with no Entra groups assigned is visible to every user with portal access.

The **automation level** says which repairs Defender may make on its own. Microsoft's page says that since September 1, 2026 automated investigation no longer runs as a separate investigation you can open or start by hand: it's part of the antivirus protection and runs by itself. The level still decides whether its repairs wait for approval. Microsoft's automation levels page lists five: *Full - remediate threats automatically*, which it recommends and which is the default for tenants created on or after August 16, 2020 with no device groups; *Semi - require approval for all folders*; *Semi - require approval for core folders remediation*, where core folders include `\windows\*`; *Semi - require approval for non-temp folders remediation*, where temporary folders include `\users\*\downloads\*` and `\windows\temp\*`; and *No automated response*, which it doesn't recommend. Actions waiting for approval appear in the Action center's Pending tab and time out after seven days, which counts the same as a rejection. Taken actions are on the History tab and can be undone.

### Advanced features, rules and custom collection

Three more settings pages finish the picture.

- **Advanced features** (Settings, Endpoints, Advanced features) are tenant-wide switches. Among them: *Restrict correlation to within scoped device groups*, so alerts from groups one team can't see aren't merged into one incident; *Enable EDR in block mode*, which blocks what EDR detects even when Microsoft Defender Antivirus is in passive mode; *Automatically resolve alerts* where no threat was found or the threat was remediated; *Allow or block file* and *Custom network indicators*, which the indicator lists depend on; *Tamper protection*; *Live response*, *Live response for servers* and *Allow unsigned script execution in live response*; and *Device discovery* for unmanaged devices.
- **Rules** hold alert suppression and indicators. An **alert suppression rule** hides alerts known to be innocuous, such as a known tool, from the portal; Microsoft's page says it needs Security Administrator, and that editing a rule can release the alerts it already suppressed. Indicators are the allow and block lists for files, IP addresses, domains and URLs that the advanced features above turn on.
- **Custom data collection** adds telemetry beyond the default, with filters on fields such as folder paths, process names and network connections, written to `DeviceCustomProcessEvents`, `DeviceCustomFileEvents`, `DeviceCustomNetworkEvents`, `DeviceCustomImageLoadEvents` and `DeviceCustomScriptEvents`. Microsoft's page says it needs a connected Microsoft Sentinel workspace, targets devices only by dynamic tags, and stops a rule on a device for the rest of a rolling 24 hours once it has collected 75,000 events there.

### Worked example: where each device lands

`edrpolicy.py` holds three ranked groups, the default group and six made-up devices, and applies Microsoft's matching and automation rules to one malicious file on each device. Run it in WSL; it reads nothing and writes nothing.

**Linux**

```bash
# Make a folder for this section's model and move into it
mkdir -p ~/m14lab/edrpolicy && cd ~/m14lab/edrpolicy
# Write edrpolicy.py: a teaching model of an EDR's device groups and automation levels, shaped like Defender for Endpoint's settings (made-up devices)
cat > edrpolicy.py <<'PY'
#!/usr/bin/env python3
"""Which device group each device lands in, who can see it, and what automated remediation does on it.
A teaching model of Defender for Endpoint's rules, not the product: a device joins only the highest ranked group
whose conditions it ALL matches (values of one condition are ORed); anything unmatched is Ungrouped devices (default)."""
import fnmatch

DEVICES = [  # name, domain, OS, tags
    ("DC01", "lab.test", "Windows Server 2025", []),
    ("SRV-FILE1", "lab.test", "Windows Server 2025", []),
    ("SRV-APP2", "lab.test", "Windows Server 2025", ["lab-bench"]),     # tagged by mistake during a test
    ("BENCH-PC", "lab.test", "Windows 11", ["lab-bench"]),
    ("WS-0101", "lab.test", "Windows 11", []),
    ("WS-0199", "corp.lab.test", "Windows 11", []),
]
GROUPS = [  # rank, name, conditions, automation level, Entra groups with access ([] means every user with portal access)
    (1, "Lab bench", {"tag": ["lab-bench"]}, "Full - remediate threats automatically", []),
    (2, "Servers", {"os": ["Windows Server 2025", "Windows Server 2022"]},
     "Semi - require approval for all folders", ["SOC-Tier2"]),
    (3, "Workstations", {"os": ["Windows 11"], "domain": ["lab.test"]},
     "Semi - require approval for non-temp folders", ["SOC-Tier1", "SOC-Tier2"]),
]
UNGROUPED = ("-", "Ungrouped devices (default)", {}, "Semi - require approval for all folders", [])
TEMP = [r"\users\*\appdata\local\temp\*", r"\windows\temp\*", r"\users\*\downloads\*"]   # three of Microsoft's examples
FINDING = {d[0]: r"c:\users\pwalsh\downloads\invoice-viewer.exe" for d in DEVICES}       # one file to remediate on each
FINDING["SRV-FILE1"] = r"c:\shares\finance\invoice-viewer.exe"
FINDING["DC01"] = r"c:\windows\system32\invoice-viewer.exe"

def matches(device, cond):
    name, domain, os_, tags = device
    have = {"name": [name], "domain": [domain], "os": [os_], "tag": tags}
    return all(any(v in have[k] for v in values) for k, values in cond.items())

def decide(level, path):
    p = path.lower()[2:]                                   # drop the drive letter, as Microsoft's folder patterns do
    temp = any(fnmatch.fnmatch(p, t) for t in TEMP)
    if level.startswith("Full"):
        return "remediated automatically (Action center, History)"
    if level.endswith("all folders") or (level.endswith("non-temp folders") and not temp):
        return "pending approval (Action center, Pending; times out after 7 days)"
    return "remediated automatically (Action center, History)"

for d in DEVICES:
    rank, group, _c, level, access = next((g for g in GROUPS if matches(d, g[2])), UNGROUPED)
    print(f"{d[0]:9s} -> {group} (rank {rank}); seen by {', '.join(access) or 'everyone with portal access'}")
    print(f"          {level}: {FINDING[d[0]]} {decide(level, FINDING[d[0]])}")
PY
# Place each device and see what automated remediation would do with one malicious file on it
python3 edrpolicy.py
```

Expected result:

```text
DC01      -> Servers (rank 2); seen by SOC-Tier2
          Semi - require approval for all folders: c:\windows\system32\invoice-viewer.exe pending approval (Action center, Pending; times out after 7 days)
SRV-FILE1 -> Servers (rank 2); seen by SOC-Tier2
          Semi - require approval for all folders: c:\shares\finance\invoice-viewer.exe pending approval (Action center, Pending; times out after 7 days)
SRV-APP2  -> Lab bench (rank 1); seen by everyone with portal access
          Full - remediate threats automatically: c:\users\pwalsh\downloads\invoice-viewer.exe remediated automatically (Action center, History)
BENCH-PC  -> Lab bench (rank 1); seen by everyone with portal access
          Full - remediate threats automatically: c:\users\pwalsh\downloads\invoice-viewer.exe remediated automatically (Action center, History)
WS-0101   -> Workstations (rank 3); seen by SOC-Tier1, SOC-Tier2
          Semi - require approval for non-temp folders: c:\users\pwalsh\downloads\invoice-viewer.exe remediated automatically (Action center, History)
WS-0199   -> Ungrouped devices (default) (rank -); seen by everyone with portal access
          Semi - require approval for all folders: c:\users\pwalsh\downloads\invoice-viewer.exe pending approval (Action center, Pending; times out after 7 days)
```

Read it device by device. DC01 and SRV-FILE1 are servers, so they wait for SOC-Tier2's approval: the right call for a domain controller, where an automatic deletion in `\windows\system32` could break the directory. SRV-APP2 is the problem. Someone tagged it `lab-bench` during a test, the Lab bench group is rank 1, so it left the Servers group, lost its access list, and now gets full automation that every portal user can see. Nothing about the server changed except a tag. WS-0101's file is in Downloads, a temporary folder, so even its semi-automatic level removes it at once. WS-0199 is in `corp.lab.test`, which the Workstations group doesn't list, so it fell into the default group, waits for an approval that times out after seven days, and has no access list at all.

Two checks follow from this: list every device's group after any change to tags or ranks, and give Ungrouped devices (default) a sensible level and an access list, because something always ends up there.

### Check your understanding

10. SRV-APP2 is a Windows Server 2025 machine but landed in Lab bench. Explain why, and name two consequences for the team that looks after servers.
11. A team turns on *Restrict correlation to within scoped device groups*. What changes in how an attack that crosses a workstation and a server shows up as incidents?

## Common mistakes

**Reading an EDR's silence as "nothing happened".** The run's pipe and Notepad's exit both reached a sensor and were discarded by its configuration. Before trusting a silence, find out whether the sensor was placed to see the action and whether a rule kept it.

**Trusting a user-mode hook as the only source.** A hook lives in the monitored process's memory, where that process can remove it or go around it. Prefer telemetry from kernel callbacks and filters for anything an attacker would want hidden.

**Treating a memory-and-disk difference as proof of an attack.** A hooking EDR changes those bytes on purpose. Record what your own product changes on a clean machine, so you can tell its hooks from a new patch.

**Copying a configuration without reading its include rules.** Sysmon's `include` groups keep only what their rules name. A ProcessAccess group with three rules logs handles to three kinds of target and no others, by design, and a detection that depends on anything else never fires.

## Try it

This exercise takes about 20 minutes, in WSL2 Ubuntu 24.04 as your ordinary user; it needs `objdump`, which the `binutils` package provides on Ubuntu, and `awk`. It uses the course run's own bytes and filter table, so it works without a Windows VM. Part 3 needs no command.

**Part 1: Read a system call stub, then a hooked one**

Purpose: see what the 16 bytes from the worked example are as instructions, and what a hook looks like next to them.

Do: run the block. It writes `NtOpenProcess`'s 16 bytes from the course's run to a file, and a made-up hooked copy whose first five bytes are a jump (`E9` and a four-byte offset), as Detours' method describes; the rest is left as it was. Then it disassembles both with `objdump`. Then answer: what does the original do with the number `0x26`, what is the hooked copy's first instruction, and why does the text after it look like nonsense?

**Linux**

```bash
# Run the block in a subshell: its settings and cd end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C keeps messages in English, as in the captured output
export LC_ALL=C
# Make the folder ~/m14edr if it is not there yet and work in it
mkdir -p ~/m14edr && cd ~/m14edr
# Write NtOpenProcess's first 16 bytes from the course's run as a binary file (printf turns each \x.. into one byte)
printf '\x4c\x8b\xd1\xb8\x26\x00\x00\x00\xf6\x04\x25\x08\x03\xfe\x7f\x01' > ntopenprocess.bin
# Write a made-up hooked copy: the first five bytes replaced by a jump (E9 and a 4-byte offset), the rest unchanged
printf '\xe9\x3b\x12\x00\x80\x00\x00\x00\xf6\x04\x25\x08\x03\xfe\x7f\x01' > hooked-sample.bin
# Disassemble each file as raw 64-bit code in Intel syntax, skipping objdump's 7 header lines
for f in ntopenprocess.bin hooked-sample.bin; do echo "== $f"; objdump -D -b binary -m i386:x86-64 -M intel "$f" | tail -n +8; done
)
```

```text
== ntopenprocess.bin
   0:	4c 8b d1             	mov    r10,rcx
   3:	b8 26 00 00 00       	mov    eax,0x26
   8:	f6 04 25 08 03 fe 7f 	test   BYTE PTR ds:0x7ffe0308,0x1
   f:	01 
== hooked-sample.bin
   0:	e9 3b 12 00 80       	jmp    0xffffffff80001240
   5:	00 00                	add    BYTE PTR [rax],al
   7:	00 f6                	add    dh,dh
   9:	04 25                	add    al,0x25
   b:	08 03                	or     BYTE PTR [rbx],al
   d:	fe                   	(bad)
   e:	7f 01                	jg     0x11
```

Expected: the original decodes to `mov r10,rcx`, `mov eax,0x26` and a `test` of one byte at `0x7ffe0308`; the hooked copy starts with a `jmp`, followed by instructions that don't make sense, one of them marked `(bad)`.

If it differs: if `objdump` isn't found, install `binutils` with apt; if the output starts with file headers, check that the block's `tail -n +8` is there.

**Part 2: Sort the run's minifilters by altitude**

Purpose: read a host's filter list the way you would on an unfamiliar machine.

Do: run the block. It writes the run's `fltmc filters` table (name, instances, altitude) and prints each filter with the load order group its altitude falls in, for the two ranges this lesson took from Microsoft's page. Then answer: which filters are in the Anti-Virus range, which in the Activity Monitor range, and which product would you expect to see first in each range on a machine with a third-party EDR?

**Linux**

```bash
# Run the block in a subshell: its settings and cd end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C keeps messages and number handling the same on every machine
export LC_ALL=C
# Work in the lab folder from Part 1
mkdir -p ~/m14edr && cd ~/m14edr
# Write filters.txt (up to EOF): the course run's fltmc filters table, name, instances and altitude
cat > filters.txt <<'EOF'
bindflt       1 409800
UCPD          4 385250.5
SysmonDrv     3 385201
WdFilter      4 328010
applockerfltr 3 265000
storqosflt    0 244000
wcifs         0 189900
CldFlt        0 180451
bfs           6 150000
FileCrypt     0 141100
luafv         1 135000
UnionFS       0 130850
npsvctrig     1 46000
Wof           1 40700
FileInfo      4 40500
EOF
# Print each filter, its altitude and the load order group of the two ranges taken from Microsoft's altitude page
awk '{a = $3 + 0; g = "(another group)"; if (a >= 320000 && a < 330000) g = "FSFilter Anti-Virus"; if (a >= 360000 && a < 390000) g = "FSFilter Activity Monitor"; printf "%-14s %-9s %s\n", $1, $3, g}' filters.txt
)
```

```text
bindflt        409800    (another group)
UCPD           385250.5  FSFilter Activity Monitor
SysmonDrv      385201    FSFilter Activity Monitor
WdFilter       328010    FSFilter Anti-Virus
applockerfltr  265000    (another group)
storqosflt     244000    (another group)
wcifs          189900    (another group)
CldFlt         180451    (another group)
bfs            150000    (another group)
FileCrypt      141100    (another group)
luafv          135000    (another group)
UnionFS        130850    (another group)
npsvctrig      46000     (another group)
Wof            40700     (another group)
FileInfo       40500     (another group)
```

Expected: `WdFilter` in FSFilter Anti-Virus; `UCPD` and `SysmonDrv` in FSFilter Activity Monitor; the rest in other groups.

If it differs: check that the here-document kept its columns (the altitude is the third field).

**Part 3: Answer Pat's first question**

Purpose: say what Northstar's endpoints can see, in terms a manager can act on.

Do: no command. Using only this lesson's outputs, write four or five sentences for Pat: where the sensors on the lab VM sit, which actions in the run reached a sensor but were not logged and why, and what one configuration change you would make first.

Expected: a note like the one under Check your answers that separates "seen by a sensor" from "kept by a rule".

## Summary

- An EDR is a kernel driver, a privileged service and sometimes a DLL in each process; telemetry is what they record, detections are rules over it, and robust rules need telemetry an attacker can't avoid.
- A user-mode hook patches a function's first bytes in the process's memory and runs the original through a trampoline; the process can remove it, so compare memory with the file and know what your own product changes.
- Kernel callbacks report process creation and exit, thread creation, handle operations, image loads and registry operations; an object callback can take rights off a handle.
- Sysmon's driver uses the same mechanisms, and its configuration decides what is kept: in the run, a pipe and a process exit were seen and discarded.
- Minifilters watch file and named pipe operations in an order set by their altitudes; `fltmc` lists them.
- The Windows Filtering Platform carries the firewall and products' callouts at several layers of the network stack; `netsh wfp show state` lists them.
- In Defender for Endpoint a device joins only the highest ranked device group whose conditions it all matches, and that group sets its automation level and who can see it. A stray tag moved a server into full automation with no access list; unmatched devices fall into the default group.

### Key terms

- **Trampoline:** the small piece of code a hook builds from a function's removed first instructions, so the original function can still run after the hook.
- **Kernel callback:** a routine a driver registers with Windows so that the kernel calls it each time a certain kind of event happens, such as a process starting.
- **Object callback:** a kernel callback for handle operations on processes, threads and desktops, which can remove access rights from the handle being created.
- **Minifilter:** a file system filter driver that registers with the Filter Manager for chosen file operations and runs before them, after them, or both.
- **Altitude:** the number that sets a minifilter's place among the others on a volume; Microsoft assigns it from ranges reserved for each kind of filter.
- **Named pipe:** a channel one process creates under a name of the form `\\.\pipe\name` for other processes to connect to, on the same computer or across the network.
- **Windows Filtering Platform (WFP):** the Windows platform on which firewalls and security products filter, inspect and change network traffic at several layers of the network stack.
- **Callout:** driver code a product registers with the Windows Filtering Platform at a chosen layer to inspect, log or modify traffic beyond a simple allow or block.
- **Device group:** In Defender for Endpoint, a set of devices chosen by name, domain, tag and OS that gets its own automation level and its own Entra user groups with access; a device joins only the highest ranked group it matches.

## Check your answers

1. **A kernel driver, a privileged service, sometimes a DLL in each process, and a console.** The driver registers for the kernel's notifications and filters; the service adds context, applies rules and sends records on; a DLL, if the product uses one, hooks functions inside each watched process; the console or cloud stores the records and shows the alerts.
2. **Because the hook is in memory that process owns.** Its code can read the patched bytes, write the original ones back, or make the system call without calling the patched function at all, and the hook never runs.
3. **That nothing in this PowerShell process patched those seven functions.** It doesn't tell you about other processes, other functions, or a patch made after the check. It also doesn't tell you the host is safe; it tells you this sensor type isn't in use here, so the telemetry comes from elsewhere.
4. **The object callback, which sees the handle being opened.** Reading another process's memory needs a handle with the right to read it, and opening that handle goes through the object manager whatever code asks. A product's pre-operation routine sees the requested rights and can remove the memory-read right from the handle, so the read fails.
5. **No, the driver saw it.** The kernel reported the exit to every registered process routine, Sysmon's included. Sysmon's `ProcessTerminate include` group lists only nine programs, and Notepad isn't one, so the event was dropped before it reached the log.
6. **Because the parent isn't always the creator.** Microsoft's description of the structure says the parent process is not necessarily the process that created the new one, and gives the creating process and thread separately, so a detection can compare the two and notice when they differ.
7. **Because the order decides who sees an operation first.** An antivirus filter has to run where it can block a file before other filters act on it, and an activity monitor where it sees what really happened. Microsoft assigns altitudes from ranges per load order group so products land in a known order and two can't claim the same place.
8. **Add an include rule for that pipe name to the Sysmon configuration's PipeEvent group.** The driver was attached to `\Device\NamedPipe` and the pipe existed, so the sensor was in place; the configuration kept only 27 known names. Test the rule by creating a lab pipe with that name and checking for event 17.
9. **The `windefend_` callouts at the stream, datagram and flow layers.** They show Defender attached inside the host's own network stack, where it sees each connection with the process behind it, which a sensor on the wire can't. The limit: a callout at the stream layer sees the bytes the TCP stack carries, and for a TLS connection the application has encrypted those before they arrive. The run shows where Defender is attached, not what it can read; a claim about decryption needs the product's own documentation.

10. **Its tag matched the rank 1 group.** A device joins only the highest ranked group whose conditions it matches, and Lab bench (rank 1) asks only for the `lab-bench` tag. So SRV-APP2 left Servers: it now gets full automation instead of approval, and its alerts are visible to everyone with portal access instead of only SOC-Tier2.
11. **The attack can become two incidents.** With the setting on, alerts that cross device groups are no longer correlated into a single incident, so the workstation team and the server team each see their own part. It lets each team act on what it can access, but someone has to join the two halves again.

**Try it answers.**

1. **The original loads the system call number into EAX; the hooked copy jumps away first.** The course's run printed the original as `mov r10,rcx`, `mov eax,0x26`, `test BYTE PTR ds:0x7ffe0308,0x1`, and the hooked copy as a `jmp`, followed by three `add` instructions, an `or`, a byte `objdump` marks `(bad)` and a `jg`. `0x26` is `NtOpenProcess`'s system call number on that build, which the stub passes to the kernel. After the hook's five bytes the CPU never runs what follows, so `objdump` decodes the leftover bytes of the old instructions as whatever instructions those bytes happen to form.
2. **`WdFilter` is in FSFilter Anti-Virus; `UCPD` and `SysmonDrv` are in FSFilter Activity Monitor.** The others are in groups this lesson didn't take ranges for. A third-party EDR's file filter usually registers as an anti-virus filter if it blocks files and as an activity monitor if it only records; check its altitude against Microsoft's list before assuming either.
3. **Separate seeing from keeping, and name one change.** A model note: "On the lab VM, Microsoft Defender and Sysmon watch from the kernel: Defender's file filter and network callouts, and Sysmon's process, registry and pipe sensors; nothing hooks programs in memory. In our run, every action reached a sensor, but Sysmon's configuration kept only some of them: a new process and a Run-key change were logged, while a process exit and a new named pipe were seen and dropped. The first change I'd make is to the configuration's ProcessAccess group, so that handles opened to LSASS are kept, as *Credential dumping from LSASS* does, and to test it in the lab. Whether the agent is still looking is the second half of your question, and *Protecting the sensor* answers it."

## Sources and further reading

Sources checked as of December 5, 2026. The worked examples' outputs come from the course's run on Win11-Eval on December 5, 2026; the Try it data is that run's output.

- Microsoft Learn (Windows drivers): [PsSetCreateProcessNotifyRoutineEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreateprocessnotifyroutineex) (creation and exit, the integrity-check flag) and [PS_CREATE_NOTIFY_INFO](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_ps_create_notify_info) (parent and creating thread, image name, command line, `CreationStatus` to stop creation); [PsSetCreateThreadNotifyRoutine](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreatethreadnotifyroutine); [ObRegisterCallbacks](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obregistercallbacks) and [OB_PRE_CREATE_HANDLE_INFORMATION](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_ob_pre_create_handle_information) (restricting, never adding, access); [PsSetLoadImageNotifyRoutine](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetloadimagenotifyroutine) and [PLOAD_IMAGE_NOTIFY_ROUTINE](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nc-ntddk-pload_image_notify_routine) (drivers and user images, process ID zero for drivers, before the entry point); [Filtering registry calls](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/filtering-registry-calls).
- Microsoft Learn: [Filter Manager concepts](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/filter-manager-concepts) (call order by altitude) and [Load order groups and altitudes for minifilter drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/load-order-groups-and-altitudes-for-minifilter-drivers) (Microsoft-allocated altitudes; FSFilter Anti-Virus 320000 to 329999, FSFilter Activity Monitor 360000 to 389999).
- Microsoft Learn: [Named pipes](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipes) and [Pipe names](https://learn.microsoft.com/en-us/windows/win32/ipc/pipe-names); [Windows Filtering Platform](https://learn.microsoft.com/en-us/windows/win32/fwp/windows-filtering-platform-start-page) and [Introduction to WFP callout drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/introduction-to-windows-filtering-platform-callout-drivers).
- Microsoft Sysinternals, [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) (read at v15.22; v15.31 followed on December 15, 2026): event IDs 1, 4 to 8, 10, 12 to 14, 16 to 18 and 255, and the boot-start driver.
- Microsoft Research, [Detours: interception overview](https://github.com/microsoft/Detours/wiki/OverviewInterception): the jump over the target's first instructions and the trampoline.
- Run on Win11-Eval: `fltmc` (its usage text lists `filters`, `instances` and `volumes`), `netsh wfp show /?` and `netsh wfp show state`, `Get-ChildItem \\.\pipe\`, and the lab Sysmon configuration; `objdump` (GNU binutils 2.42) in WSL2 for Try it.
- Microsoft Learn, [Create and manage device groups in Microsoft Defender for Endpoint](https://learn.microsoft.com/en-us/defender-endpoint/machine-groups) (updated July 29, 2026; read December 19, 2026): conditions on name, domain, tag and OS, AND between conditions and OR between values, rank, Ungrouped devices (default), Entra groups with RBAC roles, and access for all users when none is assigned.
- Microsoft Learn, [Automation levels in automated investigation and remediation](https://learn.microsoft.com/en-us/defender-endpoint/automation-levels) (updated July 2, 2026; read December 19, 2026, and again January 1, 2027): the change of September 1, 2026, the five levels, the defaults by tenant date, core and temporary folders, Pending and History, and the seven-day timeout.
- Microsoft Learn, [Configure advanced features in Defender for Endpoint](https://learn.microsoft.com/en-us/defender-endpoint/advanced-features) (updated September 15, 2026; read December 19, 2026): scoped correlation, EDR in block mode, auto-resolve, allow or block file, custom network indicators, tamper protection, live response and device discovery.
- Microsoft Learn, [Manage suppression rules](https://learn.microsoft.com/en-us/defender-endpoint/manage-suppression-rules) (updated July 29, 2026; read December 19, 2026): what suppression rules are for, Settings, Endpoints, Rules, Alert suppression, the role needed, and releasing suppressed alerts.
- Microsoft Learn, [Custom data collection in Microsoft Defender for Endpoint](https://learn.microsoft.com/en-us/defender-endpoint/custom-data-collection) (updated November 1, 2026; read December 19, 2026): the five DeviceCustom tables, the Sentinel workspace, dynamic tags only, and the 75,000-event limit per rule per device in 24 hours.

---

Previous: [Wazuh in depth: response and integrations](14-08_wazuh-response.md) (Lesson 14.8)

[Module 14 overview](00_Module_overview.md)

Next: [Protecting the sensor](14-10_protecting-the-sensor.md) (Lesson 14.10)

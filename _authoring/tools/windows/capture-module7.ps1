<#
Northstar Mission Academy: Module 7 capture script (authoring only).

Runs the Windows commands that Lessons 7.1 to 7.7 (and a few items owed by
5.4, 5.5 and 6.1) show, and saves their real output for the lesson writers.

What it changes, all undone in the cleanup step at the end:
  - creates a restore point first (if System Protection is on)
  - creates a local test user "nslab-user" and adds it to "Remote Desktop Users"
  - temporarily enables Process Creation auditing, command lines in 4688,
    and PowerShell script block logging (saved and restored exactly)
  - creates C:\NorthstarLab, a test SMB share and a test firewall rule
  - registers a test service "NSLabTestSvc" (it never runs)
  - downloads Sysmon from Microsoft Sysinternals, installs it with a tiny
    config, generates one event, then uninstalls it
  - writes the harmless EICAR antivirus test string to a file, which
    Microsoft Defender should detect and quarantine (that's the point)

Privacy: your computer name, user name, full name, email addresses and
machine SID are replaced in every output file before it's saved.
Review the files in .\output before telling Assistant they're ready.

Run it from an Administrator PowerShell window, in this folder:
  powershell -NoProfile -ExecutionPolicy Bypass -File .\capture-module7.ps1
#>

$ErrorActionPreference = 'Continue'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$out = Join-Path $here 'output'
$lab = 'C:\NorthstarLab'
$raw = Join-Path $env:TEMP 'nslab-raw'
New-Item -ItemType Directory -Force -Path $out, $lab, $raw | Out-Null
$start = Get-Date
$marker = 'NorthstarLabMarker'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Please run this from an Administrator PowerShell window.' -ForegroundColor Red; exit 1 }

# ---------- helpers ----------
function Save-Section($name, [scriptblock]$body) {
    $file = Join-Path $raw ($name + '.txt')
    Write-Host "== $name"
    try {
        $result = & $body 2>&1 | Out-String -Width 220
    } catch {
        $result = "SECTION ERROR: " + $_.Exception.Message
    }
    $result | Out-File -FilePath $file -Encoding utf8
}
function Show($label, [scriptblock]$cmd) {
    "PS> $label"
    try { & $cmd 2>&1 | Out-String -Width 220 } catch { "ERROR: " + $_.Exception.Message }
    ""
}
function Show-Events($log, $ids, $max = 3, [string]$contains = '') {
    $f = @{ LogName = $log; Id = $ids; StartTime = $start }
    $ev = Get-WinEvent -FilterHashtable $f -ErrorAction SilentlyContinue
    if ($contains) { $ev = $ev | Where-Object { $_.Message -like "*$contains*" } }
    if (-not $ev) { "(no matching events in $log for IDs $($ids -join ','))"; return }
    foreach ($e in ($ev | Select-Object -First $max)) {
        "---- $log  Event ID $($e.Id)  $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss zzz'))  ($($e.ProviderName))"
        $e.Message
        "-- EventData fields:"
        try {
            $x = [xml]$e.ToXml()
            foreach ($d in $x.Event.EventData.Data) { "  {0} = {1}" -f $d.Name, $d.'#text' }
        } catch { "  (could not parse XML)" }
        ""
    }
}

# ---------- restore point first ----------
Save-Section '00-restore-point' {
    Show 'Checkpoint-Computer -Description "Northstar Module 7 before" -RestorePointType MODIFY_SETTINGS' {
        Checkpoint-Computer -Description 'Northstar Module 7 before' -RestorePointType MODIFY_SETTINGS -ErrorAction Stop
        'Restore point request completed (Windows skips it silently if one was made in the last 24 hours).'
    }
    Show 'Get-ComputerRestorePoint | Select-Object -Last 3' { Get-ComputerRestorePoint | Select-Object -Last 3 | Format-Table SequenceNumber, CreationTime, Description -AutoSize }
}

# ---------- save state we will change, so cleanup can restore it exactly ----------
$auditBackup = Join-Path $raw 'auditpol-backup.csv'
auditpol /backup /file:"$auditBackup" | Out-Null
$cmdKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
$cmdOld = (Get-ItemProperty -Path $cmdKey -Name ProcessCreationIncludeCmdLine_Enabled -ErrorAction SilentlyContinue).ProcessCreationIncludeCmdLine_Enabled
$sbKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
$sbKeyExisted = Test-Path $sbKey
$sbOld = (Get-ItemProperty -Path $sbKey -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue).EnableScriptBlockLogging

try {
# ---------- 7.1 PowerShell ----------
Save-Section '71-powershell' {
    Show '$PSVersionTable' { $PSVersionTable }
    Show 'Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber' { Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber | Format-List }
    Show 'Get-Command -Verb Get | Measure-Object' { Get-Command -Verb Get | Measure-Object | Select-Object Count }
    Show 'Get-Verb | Measure-Object' { Get-Verb | Measure-Object | Select-Object Count }
    Show 'Get-Service -Name WinDefend, EventLog, Spooler' { Get-Service -Name WinDefend, EventLog, Spooler }
    Show 'Get-Service -Name EventLog | Get-Member -MemberType Property' { Get-Service -Name EventLog | Get-Member -MemberType Property }
    Show 'Get-Service | Where-Object Status -eq Running | Measure-Object' { Get-Service | Where-Object Status -eq Running | Measure-Object | Select-Object Count }
    Show 'Get-Service | Group-Object Status | Select-Object Name, Count' { Get-Service | Group-Object Status | Select-Object Name, Count }
    Show 'Get-Process -Name svchost | Measure-Object' { Get-Process -Name svchost | Measure-Object | Select-Object Count }
    Show 'Get-Process -Name explorer, lsass, svchost -ErrorAction SilentlyContinue | Sort-Object WorkingSet64 -Descending | Select-Object -First 5 Name, Id, @{n="WorkingSetMB";e={[math]::Round($_.WorkingSet64/1MB,1)}}' {
        Get-Process -Name explorer, lsass, svchost -ErrorAction SilentlyContinue | Sort-Object WorkingSet64 -Descending | Select-Object -First 5 Name, Id, @{n='WorkingSetMB'; e={[math]::Round($_.WorkingSet64/1MB,1)}} }
    Show '"text" | Get-Member | Select-Object -First 3 ; (Get-Date) | Get-Member -MemberType Method | Select-Object -First 5' {
        'text' | Get-Member | Select-Object -First 3
        (Get-Date) | Get-Member -MemberType Method | Select-Object -First 5 }
    Show 'Get-Service -Name EventLog | Select-Object Name, Status, StartType, DisplayName | ConvertTo-Json' { Get-Service -Name EventLog | Select-Object Name, Status, StartType, DisplayName | ConvertTo-Json }
    Show 'Get-ExecutionPolicy -List' { Get-ExecutionPolicy -List }
    Show '$ExecutionContext.SessionState.LanguageMode' { $ExecutionContext.SessionState.LanguageMode }
    Set-Content -Path "$lab\hello.ps1" -Value 'Write-Output "hello from a script file"' -Encoding ascii
    Show 'powershell.exe -NoProfile -ExecutionPolicy Restricted -File C:\NorthstarLab\hello.ps1' { & powershell.exe -NoProfile -ExecutionPolicy Restricted -File "$lab\hello.ps1" 2>&1 }
    Show 'powershell.exe -NoProfile -ExecutionPolicy Restricted -Command (Get-Content C:\NorthstarLab\hello.ps1 -Raw)' { & powershell.exe -NoProfile -ExecutionPolicy Restricted -Command (Get-Content "$lab\hello.ps1" -Raw) 2>&1 }
    Show 'Get-Content C:\NorthstarLab\hello.ps1 | powershell.exe -NoProfile -ExecutionPolicy Restricted -Command -' { Get-Content "$lab\hello.ps1" | & powershell.exe -NoProfile -ExecutionPolicy Restricted -Command - 2>&1 }
    Show 'Get-Help Get-Service | Select-Object Name, Synopsis' { Get-Help Get-Service | Select-Object Name, Synopsis | Format-List }
}

# ---------- 7.2 Identity ----------
Save-Section '72-identity' {
    Show 'whoami' { whoami }
    Show 'whoami /user' { whoami /user }
    Show 'whoami /groups' { whoami /groups }
    Show 'whoami /priv' { whoami /priv }
    Show 'Get-LocalUser | Select-Object Name, Enabled, SID, LastLogon' { Get-LocalUser | Select-Object Name, Enabled, SID, LastLogon | Format-Table -AutoSize }
    Show 'Get-LocalGroup | Select-Object Name, SID' { Get-LocalGroup | Select-Object Name, SID | Format-Table -AutoSize }
    Show 'Get-LocalGroupMember -Group Administrators' { Get-LocalGroupMember -Group Administrators | Format-Table Name, ObjectClass, PrincipalSource, SID -AutoSize }
    Show '[System.Security.Principal.WindowsIdentity]::GetCurrent() | Select-Object Name, AuthenticationType, ImpersonationLevel, IsSystem, Owner' {
        [System.Security.Principal.WindowsIdentity]::GetCurrent() | Select-Object Name, AuthenticationType, ImpersonationLevel, IsSystem, Owner | Format-List }
    Show '([System.Security.Principal.WindowsIdentity]::GetCurrent()).Groups.Count' { ([System.Security.Principal.WindowsIdentity]::GetCurrent()).Groups.Count }
    Show 'Well-known SIDs translated to names' {
        foreach ($s in 'S-1-1-0','S-1-5-18','S-1-5-19','S-1-5-20','S-1-5-32-544','S-1-5-32-545','S-1-5-32-555','S-1-5-11','S-1-16-12288','S-1-16-8192') {
            try { '{0,-14} {1}' -f $s, ((New-Object System.Security.Principal.SecurityIdentifier($s)).Translate([System.Security.Principal.NTAccount]).Value) } catch { '{0,-14} (no name)' -f $s }
        } }
    Show 'net accounts' { net accounts }
}

# ---------- turn on the auditing the lessons need (restored at the end) ----------
auditpol /set /subcategory:"Process Creation" /success:enable | Out-Null
auditpol /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"User Account Management" /success:enable | Out-Null
auditpol /set /subcategory:"Security Group Management" /success:enable | Out-Null
if (-not (Test-Path $cmdKey)) { New-Item -Path $cmdKey -Force | Out-Null }
Set-ItemProperty -Path $cmdKey -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord
if (-not $sbKeyExisted) { New-Item -Path $sbKey -Force | Out-Null }
Set-ItemProperty -Path $sbKey -Name EnableScriptBlockLogging -Value 1 -Type DWord

# ---------- test account; events 4720, 4732, 4625, 4624, 4688, 7045, 4104 ----------
$pwChars = [char[]]((48..57) + (65..90) + (97..122))
$plain = (-join (1..24 | ForEach-Object { $pwChars | Get-Random })) + '!a1'
$secure = ConvertTo-SecureString $plain -AsPlainText -Force
Save-Section '72b-test-user' {
    Show 'New-LocalUser -Name nslab-user -Password $secure -Description "Northstar lab test account" -AccountNeverExpires' {
        New-LocalUser -Name 'nslab-user' -Password $secure -Description 'Northstar lab test account' -AccountNeverExpires }
    Show 'Add-LocalGroupMember -Group "Remote Desktop Users" -Member nslab-user' { Add-LocalGroupMember -Group 'Remote Desktop Users' -Member 'nslab-user'; 'done' }
    Show 'Get-LocalUser -Name nslab-user | Select-Object Name, Enabled, SID, PasswordLastSet, Description' { Get-LocalUser -Name 'nslab-user' | Select-Object Name, Enabled, SID, PasswordLastSet, Description | Format-List }
    Show 'Get-LocalGroupMember -Group "Remote Desktop Users"' { Get-LocalGroupMember -Group 'Remote Desktop Users' | Format-Table Name, ObjectClass, SID -AutoSize }
}
$badResults = @(); $goodResult = $null
try {
    Add-Type -AssemblyName System.DirectoryServices.AccountManagement
    $ctx = New-Object System.DirectoryServices.AccountManagement.PrincipalContext([System.DirectoryServices.AccountManagement.ContextType]::Machine)
    foreach ($i in 1..3) { $badResults += $ctx.ValidateCredentials('nslab-user', 'wrong-password-' + $i) }
    $goodResult = $ctx.ValidateCredentials('nslab-user', $plain)
} catch { $badResults += ('error: ' + $_.Exception.Message) }
$plain = $null
& cmd.exe /c "echo $marker process test" | Out-Null
& whoami.exe /user | Out-Null
Invoke-Expression "Write-Output '$marker script block test' | Out-Null"
& sc.exe create NSLabTestSvc binPath= "C:\Windows\System32\cmd.exe /c exit 0" start= demand DisplayName= "Northstar lab test service" | Out-Null
Start-Sleep -Seconds 3

Save-Section '75-security-events' {
    "Credential checks: three wrong passwords returned: $($badResults -join ', '). The right password returned: $goodResult"
    ""
    Show 'auditpol /get /category:"Logon/Logoff","Account Management","Detailed Tracking"' { auditpol /get /category:"Logon/Logoff","Account Management","Detailed Tracking" }
    "######## 4720 user account created"; Show-Events 'Security' 4720 2 'nslab-user'
    "######## 4732 member added to a security-enabled local group"; Show-Events 'Security' 4732 2
    "######## 4625 failed logon"; Show-Events 'Security' 4625 2 'nslab-user'
    "######## 4624 successful logon"; Show-Events 'Security' 4624 2 'nslab-user'
    "######## 4688 process created"; Show-Events 'Security' 4688 2 $marker
    "######## 7045 service installed"; Show-Events 'System' 7045 1 'NSLabTestSvc'
    "######## 4104 PowerShell script block"; Show-Events 'Microsoft-Windows-PowerShell/Operational' 4104 1 $marker
    Show 'Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4625; StartTime=$start} | Measure-Object' {
        Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=$start} -ErrorAction SilentlyContinue | Measure-Object | Select-Object Count }
    Show 'Get-WinEvent -ListLog Security, System, Application, "Microsoft-Windows-PowerShell/Operational" | Select-Object LogName, IsEnabled, MaximumSizeInBytes, RecordCount, LogMode' {
        Get-WinEvent -ListLog Security, System, Application, 'Microsoft-Windows-PowerShell/Operational' | Select-Object LogName, IsEnabled, MaximumSizeInBytes, RecordCount, LogMode | Format-Table -AutoSize }
    Show 'wevtutil gl Security' { wevtutil gl Security }
}

# ---------- 7.3 Permissions ----------
New-Item -ItemType Directory -Force -Path "$lab\Reports", "$lab\Reports\Q3" | Out-Null
Set-Content -Path "$lab\Reports\Q3\results.txt" -Value 'Northstar Q3 study results (test file)' -Encoding ascii
Save-Section '73-permissions' {
    Show 'icacls C:\NorthstarLab\Reports' { icacls "$lab\Reports" }
    Show 'icacls C:\NorthstarLab\Reports\Q3\results.txt' { icacls "$lab\Reports\Q3\results.txt" }
    Show 'Get-Acl C:\NorthstarLab\Reports | Format-List Owner, Group, AccessToString' { Get-Acl "$lab\Reports" | Format-List Owner, Group, AccessToString }
    Show '(Get-Acl C:\NorthstarLab\Reports).Access | Select-Object IdentityReference, FileSystemRights, AccessControlType, IsInherited, InheritanceFlags, PropagationFlags' {
        (Get-Acl "$lab\Reports").Access | Select-Object IdentityReference, FileSystemRights, AccessControlType, IsInherited, InheritanceFlags, PropagationFlags | Format-Table -AutoSize }
    Show 'icacls C:\NorthstarLab\Reports\Q3 /inheritance:d' { icacls "$lab\Reports\Q3" /inheritance:d }
    Show 'icacls C:\NorthstarLab\Reports\Q3 /remove:g "BUILTIN\Users"' { icacls "$lab\Reports\Q3" /remove:g 'BUILTIN\Users' }
    Show 'icacls C:\NorthstarLab\Reports\Q3 /grant "nslab-user:(OI)(CI)R"' { icacls "$lab\Reports\Q3" /grant 'nslab-user:(OI)(CI)R' }
    Show 'icacls C:\NorthstarLab\Reports\Q3' { icacls "$lab\Reports\Q3" }
    Show 'icacls C:\NorthstarLab\Reports\Q3\results.txt' { icacls "$lab\Reports\Q3\results.txt" }
    Show 'icacls C:\NorthstarLab\Reports\Q3 /deny "nslab-user:(W)" ; icacls C:\NorthstarLab\Reports\Q3' { icacls "$lab\Reports\Q3" /deny 'nslab-user:(W)'; icacls "$lab\Reports\Q3" }
    Show 'New-SmbShare -Name NSLabReports -Path C:\NorthstarLab\Reports -ReadAccess Everyone' { New-SmbShare -Name 'NSLabReports' -Path "$lab\Reports" -ReadAccess 'Everyone' | Format-List Name, Path, Description }
    Show 'Get-SmbShareAccess -Name NSLabReports' { Get-SmbShareAccess -Name 'NSLabReports' | Format-Table Name, AccountName, AccessControlType, AccessRight -AutoSize }
    Show 'Get-SmbShare | Select-Object Name, Path, Description' { Get-SmbShare | Select-Object Name, Path, Description | Format-Table -AutoSize }
    Show 'UAC settings (HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System)' {
        Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' | Select-Object EnableLUA, ConsentPromptBehaviorAdmin, ConsentPromptBehaviorUser, PromptOnSecureDesktop, FilterAdministratorToken | Format-List }
    Show 'whoami /groups | findstr /i "Mandatory"' { whoami /groups | findstr /i 'Mandatory' }
}

# ---------- 7.4 Processes, services and persistence points ----------
Save-Section '74-services' {
    Show 'Parent chain of this PowerShell process (Win32_Process)' {
        $p = Get-CimInstance Win32_Process -Filter "ProcessId=$PID"
        $guard = 0
        while ($p -and $guard -lt 10) {
            '{0,-28} PID {1,-7} parent {2}' -f $p.Name, $p.ProcessId, $p.ParentProcessId
            $p = Get-CimInstance Win32_Process -Filter "ProcessId=$($p.ParentProcessId)" -ErrorAction SilentlyContinue
            $guard++
        } }
    Show 'Get-CimInstance Win32_Process -Filter "Name=''lsass.exe'' OR Name=''services.exe'' OR Name=''wininit.exe'' OR Name=''smss.exe''" | Select-Object Name, ProcessId, ParentProcessId' {
        Get-CimInstance Win32_Process -Filter "Name='lsass.exe' OR Name='services.exe' OR Name='wininit.exe' OR Name='smss.exe'" | Select-Object Name, ProcessId, ParentProcessId | Format-Table -AutoSize }
    Show 'Get-CimInstance Win32_Process -Filter "Name=''svchost.exe''" | Group-Object ParentProcessId | Select-Object Count, Name' {
        Get-CimInstance Win32_Process -Filter "Name='svchost.exe'" | Group-Object ParentProcessId | Select-Object Count, Name | Format-Table -AutoSize }
    Show 'Get-Service -Name NSLabTestSvc, EventLog, WinDefend | Select-Object Name, Status, StartType' { Get-Service -Name NSLabTestSvc, EventLog, WinDefend | Select-Object Name, Status, StartType | Format-Table -AutoSize }
    Show 'Get-CimInstance Win32_Service -Filter "Name=''NSLabTestSvc'' OR Name=''EventLog'' OR Name=''Spooler''" | Select-Object Name, StartMode, StartName, PathName' {
        Get-CimInstance Win32_Service -Filter "Name='NSLabTestSvc' OR Name='EventLog' OR Name='Spooler'" | Select-Object Name, StartMode, StartName, PathName | Format-List }
    Show 'sc.exe qc NSLabTestSvc' { sc.exe qc NSLabTestSvc }
    Show 'Get-CimInstance Win32_Service | Group-Object StartName | Sort-Object Count -Descending | Select-Object Count, Name' { Get-CimInstance Win32_Service | Group-Object StartName | Sort-Object Count -Descending | Select-Object Count, Name | Format-Table -AutoSize }
    Show 'Services outside C:\Windows whose path has a space and no quotes' {
        Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.PathName -notmatch '^"' -and $_.PathName -match ' ' -and $_.PathName -notmatch '^(?i)C:\\Windows\\' } | Select-Object Name, StartMode, PathName | Format-List }
    Show 'Get-ScheduledTask | Group-Object State | Select-Object Name, Count' { Get-ScheduledTask | Group-Object State | Select-Object Name, Count | Format-Table -AutoSize }
    Show 'Get-ScheduledTask -TaskName ScheduledDefrag: State, Actions, Principal' {
        Get-ScheduledTask -TaskPath '\Microsoft\Windows\Defrag\' | Select-Object TaskName, State | Format-Table -AutoSize
        (Get-ScheduledTask -TaskName ScheduledDefrag).Actions | Format-List Execute, Arguments
        (Get-ScheduledTask -TaskName ScheduledDefrag).Principal | Format-List UserId, RunLevel }
    Show 'Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' | Select-Object * -ExcludeProperty PS* | Format-List }
    Show 'Get-ItemProperty HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' { Get-ItemProperty 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' | Select-Object * -ExcludeProperty PS* | Format-List }
    Show 'Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\NSLabTestSvc | Select-Object DisplayName, ImagePath, Start, Type, ObjectName' {
        Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NSLabTestSvc' | Select-Object DisplayName, ImagePath, Start, Type, ObjectName | Format-List }
    Show 'WMI event subscriptions: Get-CimInstance -Namespace root\subscription -ClassName __EventFilter, __EventConsumer, __FilterToConsumerBinding' {
        foreach ($c in '__EventFilter','__EventConsumer','__FilterToConsumerBinding') {
            "$c count: " + (@(Get-CimInstance -Namespace root\subscription -ClassName $c -ErrorAction SilentlyContinue)).Count
            Get-CimInstance -Namespace root\subscription -ClassName $c -ErrorAction SilentlyContinue | Select-Object Name, Query, CommandLineTemplate | Format-List } }
}

# ---------- 7.5b Sysmon ----------
Save-Section '75b-sysmon' {
    $zip = Join-Path $raw 'Sysmon.zip'; $sdir = Join-Path $raw 'Sysmon'; $exe = Join-Path $sdir 'Sysmon64.exe'
    Show 'Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile Sysmon.zip ; Expand-Archive Sysmon.zip' {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip -UseBasicParsing
        Expand-Archive -Path $zip -DestinationPath $sdir -Force
        Get-ChildItem $sdir | Select-Object Name, Length | Format-Table -AutoSize }
    Show 'Get-FileHash .\Sysmon64.exe -Algorithm SHA256' { Get-FileHash $exe -Algorithm SHA256 | Format-List Algorithm, Hash }
    Show 'Get-AuthenticodeSignature .\Sysmon64.exe | Select-Object Status, StatusMessage, @{n="Signer";e={$_.SignerCertificate.Subject}}' {
        Get-AuthenticodeSignature $exe | Select-Object Status, StatusMessage, @{n='Signer'; e={$_.SignerCertificate.Subject}} | Format-List }
    $cfg = Join-Path $lab 'sysmon-northstar.xml'
    $cfgText = @(
        '<Sysmon schemaversion="4.50">',
        '  <EventFiltering>',
        '    <RuleGroup name="Northstar lab" groupRelation="or">',
        '      <ProcessCreate onmatch="include">',
        ('        <CommandLine condition="contains">' + $marker + '</CommandLine>'),
        '        <Image condition="end with">\whoami.exe</Image>',
        '      </ProcessCreate>',
        '    </RuleGroup>',
        '  </EventFiltering>',
        '</Sysmon>')
    Set-Content -Path $cfg -Value $cfgText -Encoding ascii
    Show 'Get-Content C:\NorthstarLab\sysmon-northstar.xml' { Get-Content $cfg }
    $bad = Join-Path $lab 'sysmon-broken.xml'
    Set-Content -Path $bad -Encoding ascii -Value '<Sysmon schemaversion="4.50"><EventFiltering><ProcessCreate onmatch="include"><CommandLine condition="contans">x</CommandLine></ProcessCreate></EventFiltering></Sysmon>'
    Show '.\Sysmon64.exe -accepteula -i C:\NorthstarLab\sysmon-northstar.xml' { & $exe -accepteula -i $cfg 2>&1 }
    Show '.\Sysmon64.exe -c C:\NorthstarLab\sysmon-broken.xml   (a deliberately broken config: "contans")' { & $exe -c $bad 2>&1 }
    Show '.\Sysmon64.exe -c   (print the active configuration)' { & $exe -c 2>&1 }
    Start-Sleep -Seconds 2
    & cmd.exe /c "echo $marker sysmon test" | Out-Null
    & whoami.exe | Out-Null
    & cmd.exe /c "echo unrelated command" | Out-Null
    Start-Sleep -Seconds 3
    "######## Sysmon Event ID 1 (process create)"
    Show-Events 'Microsoft-Windows-Sysmon/Operational' 1 4
    Show 'Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational | Group-Object Id | Select-Object Name, Count' {
        Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue | Group-Object Id | Select-Object Name, Count | Format-Table -AutoSize }
    Show '.\Sysmon64.exe -u force' { & $exe -u force 2>&1 }
}

# ---------- 7.6 Endpoint protection, firewall, application control ----------
Save-Section '76-endpoint' {
    Show 'Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IoavProtectionEnabled, IsTamperProtected, AMRunningMode, AntivirusSignatureLastUpdated, AntivirusSignatureVersion, AMProductVersion' {
        Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IoavProtectionEnabled, IsTamperProtected, AMRunningMode, AntivirusSignatureLastUpdated, AntivirusSignatureVersion, AMProductVersion | Format-List }
    Show 'Get-MpPreference | Select-Object DisableRealtimeMonitoring, PUAProtection, EnableNetworkProtection, EnableControlledFolderAccess, MAPSReporting, SubmitSamplesConsent (plus exclusion counts only)' {
        $m = Get-MpPreference
        $m | Select-Object DisableRealtimeMonitoring, PUAProtection, EnableNetworkProtection, EnableControlledFolderAccess, MAPSReporting, SubmitSamplesConsent | Format-List
        'ExclusionPath count: ' + (@($m.ExclusionPath | Where-Object { $_ })).Count
        'ExclusionProcess count: ' + (@($m.ExclusionProcess | Where-Object { $_ })).Count }
    $e1 = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$'
    $e2 = 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
    Show 'Set-Content C:\NorthstarLab\eicar-test.txt -Value <the EICAR test string> ; Start-Sleep 5 ; Test-Path C:\NorthstarLab\eicar-test.txt' {
        try { Set-Content -Path "$lab\eicar-test.txt" -Value ($e1 + $e2) -Encoding ascii -ErrorAction Stop; 'Set-Content finished' } catch { 'Set-Content failed: ' + $_.Exception.Message }
        Start-Sleep -Seconds 5
        'File still exists: ' + (Test-Path "$lab\eicar-test.txt") }
    Show 'Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | Select-Object -First 1 ThreatID, InitialDetectionTime, ActionSuccess, Resources, ProcessName' {
        Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | Select-Object -First 1 ThreatID, InitialDetectionTime, ActionSuccess, Resources, ProcessName | Format-List }
    Show 'Get-MpThreat | Where-Object ThreatName -like "*EICAR*" | Select-Object ThreatID, ThreatName, SeverityID, IsActive' {
        Get-MpThreat | Where-Object ThreatName -like '*EICAR*' | Select-Object ThreatID, ThreatName, SeverityID, IsActive | Format-List }
    "######## Defender events 1116 (detected) and 1117 (action taken)"
    Show-Events 'Microsoft-Windows-Windows Defender/Operational' @(1116, 1117) 2
    Show 'Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogBlocked, LogFileName' {
        Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogBlocked, LogFileName | Format-Table -AutoSize }
    Show 'Get-NetConnectionProfile | Select-Object NetworkCategory, IPv4Connectivity' { Get-NetConnectionProfile | Select-Object NetworkCategory, IPv4Connectivity | Format-Table -AutoSize }
    Show 'Get-NetFirewallRule | Group-Object Direction, Action, Enabled | Select-Object Count, Name' { Get-NetFirewallRule | Group-Object Direction, Action, Enabled | Select-Object Count, Name | Format-Table -AutoSize }
    Show 'New-NetFirewallRule -DisplayName "Northstar lab test block" -Direction Outbound -RemoteAddress 203.0.113.50 -Action Block -Profile Any' {
        New-NetFirewallRule -DisplayName 'Northstar lab test block' -Direction Outbound -RemoteAddress 203.0.113.50 -Action Block -Profile Any | Format-List DisplayName, Direction, Action, Enabled, Profile }
    Show 'Get-NetFirewallRule -DisplayName "Northstar lab test block" | Get-NetFirewallAddressFilter' { Get-NetFirewallRule -DisplayName 'Northstar lab test block' | Get-NetFirewallAddressFilter | Format-List RemoteAddress, LocalAddress }
    Show 'Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard' {
        Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue | Select-Object VirtualizationBasedSecurityStatus, SecurityServicesRunning, CodeIntegrityPolicyEnforcementStatus, UsermodeCodeIntegrityPolicyEnforcementStatus | Format-List }
    Show 'Smart App Control: HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy VerifiedAndReputablePolicyState (0 off, 1 on, 2 evaluation)' {
        Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -Name VerifiedAndReputablePolicyState -ErrorAction SilentlyContinue | Select-Object VerifiedAndReputablePolicyState }
    Show 'Get-AppLockerPolicy -Effective -Xml (summary of rule collections)' {
        try {
            $x = [xml](Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop)
            foreach ($rc in $x.AppLockerPolicy.RuleCollection) { '{0}: {1}, rules: {2}' -f $rc.Type, $rc.EnforcementMode, @($rc.ChildNodes).Count }
        } catch { 'AppLocker: ' + $_.Exception.Message } }
}

# ---------- 7.7 Baselines, updates and backups ----------
Save-Section '77-baselines' {
    Show 'Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 8 HotFixID, Description, InstalledOn' {
        Get-HotFix | Sort-Object { $_.InstalledOn } -Descending | Select-Object -First 8 HotFixID, Description, InstalledOn | Format-Table -AutoSize }
    Show 'Windows Update history (Microsoft.Update.Session, last 8)' {
        $s = New-Object -ComObject Microsoft.Update.Session
        $q = $s.CreateUpdateSearcher()
        $n = $q.GetTotalHistoryCount()
        $q.QueryHistory(0, [math]::Min(8, $n)) | Select-Object Date, ResultCode, Title | Format-Table -AutoSize -Wrap }
    Show 'Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" | Select-Object ProductName, EditionID, DisplayVersion, CurrentBuild, UBR' {
        Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' | Select-Object ProductName, EditionID, DisplayVersion, CurrentBuild, UBR | Format-List }
    Show 'Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol | Select-Object FeatureName, State' { Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol | Select-Object FeatureName, State | Format-List }
    Show 'Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol, EnableSMB2Protocol, RequireSecuritySignature, EnableSecuritySignature, EncryptData, RejectUnencryptedAccess' {
        Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol, EnableSMB2Protocol, RequireSecuritySignature, EnableSecuritySignature, EncryptData, RejectUnencryptedAccess | Format-List }
    Show 'Get-SmbClientConfiguration | Select-Object RequireSecuritySignature, EnableSecuritySignature, EnableInsecureGuestLogons' {
        Get-SmbClientConfiguration | Select-Object RequireSecuritySignature, EnableSecuritySignature, EnableInsecureGuestLogons | Format-List }
    Show 'Remote Desktop: fDenyTSConnections, and NLA (UserAuthentication) and PortNumber on RDP-Tcp' {
        Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections | Select-Object fDenyTSConnections
        Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction SilentlyContinue | Select-Object UserAuthentication, PortNumber }
    Show 'Get-NetFirewallRule -DisplayGroup "Remote Desktop" | Select-Object DisplayName, Enabled, Direction, Profile' {
        Get-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue | Select-Object DisplayName, Enabled, Direction, Profile | Format-Table -AutoSize }
    Show 'Get-LocalUser -Name Guest, Administrator | Select-Object Name, Enabled' { Get-LocalUser -Name Guest, Administrator -ErrorAction SilentlyContinue | Select-Object Name, Enabled | Format-Table -AutoSize }
    Show 'Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa | Select-Object NoLMHash, LmCompatibilityLevel, RunAsPPL' {
        Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' | Select-Object NoLMHash, LmCompatibilityLevel, RunAsPPL | Format-List }
    Show 'Get-BitLockerVolume -MountPoint C: | Select-Object MountPoint, VolumeStatus, ProtectionStatus, EncryptionMethod' {
        try { Get-BitLockerVolume -MountPoint 'C:' -ErrorAction Stop | Select-Object MountPoint, VolumeStatus, ProtectionStatus, EncryptionMethod | Format-List } catch { 'BitLocker: ' + $_.Exception.Message } }
    Show 'Get-ComputerRestorePoint | Select-Object -Last 3 SequenceNumber, CreationTime, Description' { Get-ComputerRestorePoint | Select-Object -Last 3 SequenceNumber, CreationTime, Description | Format-Table -AutoSize }
    Show 'vssadmin list shadowstorage' { vssadmin list shadowstorage }
    Show 'Get-WindowsFeature (Windows Server only)' { try { Get-WindowsFeature -ErrorAction Stop | Where-Object Installed | Select-Object -First 5 Name } catch { 'Get-WindowsFeature: ' + $_.Exception.Message } }
}
}
finally {
# ---------- cleanup: undo every change ----------
Save-Section '99-cleanup' {
    Show 'Remove-SmbShare -Name NSLabReports -Force' { Remove-SmbShare -Name 'NSLabReports' -Force -ErrorAction SilentlyContinue; 'done' }
    Show 'Remove-NetFirewallRule -DisplayName "Northstar lab test block"' { Remove-NetFirewallRule -DisplayName 'Northstar lab test block' -ErrorAction SilentlyContinue; 'done' }
    Show 'sc.exe delete NSLabTestSvc' { sc.exe delete NSLabTestSvc }
    Show 'Remove-LocalUser -Name nslab-user' { Remove-LocalUser -Name 'nslab-user' -ErrorAction SilentlyContinue; 'done' }
    Show 'Sysmon still installed? (Get-Service Sysmon64)' {
        if (Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue) { & (Join-Path (Join-Path $raw 'Sysmon') 'Sysmon64.exe') -u force 2>&1 } else { 'not installed' } }
    Show 'Remove-Item C:\Windows\Sysmon64.exe (the uninstaller can leave the binary behind)' {
        if (Test-Path "$env:SystemRoot\Sysmon64.exe") { Remove-Item "$env:SystemRoot\Sysmon64.exe" -Force -ErrorAction SilentlyContinue; if (Test-Path "$env:SystemRoot\Sysmon64.exe") { 'still present: restart, then run Remove-Item C:\Windows\Sysmon64.exe' } else { 'removed' } } else { 'not present' } }
    Show 'auditpol /restore /file:<the backup taken at the start>' { auditpol /restore /file:"$auditBackup" }
    Show 'Restore ProcessCreationIncludeCmdLine_Enabled' {
        if ($null -eq $cmdOld) { Remove-ItemProperty -Path $cmdKey -Name ProcessCreationIncludeCmdLine_Enabled -ErrorAction SilentlyContinue; 'removed (it was not set before)' }
        else { Set-ItemProperty -Path $cmdKey -Name ProcessCreationIncludeCmdLine_Enabled -Value $cmdOld -Type DWord; "restored to $cmdOld" } }
    Show 'Restore script block logging' {
        if (-not $sbKeyExisted) { Remove-Item -Path $sbKey -Recurse -Force -ErrorAction SilentlyContinue; 'policy key removed (it did not exist before)' }
        elseif ($null -eq $sbOld) { Remove-ItemProperty -Path $sbKey -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue; 'value removed (it was not set before)' }
        else { Set-ItemProperty -Path $sbKey -Name EnableScriptBlockLogging -Value $sbOld -Type DWord; "restored to $sbOld" } }
    Show 'Remove-Item C:\NorthstarLab -Recurse -Force' { Remove-Item -Path $lab -Recurse -Force -ErrorAction SilentlyContinue; 'done' }
    "######## Verification"
    'Test user present:        ' + [bool](Get-LocalUser -Name 'nslab-user' -ErrorAction SilentlyContinue)
    'Test service present:     ' + [bool](Get-Service -Name 'NSLabTestSvc' -ErrorAction SilentlyContinue)
    'Test share present:       ' + [bool](Get-SmbShare -Name 'NSLabReports' -ErrorAction SilentlyContinue)
    'Test firewall rule:       ' + [bool](Get-NetFirewallRule -DisplayName 'Northstar lab test block' -ErrorAction SilentlyContinue)
    'Sysmon service present:   ' + [bool](Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue)
    'Sysmon64.exe present:     ' + (Test-Path "$env:SystemRoot\Sysmon64.exe")
    'C:\NorthstarLab present:  ' + (Test-Path $lab)
    'Process Creation audit now:'
    auditpol /get /subcategory:"Process Creation"
    'Note: the event logs keep the test events, and Defender keeps the EICAR detection in its history. Both are normal and harmless.'
}

# ---------- redact, then save to .\output ----------
$repl = [ordered]@{}
$sidPrefix = $null
try { $sidPrefix = (Get-LocalUser | Select-Object -First 1).SID.AccountDomainSid.Value } catch {}
if ($sidPrefix) { $repl[$sidPrefix] = 'S-1-5-21-1000000001-2000000002-3000000003' }
$full = $null
try { $full = (Get-LocalUser -Name $env:USERNAME -ErrorAction SilentlyContinue).FullName } catch {}
if ($full -and $full.Length -ge 3) { $repl[$full] = 'Learner' }
$profileLeaf = Split-Path $env:USERPROFILE -Leaf
foreach ($v in @($env:COMPUTERNAME, $env:USERDOMAIN)) { if ($v -and $v.Length -ge 2 -and -not $repl.Contains($v)) { $repl[$v] = 'NSLAB-PC' } }
foreach ($v in @($env:USERNAME, $profileLeaf)) { if ($v -and $v.Length -ge 2 -and -not $repl.Contains($v)) { $repl[$v] = 'learner' } }
Get-ChildItem $raw -Filter '*.txt' | ForEach-Object {
    $t = Get-Content -Raw -Path $_.FullName
    if ($null -eq $t) { $t = '' }
    foreach ($k in $repl.Keys) { $t = [regex]::Replace($t, [regex]::Escape($k), $repl[$k], 'IgnoreCase') }
    $t = [regex]::Replace($t, '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', 'learner@example.com')
    $t | Out-File -FilePath (Join-Path $out $_.Name) -Encoding utf8
}
Remove-Item -Path $raw -Recurse -Force -ErrorAction SilentlyContinue
("Captured " + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz') + ". Replaced: computer name -> NSLAB-PC, user name -> learner, full name -> Learner, machine SID -> S-1-5-21-1000000001-2000000002-3000000003, email addresses -> learner@example.com.") | Out-File -FilePath (Join-Path $out 'README.txt') -Encoding utf8
Write-Host ''
Write-Host "Done. Output is in $out" -ForegroundColor Green
Write-Host 'Please skim the files there before telling Assistant they are ready.'
}

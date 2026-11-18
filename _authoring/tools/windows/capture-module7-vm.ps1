<#
Northstar Mission Academy: Module 7 re-capture in the Win11-Eval VM (authoring only, pass 2 session 2aa).
Runs inside the VM only. -Part Normal: a non-elevated window. -Part Elevated: an Administrator window.
Writes transcripts to C:\nsvm\raw, then redacted copies to C:\nsvm\out (computer name -> NSLAB-PC,
user name -> learner, machine SID -> S-1-5-21-1000000001-2000000002-3000000003).
Changes (Elevated part only, all undone at its end): C:\NorthstarLab and the test account nslab-user.
#>
param([ValidateSet('Normal','Elevated')][string]$Part = 'Normal')
$ErrorActionPreference = 'Continue'
$raw = 'C:\nsvm\raw'; $out = 'C:\nsvm\out'
New-Item -ItemType Directory -Force -Path $raw, $out | Out-Null
function Show([string]$cmd) {
    Write-Output ('PS> ' + $cmd)
    $r = Invoke-Expression $cmd 2>&1 | Out-String -Width 200
    Write-Output $r
}
$t = Join-Path $raw ($Part + '.txt')
Start-Transcript -Path $t -Force | Out-Null
Write-Output ('=== Part ' + $Part + ' ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'))
Show 'whoami /groups | findstr /i /c:"Mandatory Label"'
Show 'whoami /groups | findstr /i "Mandatory Label"'
Show 'whoami /priv | findstr /i Debug'
Show '$PSVersionTable.PSVersion.ToString(); $PSVersionTable.BuildVersion.ToString()'
Show '(Get-Item C:\Windows\System32\ntoskrnl.exe).VersionInfo.FileVersion'
Show '(Get-Item C:\Windows\System32\ntoskrnl.exe).VersionInfo.ProductVersion'
Show '(Get-Item C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe).VersionInfo.FileVersion'
Show 'Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'' | Select-Object ProductName, EditionID, DisplayVersion, CurrentBuild, UBR | Format-List'
Show 'Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System | Select-Object EnableLUA, ConsentPromptBehaviorAdmin, ConsentPromptBehaviorUser, PromptOnSecureDesktop | Format-List'
if ($Part -eq 'Normal') {
    Show 'Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version | Format-List'
    Show 'Get-TimeZone | Select-Object Id, BaseUtcOffset | Format-List'
    Show 'Get-Service | Group-Object StartType | Select-Object Name, Count'
    Show 'Get-Service | Group-Object Status | Select-Object Name, Count'
    Write-Output '--- Mission 7 step 6 as written'
    Show 'Get-WinEvent -FilterHashtable @{LogName=''Security''; Id=4624,4625,4688; StartTime=(Get-Date).AddDays(-7)} -ErrorAction SilentlyContinue | Select-Object -First 30 TimeCreated, Id, Message | Measure-Object | Select-Object Count'
    Show 'Get-WinEvent -FilterHashtable @{LogName=''System''; Id=7045; StartTime=(Get-Date).AddDays(-30)} -ErrorAction SilentlyContinue | Select-Object -First 20 TimeCreated, Id | Measure-Object | Select-Object Count'
    Write-Output '--- Mission 7 step 6 without -ErrorAction SilentlyContinue'
    Show 'Get-WinEvent -FilterHashtable @{LogName=''Security''; Id=4624,4625,4688; StartTime=(Get-Date).AddDays(-7)} | Select-Object -First 3 TimeCreated, Id'
    Show 'Get-WinEvent -FilterHashtable @{LogName=''System''; Id=7045; StartTime=(Get-Date).AddDays(-30)} | Select-Object -First 3 TimeCreated, Id'
    Show 'Get-WinEvent -FilterHashtable @{LogName=''System''; Id=7045; StartTime=(Get-Date).AddMinutes(-1)}'
}
if ($Part -eq 'Elevated') {
    Show 'Get-WindowsOptionalFeature -Online -FeatureName Sysmon'
    Show 'Get-WindowsOptionalFeature -Online | Where-Object FeatureName -like ''*ysmon*'' | Select-Object FeatureName, State'
    Write-Output '--- Mission 7 step 6, elevated, with SilentlyContinue: counts'
    Show 'Get-WinEvent -FilterHashtable @{LogName=''Security''; Id=4624,4625,4688; StartTime=(Get-Date).AddDays(-7)} -ErrorAction SilentlyContinue | Group-Object Id | Select-Object Name, Count'
    Write-Output '--- 7.3 setup and worked example'
    Show 'New-Item -ItemType Directory -Force -Path C:\NorthstarLab\Reports\Q3 | Out-Null'
    Show 'Set-Content -Path C:\NorthstarLab\Reports\Q3\results.txt -Value ''Q3 test figures'''
    $pw = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
    New-LocalUser -Name nslab-user -Password $pw -Description 'Northstar lab test account' -AccountNeverExpires | Out-Null
    Show 'Get-LocalUser -Name nslab-user | Select-Object Name, Enabled'
    Show 'icacls C:\NorthstarLab\Reports'
    Show 'icacls C:\NorthstarLab\Reports\Q3\results.txt'
    Show 'icacls C:\NorthstarLab\Reports\Q3 /inheritance:d'
    Show 'icacls C:\NorthstarLab\Reports\Q3 /remove:g "BUILTIN\Users"'
    Show 'icacls C:\NorthstarLab\Reports\Q3 /grant "nslab-user:(OI)(CI)R"'
    Show 'icacls C:\NorthstarLab\Reports\Q3'
    Show 'icacls C:\NorthstarLab\Reports\Q3\results.txt'
    Show 'icacls C:\NorthstarLab\Reports\Q3 /deny "nslab-user:(W)"'
    Show 'icacls C:\NorthstarLab\Reports\Q3'
    Show 'icacls C:\NorthstarLab\Reports\Q3 /remove:g "NT AUTHORITY\Authenticated Users"'
    Show 'icacls C:\NorthstarLab\Reports\Q3'
    Write-Output '--- cleanup'
    Show 'Remove-Item C:\NorthstarLab -Recurse -Force'
    Show 'Remove-LocalUser -Name nslab-user'
    Show 'Test-Path C:\NorthstarLab'
    Show 'Get-LocalUser -Name nslab-user -ErrorAction SilentlyContinue | Measure-Object | Select-Object Count'
}
Stop-Transcript | Out-Null
# redact
$repl = [ordered]@{}
try { $sp = (Get-LocalUser | Select-Object -First 1).SID.AccountDomainSid.Value; if ($sp) { $repl[$sp] = 'S-1-5-21-1000000001-2000000002-3000000003' } } catch {}
foreach ($v in @($env:COMPUTERNAME, $env:USERDOMAIN)) { if ($v -and $v.Length -ge 2 -and -not $repl.Contains($v)) { $repl[$v] = 'NSLAB-PC' } }
foreach ($v in @($env:USERNAME)) { if ($v -and $v.Length -ge 2 -and -not $repl.Contains($v)) { $repl[$v] = 'learner' } }
$s = Get-Content -Raw -Path $t
foreach ($k in $repl.Keys) { $s = [regex]::Replace($s, [regex]::Escape($k), $repl[$k], 'IgnoreCase') }
$s | Out-File -FilePath (Join-Path $out ($Part + '.txt')) -Encoding ascii
Write-Output ('done ' + $Part)

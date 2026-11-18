<#
Northstar Mission Academy, pass 3 Module 7: Administrator-only steps that pass 3 added or changed (authoring only).
Runs inside the Win11-Eval VM only, in an elevated Windows PowerShell 5.1 window. Writes a transcript to C:\nsvm\raw\P3.txt
and a redacted copy to C:\nsvm\out\P3.txt (computer name -> NSLAB-PC, user -> learner, machine SID -> placeholder).
Changes made (all inside the VM, which is restored to its clean-install snapshot afterwards): audit policy changed and
restored, Sysmon installed and removed, a firewall rule added and removed, the EICAR test file, C:\NorthstarLab and the
test account nslab-user (created and removed).
#>
$ErrorActionPreference = 'Continue'
$raw = 'C:\nsvm\raw'; $out = 'C:\nsvm\out'
New-Item -ItemType Directory -Force -Path $raw, $out | Out-Null
function Show([string]$cmd) {
    Write-Output ('PS> ' + $cmd)
    $r = Invoke-Expression $cmd 2>&1 | Out-String -Width 220
    Write-Output $r
}
$t = Join-Path $raw 'P3.txt'
Start-Transcript -Path $t -Force | Out-Null
Write-Output ('=== P3 elevated ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'))
Write-Output '--- 7.2 Part 5'
Show 'whoami /user'
Show 'whoami /groups | Select-String ''Mandatory Label'', ''S-1-5-32-544'', ''S-1-5-114'''
Show 'whoami /priv | findstr /i Debug'
Show '(whoami /priv | Select-String ''Enabled|Disabled'' | Measure-Object).Count'
Write-Output '--- 7.7 Part 4'
Show 'Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol | Select-Object State'
Show 'Get-SmbClientConfiguration | Select-Object RequireSecuritySignature, EnableInsecureGuestLogons'
Show 'Get-ItemProperty ''HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'' -Name fDenyTSConnections'
Show 'Get-LocalUser -Name Guest, Administrator | Select-Object Name, Enabled'
Show 'Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa | Select-Object RunAsPPL'
Write-Output '--- 7.6 Part 2'
Show '$m = Get-MpPreference; $m | Select-Object DisableRealtimeMonitoring, PUAProtection, EnableNetworkProtection, EnableControlledFolderAccess, MAPSReporting, SubmitSamplesConsent; "ExclusionPath count: " + @($m.ExclusionPath | Where-Object { $_ }).Count; "ExclusionProcess count: " + @($m.ExclusionProcess | Where-Object { $_ }).Count'
Show 'Get-WinEvent -FilterHashtable @{LogName=''Microsoft-Windows-Windows Defender/Operational''; Id=5001,5007,5013} -MaxEvents 200 -ErrorAction SilentlyContinue | Group-Object Id | Select-Object Name, Count'
Write-Output '--- 7.5 Part 3'
Show 'auditpol /get /category:"Detailed Tracking"'
Show 'Get-WinEvent -ListLog Security | Select-Object LogName, MaximumSizeInBytes, RecordCount, LogMode'
Show 'Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4624} -MaxEvents 50 | Group-Object { $_.Properties[8].Value } | Select-Object Name, Count'
Write-Output '--- Mission 7 task 6 (counts only)'
Show 'Get-WinEvent -FilterHashtable @{LogName=''Security''; Id=4624,4625,4688; StartTime=(Get-Date).AddDays(-7)} -ErrorAction SilentlyContinue | Group-Object Id | Select-Object Name, Count'
Write-Output '--- 7.5 Part 5'
Show 'New-Item -ItemType Directory -Force -Path C:\NorthstarLab | Out-Null'
Show 'auditpol /backup /file:C:\NorthstarLab\auditpol-backup.csv'
Show 'auditpol /set /subcategory:"Process Creation" /success:enable'
$start = Get-Date
Show 'cmd /c "echo NorthstarLabMarker try-it test"'
Start-Sleep -Seconds 3
Show 'Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4688; StartTime=$start} | Where-Object { $_.Properties[5].Value -like "*\cmd.exe" } | Measure-Object'
Show 'auditpol /restore /file:C:\NorthstarLab\auditpol-backup.csv'
Show 'auditpol /get /category:"Detailed Tracking"'
Write-Output '--- 7.5 Part 6'
Show 'Set-Location C:\NorthstarLab; Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile Sysmon.zip -UseBasicParsing; Expand-Archive Sysmon.zip -DestinationPath C:\NorthstarLab\Sysmon -Force; Set-Location C:\NorthstarLab\Sysmon'
Show 'Get-AuthenticodeSignature C:\NorthstarLab\Sysmon\Sysmon64.exe | Select-Object Status, StatusMessage, @{n="Signer";e={$_.SignerCertificate.Subject}}'
$x = @'
<Sysmon schemaversion="4.50">
  <EventFiltering>
    <RuleGroup name="Northstar lab" groupRelation="or">
      <ProcessCreate onmatch="include">
        <CommandLine condition="contains">NorthstarLabMarker</CommandLine>
        <Image condition="end with">\whoami.exe</Image>
      </ProcessCreate>
    </RuleGroup>
  </EventFiltering>
</Sysmon>
'@
Set-Content -Path C:\NorthstarLab\sysmon-northstar.xml -Value $x -Encoding ascii
Show 'C:\NorthstarLab\Sysmon\Sysmon64.exe -accepteula -i C:\NorthstarLab\sysmon-northstar.xml'
Start-Sleep -Seconds 5
Show 'cmd /c "echo NorthstarLabMarker sysmon test"'
Show 'whoami | Out-Null'
Show 'cmd /c "echo unrelated command"'
Start-Sleep -Seconds 5
Show 'Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational | Group-Object Id | Select-Object Name, Count'
Show 'Set-Location C:\NorthstarLab\Sysmon; .\Sysmon64.exe -u force'
Show 'Set-Location C:\; Get-Service Sysmon64 -ErrorAction SilentlyContinue | Measure-Object | Select-Object Count'
Write-Output '--- 7.6 Part 6'
Show 'New-NetFirewallRule -DisplayName "Northstar lab test block" -Direction Outbound -RemoteAddress 203.0.113.50 -Action Block -Profile Any | Select-Object DisplayName, Direction, Action, Enabled, Profile'
Show 'Get-NetFirewallRule -DisplayName "Northstar lab test block" | Get-NetFirewallAddressFilter | Select-Object RemoteAddress, LocalAddress'
Show 'Remove-NetFirewallRule -DisplayName "Northstar lab test block"'
Show 'Get-NetFirewallRule -DisplayName "Northstar lab test block" -ErrorAction SilentlyContinue | Measure-Object | Select-Object Count'
Write-Output '--- 7.6 Part 8'
$part1 = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$'
$part2 = 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
Show 'Set-Content -Path C:\NorthstarLab\eicar-test.txt -Value ($part1 + $part2) -Encoding ascii'
Start-Sleep -Seconds 5
Show 'Test-Path C:\NorthstarLab\eicar-test.txt'
Start-Sleep -Seconds 10
Show 'Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | Select-Object -First 1 ThreatID, InitialDetectionTime, ActionSuccess, Resources, ProcessName'
Show 'Get-MpThreat | Where-Object ThreatName -like "*EICAR*" | Select-Object ThreatID, ThreatName, SeverityID, IsActive'
Show '(Get-WinEvent -FilterHashtable @{LogName=''Microsoft-Windows-Windows Defender/Operational''; Id=1116} -MaxEvents 1).Message'
Show '(Get-WinEvent -FilterHashtable @{LogName=''Microsoft-Windows-Windows Defender/Operational''; Id=1117} -MaxEvents 1).Message'
Write-Output '--- 7.3 Part 9'
$pw = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser -Name nslab-user -Password $pw -AccountNeverExpires | Out-Null
Show 'New-Item -ItemType Directory -Force -Path C:\NorthstarLab\Reports\Q3 | Out-Null; Set-Content -Path C:\NorthstarLab\Reports\Q3\results.txt -Value ''Q3 test figures'''
Show 'icacls C:\NorthstarLab\Reports\Q3 /inheritance:d'
Show 'icacls C:\NorthstarLab\Reports\Q3 /remove:g "BUILTIN\Users"'
Show 'icacls C:\NorthstarLab\Reports\Q3 /grant "nslab-user:(OI)(CI)R"'
Show 'icacls C:\NorthstarLab\Reports\Q3 /deny "nslab-user:(W)"'
Show 'icacls C:\NorthstarLab\Reports\Q3 /remove:g "NT AUTHORITY\Authenticated Users"'
Show 'icacls C:\NorthstarLab\Reports\Q3'
Show 'icacls C:\NorthstarLab\Reports\Q3\results.txt'
Write-Output '--- cleanup'
Show 'Set-Location C:\; Remove-Item C:\NorthstarLab -Recurse -Force; Test-Path C:\NorthstarLab'
Show 'Remove-LocalUser -Name nslab-user; @(Get-LocalUser | Where-Object Name -eq nslab-user).Count'
Write-Output '=== end'
Stop-Transcript | Out-Null
$s = Get-Content $t -Raw
$s = $s -replace [regex]::Escape($env:COMPUTERNAME), 'NSLAB-PC'
$s = $s -replace ('(?<![A-Za-z])' + [regex]::Escape($env:USERNAME) + '(?![A-Za-z])'), 'learner'
$s = $s -replace 'S-1-5-21-\d+-\d+-\d+', 'S-1-5-21-1000000001-2000000002-3000000003'
$s = $s -replace '(?m)^(Username|RunAs User|Configuration Name|Machine|Host Application|Process ID|PSVersion|PSEdition|PSCompatibleVersions|BuildVersion|CLRVersion|WSManStackVersion|PSRemotingProtocolVersion|SerializationVersion): .*$', '$1: (removed)'
Set-Content -Path (Join-Path $out 'P3.txt') -Value $s -Encoding utf8
New-Item -ItemType File -Force -Path C:\nsvm\out\DONE.txt | Out-Null

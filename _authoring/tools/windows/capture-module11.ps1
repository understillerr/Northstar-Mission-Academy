# capture-module11.ps1 : READ-ONLY capture for Module 11 (Enterprise directories)
# Run once in an ordinary (non-admin is fine) PowerShell window on the author's PC:
#   powershell -ExecutionPolicy Bypass -File .\capture-module11.ps1
# It changes nothing. It records how a standalone (not domain-joined) Windows PC
# answers the directory commands that Module 11 describes, and redacts identifiers
# the same way as capture-module7.ps1 (computer NSLAB-PC, user learner, lab SID).
# Output: .\output\11-directories.txt

$ErrorActionPreference = 'Continue'
$out = Join-Path $PSScriptRoot 'output'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$file = Join-Path $out '11-directories.txt'

$machineSid = $null
try { $machineSid = (Get-LocalUser | Select-Object -First 1).SID.AccountDomainSid.Value } catch {}
$fullName = $null
try { $fullName = (Get-LocalUser -Name $env:USERNAME -ErrorAction Stop).FullName } catch {}

function Redact([string]$text) {
    if ($env:COMPUTERNAME) { $text = $text -ireplace [regex]::Escape($env:COMPUTERNAME), 'NSLAB-PC' }
    if ($env:USERNAME)     { $text = $text -ireplace [regex]::Escape($env:USERNAME), 'learner' }
    if ($fullName)         { $text = $text -ireplace [regex]::Escape($fullName), 'Lab Learner' }
    if ($machineSid)       { $text = $text -replace [regex]::Escape($machineSid), 'S-1-5-21-1000000001-2000000002-3000000003' }
    $text = $text -replace 'S-1-11-96-[0-9-]+', 'S-1-11-96-REDACTED'
    $text = $text -replace '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', 'learner@example.com'
    $text = $text -replace '([0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}', 'IPV6-REDACTED'
    $text = $text -replace '(DeviceId|TenantId|TenantName|DeviceCertificateValidity|Thumbprint|KeySignTest|KeyContainerId)\s*:\s*\S.*', '$1 : REDACTED'
    $text = $text -replace '(WamDefaultGUID\s*:\s*)\{[^}]*\}', '$1{REDACTED}'
    return $text
}

$commands = @(
    'whoami /upn',
    'whoami /fqdn',
    'nltest /dsgetdc:',
    'klist',
    'gpresult /r /scope computer',
    'gpresult /r /scope user',
    'dsregcmd /status',
    'w32tm /query /status'
)

"Module 11 capture, $(Get-Date -Format 'yyyy-MM-dd HH:mm zzz')" | Set-Content -Path $file -Encoding utf8
foreach ($c in $commands) {
    "`n===== PS> $c" | Add-Content -Path $file -Encoding utf8
    $raw = (cmd.exe /c "$c 2>&1" | Out-String)
    "exit code: $LASTEXITCODE" | Add-Content -Path $file -Encoding utf8
    (Redact $raw) | Add-Content -Path $file -Encoding utf8
}
"Saved $file. Review it for anything personal before it is used in a lesson."

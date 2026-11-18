<#
Northstar Mission Academy: Module 7 follow-up (READ-ONLY).
Reads two events the first script's filter missed. Changes nothing.
Run from an Administrator PowerShell window, in this folder:
  powershell -NoProfile -ExecutionPolicy Bypass -File .\capture-module7-followup.ps1
#>
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$out = Join-Path $here 'output'
$since = (Get-Date).Date.AddHours(11)   # today from 11:00 local time
function Dump($e) {
    "---- $($e.LogName)  Event ID $($e.Id)  $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss zzz'))  ($($e.ProviderName))"
    $e.Message
    "-- EventData fields:"
    try { $x = [xml]$e.ToXml(); foreach ($d in $x.Event.EventData.Data) { "  {0} = {1}" -f $d.Name, $d.'#text' } } catch { "  (could not parse XML)" }
    ""
}
$text = & {
    "######## 7045 service installed (System log)"
    $ev = Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $since } -ErrorAction SilentlyContinue |
          Where-Object { $_.Message -like '*Northstar lab test service*' -or $_.Message -like '*NSLabTestSvc*' }
    if ($ev) { $ev | Select-Object -First 1 | ForEach-Object { Dump $_ } } else { '(none found)' }
    "######## 4104 script block (short ones containing the marker)"
    $sb = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $since } -ErrorAction SilentlyContinue |
          Where-Object { $_.Message -like '*NorthstarLabMarker script block test*' -and $_.Message.Length -lt 1500 }
    if ($sb) { $sb | Select-Object -First 1 | ForEach-Object { Dump $_ } } else { '(none found)' }
    "######## 4726 user account deleted (from the cleanup)"
    $del = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4726; StartTime = $since } -ErrorAction SilentlyContinue |
           Where-Object { $_.Message -like '*nslab-user*' }
    if ($del) { $del | Select-Object -First 1 | ForEach-Object { Dump $_ } } else { '(none found)' }
    "######## 1117 Defender action taken"
    $d = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1117; StartTime = $since } -ErrorAction SilentlyContinue
    if ($d) { $d | Select-Object -First 1 | ForEach-Object { Dump $_ } } else { '(none found)' }
} 2>&1 | Out-String -Width 220
$repl = [ordered]@{}
try { $p = (Get-LocalUser | Select-Object -First 1).SID.AccountDomainSid.Value; if ($p) { $repl[$p] = 'S-1-5-21-1000000001-2000000002-3000000003' } } catch {}
try { $f = (Get-LocalUser -Name $env:USERNAME -ErrorAction SilentlyContinue).FullName; if ($f -and $f.Length -ge 3) { $repl[$f] = 'Learner' } } catch {}
foreach ($v in @($env:COMPUTERNAME, $env:USERDOMAIN)) { if ($v -and $v.Length -ge 2 -and -not $repl.Contains($v)) { $repl[$v] = 'NSLAB-PC' } }
foreach ($v in @($env:USERNAME, (Split-Path $env:USERPROFILE -Leaf))) { if ($v -and $v.Length -ge 2 -and -not $repl.Contains($v)) { $repl[$v] = 'learner' } }
foreach ($k in $repl.Keys) { $text = [regex]::Replace($text, [regex]::Escape($k), $repl[$k], 'IgnoreCase') }
$text = [regex]::Replace($text, '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', 'learner@example.com')
$text | Out-File -FilePath (Join-Path $out '75c-followup.txt') -Encoding utf8
Write-Host "Done. Saved $(Join-Path $out '75c-followup.txt')" -ForegroundColor Green

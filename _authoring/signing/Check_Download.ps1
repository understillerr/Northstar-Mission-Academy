# Northstar Mission Academy: check that this copy of the course is the one Owner signed and that no file was changed.
# Run it from PowerShell (it changes nothing, it only reads):
#   powershell -ExecutionPolicy Bypass -File "App\Verification\Check_Download.ps1"
# It needs ssh-keygen, which comes with Windows 10 and 11 (OpenSSH Client) and with Git for Windows.
$ErrorActionPreference = 'Stop'
$publicKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIASPab8DUhKQ6rS7nq9jAzZfKQ5ZAp4zF8mnXVuR2bU8'
$fingerprint = 'SHA256:pH1C/yT/U13tqks/WMR3rvPhaF/eEhiQY+pKMv5oO24'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = (Resolve-Path (Join-Path $here '..\..')).Path
$list = Join-Path $here 'RELEASE-SHA256.txt'
$sig = Join-Path $here 'RELEASE-SHA256.txt.sig'
$failed = $false

Write-Output 'Northstar Mission Academy download check'
Write-Output "Course folder: $root"
Write-Output "Signing key fingerprint: $fingerprint"
Write-Output 'Compare it with the fingerprint on the official download page. If they differ, do not use this copy.'
Write-Output ''

if (-not (Test-Path $list) -or -not (Test-Path $sig)) { Write-Output 'FAIL: the signed file list is missing.'; exit 1 }

# 1. The file list carries a valid signature from the key above.
$keygen = Get-Command ssh-keygen -ErrorAction SilentlyContinue
if (-not $keygen) { $p = Join-Path $env:WINDIR 'System32\OpenSSH\ssh-keygen.exe'; if (Test-Path $p) { $keygen = Get-Item $p } }
if (-not $keygen) {
  Write-Output 'FAIL: ssh-keygen was not found. Turn on Settings > System > Optional features > OpenSSH Client, then run this again.'
  exit 1
}
$keygenPath = if ($keygen.Source) { $keygen.Source } else { $keygen.FullName }
$signers = [System.IO.Path]::GetTempFileName()
$out = [System.IO.Path]::GetTempFileName()
try {
  [System.IO.File]::WriteAllText($signers, "289188309+understillerr@users.noreply.github.com namespaces=`"northstar-release`" $publicKey`n", (New-Object System.Text.UTF8Encoding($false)))
  $proc = Start-Process -FilePath $keygenPath -ArgumentList @('-Y', 'verify', '-f', "`"$signers`"", '-I', '289188309+understillerr@users.noreply.github.com',
    '-n', 'northstar-release', '-s', "`"$sig`"") -RedirectStandardInput $list -RedirectStandardOutput $out -NoNewWindow -Wait -PassThru
  if ($proc.ExitCode -eq 0) { Write-Output 'PASS: the file list is signed by the Northstar key.' }
  else { Write-Output 'FAIL: the file list signature is not valid. This copy was changed after it was signed.'; $failed = $true }
} finally { Remove-Item $signers, $out -ErrorAction SilentlyContinue }

# 2. Every listed file is present and unchanged.
$listed = @{}
$bad = 0
foreach ($line in [System.IO.File]::ReadAllLines($list)) {
  if ($line -notmatch '^([0-9a-f]{64})  (.+)$') { continue }
  $rel = $Matches[2]; $listed[$rel] = $true
  $path = Join-Path $root ($rel -replace '/', '\')
  if (-not (Test-Path -LiteralPath $path)) { Write-Output "MISSING: $rel"; $bad++; continue }
  if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLower() -ne $Matches[1]) {
    if ($rel -like 'My_Work/*') { Write-Output "EDITED (your work area, expected if you changed it): $rel" }
    elseif ($rel -like 'App/Local/*') { }   # rewritten by the launcher's PC check; checked in step 4
    else { Write-Output "CHANGED: $rel"; $bad++ }
  }
}
if ($bad -eq 0) { Write-Output "PASS: all $($listed.Count) listed files are present and unchanged." }
else { Write-Output "FAIL: $bad listed files are missing or changed."; $failed = $true }

# 3. Files added since signing. Your own work in My_Work and the PC check in App\Local are expected.
$extra = Get-ChildItem -LiteralPath $root -Recurse -File | ForEach-Object { $_.FullName.Substring($root.Length + 1) -replace '\\', '/' } |
  Where-Object { -not $listed.ContainsKey($_) -and $_ -notlike 'My_Work/*' -and $_ -notlike 'App/Local/*' -and
                 $_ -ne 'App/Verification/RELEASE-SHA256.txt' -and $_ -ne 'App/Verification/RELEASE-SHA256.txt.sig' }
foreach ($e in $extra) { Write-Output "ADDED (not in the signed list): $e" }
if ($extra) { Write-Output 'WARNING: files were added. If you did not add them, do not open them.' }

# 4. App\Local holds the launcher's PC-check report. The page loads pc-readiness.js as a script, so it must be pure data:
#    exactly "window.NORTHSTAR_PC_CHECK=" + one JSON object + ";" and nothing else.
$local = Join-Path $root 'App\Local'
if (Test-Path $local) {
  foreach ($f in Get-ChildItem -LiteralPath $local -File) {
    $text = [System.IO.File]::ReadAllText($f.FullName)
    $ok = $true
    if ($f.Name -eq 'pc-readiness.js') {
      $m = [regex]::Match($text, '^\uFEFF?window\.NORTHSTAR_PC_CHECK=(\{.*\});\r?\n?$', 'Singleline')
      if (-not $m.Success) { $ok = $false } else { try { $null = $m.Groups[1].Value | ConvertFrom-Json } catch { $ok = $false } }
    } elseif ($f.Name -eq 'pc-readiness.json') {
      try { $null = $text.TrimStart([char]0xFEFF) | ConvertFrom-Json } catch { $ok = $false }
    } else { $ok = $false }
    if ($ok) { Write-Output "PASS: App\Local\$($f.Name) holds only PC-check data." }
    else { Write-Output "FAIL: App\Local\$($f.Name) is not a plain PC-check report. Delete it and reopen the launcher."; $failed = $true }
  }
}

Write-Output ''
if ($failed) { Write-Output 'RESULT: do not trust this copy. Download the course again from the official page.'; exit 1 }
Write-Output 'RESULT: this copy matches what was signed.'
exit 0

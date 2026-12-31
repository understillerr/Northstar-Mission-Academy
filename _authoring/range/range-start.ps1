# Northstar range, build B6 (RANGE-DESIGN.txt section 9.1 to 9.4): range-start, the self-serve launcher, core scenarios S1 to S4.
# Built November 30, 2026 by chat S7-10. Learner side: this script knows no fault. It picks a scenario and a seed from a seed
# list, pipes the key source's injector into the range as root, copies the injector's run files out to the run folder on
# Windows and deletes them inside, then hands the learner a ticket.
# Start it like this (S7-7: a script started with -File alone dies silently where the policy is Restricted):
#   powershell -ExecutionPolicy Bypass -File range-start.ps1 2> range-start-err.txt
# B6 limits (later builds): the injectors, judges and the seed list are read from the key source folder (-KeySource); the
# sealed pack is B8; S5 and -Windows are B9. B7 (S7-11): the default seed list is seeds.json (24 core seeds, each variant twice);
# the temporary seeds-b6.json stays in the key source as history. B8 (S7-12): a release ships the answers as pack.nsk beside
# this script and the launcher decodes them from it; -KeySource only when no pack is here (Owner's runs from the course folder).
# B9 (S7-13): S5, the Windows domain ticket on NSLAB-DC01, joins the pick with -Windows -PwFile <password file> when DC01, its
# g10 snapshot, the password file and Python for Windows are all there (block "B9" below); S5 needs no WSL distro.
# What it does, in order (9.1): refuse if a range distro exists or a run is open; pick; import a throwaway distro; write
# /etc/wsl.conf (no drives, no Windows programs, default user learner, systemd), stop the distro and start it again, check
# inside; start a hidden keep-alive session (S7-10 step 1: with no wsl.exe session open, WSL stopped the distro and its
# containers between 10 and 30 s); feed the range scripts in through stdin; range-up; range-history with a fresh random seed;
# a baseline snapshot as learner, moved to /root; the injector through stdin as root with --runs /root/range-run; copy the
# run files out, check every file's SHA-256 on both sides, delete them inside and check they are gone; the ticket.
param(
  [switch]$Windows,
  [string]$KeySource = '',
  [string]$SeedFile = '',
  [string]$StateDir = "$env:LOCALAPPDATA\Northstar-range",
  [string]$DistroImage = 'C:\Users\owner\northstar-lab\ubuntu-24.04.5-wsl-amd64.wsl',
  [string]$Tree = 'C:\Users\owner\northstar-lab\s7-2\r2\noble-base.tar.gz',
  [string]$AptMirror = '',
  [string[]]$TestOnlyScenarios = @(),
  [switch]$PickOnly,
  [int]$PickCount = 1,
  [switch]$NoTerminal,
  [string]$PwFile = '',
  [string]$VmName = 'NSLAB-DC01',
  [string]$Snapshot = 'g10-domain-ready-2026-11-15',
  [string]$VBoxManage = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe',
  [string]$Python = 'python'
)
$ErrorActionPreference = 'Stop'
$env:WSL_UTF8 = '1'
$Distro = 'northstar-lab'
$Marker = 'NORTHSTAR-FACILITATOR-KEY'
$Scen = @('s1', 's2', 's3', 's4')
$Here = $PSScriptRoot
if (-not $SeedFile -and $KeySource -and -not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'pack.nsk') -PathType Leaf)) { $SeedFile = Join-Path $KeySource 'seeds.json' }
$TestOnlyScenarios = @($TestOnlyScenarios | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })   # -File passes "s1,s2" as one string
$Utf8 = New-Object System.Text.UTF8Encoding($false)

function Say($m) { Write-Output $m }
trap {   # a stop before the run begins: the reason on the screen too (the page sends errors to a file)
  Say "STOP: $($_.Exception.Message) (no ticket)"
  [Console]::Error.WriteLine("STOP: $($_.Exception.Message)`n$($_.ScriptStackTrace)")
  exit 1
}
function Utc() { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
function Read-Key($path) {   # a key file without its marker line; refuses a file that does not start with the marker
  $t = [IO.File]::ReadAllText($path)
  $nl = $t.IndexOf("`n")
  if ($nl -lt 0 -or $t.Substring(0, $nl).Trim() -ne $Marker) { throw "not a key file (no marker line): $path" }
  return $t.Substring($nl + 1)
}
# B8 (S7-12): the answers come from pack.nsk beside this script when it is there (a release), else from -KeySource, which
# must then be passed (the author's own runs from the course folder). The pack is a zip; each member is raw-deflate compressed
# and XORed with $PackKey. ENCODING, NOT ENCRYPTION: this key is in plain sight, so anyone can decode the pack; it only
# keeps the answers out of grep, previews and search. build.py --release reads $PackKey from this line (and refuses if
# range-start.ps1 and range-handin.ps1 differ).
$PackKey = 'northstar-range-pack-v1-encoding-not-secret'
$Pack = Join-Path $Here 'pack.nsk'
$UsePack = Test-Path -LiteralPath $Pack -PathType Leaf
if (-not $UsePack -and -not $KeySource) { throw "no pack.nsk beside this script and no -KeySource given: run it from a release, or pass -KeySource <key folder>" }
$Course = if ($UsePack) { Split-Path $Here -Parent } else { $c = $Here; while ($c -and -not (Test-Path -LiteralPath (Join-Path $c 'Start_Here.html'))) { $c = Split-Path $c -Parent }; $c }
function Read-Pack([string]$name) {   # one member, decoded: XOR with $PackKey, then raw deflate
  Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
  $z = [IO.Compression.ZipFile]::OpenRead($Pack)
  try {
    $e = $z.GetEntry($name); if (-not $e) { throw "not in pack.nsk: $name" }
    $s = $e.Open(); $ms = New-Object IO.MemoryStream; $s.CopyTo($ms); $s.Close()
    $b = $ms.ToArray(); $k = [Text.Encoding]::ASCII.GetBytes($PackKey)
    for ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = $b[$i] -bxor $k[$i % $k.Length] }
    $d = New-Object IO.Compression.DeflateStream((New-Object IO.MemoryStream(, $b)), [IO.Compression.CompressionMode]::Decompress)
    $o = New-Object IO.MemoryStream; $d.CopyTo($o); $d.Close()
    return [Text.Encoding]::UTF8.GetString($o.ToArray())
  } finally { $z.Dispose() }
}
function Test-KeyMember([string]$rel) {
  if ($UsePack) { Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $z = [IO.Compression.ZipFile]::OpenRead($Pack); try { return ($null -ne $z.GetEntry($rel)) } finally { $z.Dispose() } }
  return (Test-Path (Join-Path $KeySource ($rel -replace '/', '\')))
}
function Read-KeyMember([string]$rel) {   # a key file (pack member or key source file) without its marker line
  if (-not $UsePack) { return (Read-Key (Join-Path $KeySource ($rel -replace '/', '\'))) }
  $t = Read-Pack $rel; $nl = $t.IndexOf("`n")
  if ($nl -lt 0 -or $t.Substring(0, $nl).Trim() -ne $Marker) { throw "not a key file (no marker line): pack.nsk:$rel" }
  return $t.Substring($nl + 1)
}
function Get-Uniform([int]$n) {   # uniform 0..n-1 from the system's cryptographic generator, no modulo bias
  if ($n -lt 1) { throw 'nothing to pick from' }
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  $b = New-Object byte[] 4
  $span = [uint64]4294967296; $lim = $span - ($span % [uint64]$n)
  while ($true) { $rng.GetBytes($b); $v = [uint64][BitConverter]::ToUInt32($b, 0); if ($v -lt $lim) { return [int]($v % [uint64]$n) } }
}
function Read-History($p) { if (Test-Path $p) { @((Get-Content $p -Raw | ConvertFrom-Json).runs) } else { @() } }
function Save-History($p, $runs) { [IO.File]::WriteAllText($p, (ConvertTo-Json @{ runs = @($runs) } -Depth 4), $Utf8) }

function Get-Pick($seeds, $hist, $only) {   # 9.3: never the last run's scenario; an unused seed; a list used up starts over, never with its last seed
  $last = if ($hist.Count) { $hist[-1].scenario } else { '' }
  $elig = @($Scen | Where-Object { $seeds.$_ -and @($seeds.$_).Count -gt 0 -and $_ -ne $last -and (($only.Count -eq 0) -or ($only -contains $_)) })
  if ($elig.Count -eq 0) { throw "no eligible scenario (last run: $last)" }
  $s = $elig[(Get-Uniform $elig.Count)]
  $list = @($seeds.$s | ForEach-Object { [int]$_ })
  $mine = @($hist | Where-Object { $_.scenario -eq $s } | ForEach-Object { [int]$_.seed })
  $used = @()
  foreach ($x in $mine) { if ($list -contains $x) { $used += $x; if (@($list | Where-Object { $used -notcontains $_ }).Count -eq 0) { $used = @() } } }
  $cand = @($list | Where-Object { $used -notcontains $_ })
  if ($used.Count -eq 0 -and $mine.Count -gt 0 -and $list.Count -gt 1) { $cand = @($cand | Where-Object { $_ -ne $mine[-1] }) }
  return @{ scenario = $s; seed = $cand[(Get-Uniform $cand.Count)] }
}

# ---- B9 (S7-13): S5, the Windows domain ticket (RANGE-DESIGN.txt 9.1 and 9.3). Offered only with -Windows, and only when
# VirtualBox lists NSLAB-DC01 with the snapshot g10-domain-ready-2026-11-15, the password file given with -PwFile exists and
# Python for Windows runs (S5's judge runs on Windows; range-handin needs it). The launcher drives DC01 the way the key's
# dryrun-b4.ps1 does: its own return snapshot first (MF-208), restore, start, wait for AD, range-ad-baseline, range-ad-snapshot (kept in the run folder as the judge's
# baseline), then the injector with the picked seed. Sign-in is the built-in Administrator from the learner's password file:
# VBoxManage reads it, this script never opens, prints or logs it (the path is kept in open-run.json for range-handin only).
# -VmName and -Snapshot name another VM and another snapshot of the finished domain (MF-206).
# It still knows no fault: it moves the key's injector into DC01 and the injector's manifest out to the run folder.
# DC01 is an expired evaluation that shuts itself down about an hour after it starts (PHASE4-LOG S4B, S4D; key README): the
# ticket shows the minutes left, counted from DC01's start. Owner's answer (S7-13, one card): when the hour runs out the
# learner starts DC01 again (Start, no snapshot restore) and the work is kept; range-handin starts it again itself if it is off.
$Vm = $VmName; $CleanSnap = $Snapshot
. (Join-Path $Here 'range-vm.ps1')   # Vb-Run, Vm-SnapList, Vm-HasSnap, Vm-Running, Vm-State, Vm-Return, Save-Text
function Guest([string]$ScriptText, [string]$Out, [int]$TimeoutMs = 170000) {
  # PowerShell inside DC01 as NSLAB\Administrator (a full token; S7-5), as dryrun-b4.ps1's G; output to $Out, returns the exit code
  $ErrorActionPreference = 'Continue'
  $b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($ScriptText))
  $res = & $VBoxManage guestcontrol $Vm run --username Administrator --domain NSLAB --passwordfile $PwFile `
    --exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' --wait-stdout --wait-stderr --timeout $TimeoutMs `
    -- powershell.exe -NoProfile -NonInteractive -InputFormat None -ExecutionPolicy Bypass -EncodedCommand $b64 2>&1
  $c = $LASTEXITCODE
  [IO.File]::WriteAllText($Out, ((@($res | ForEach-Object { "$_" }) + "GC_EXIT=$c") -join "`r`n") + "`r`n", $Utf8)
  return $c
}
function Wait-AD([string]$Dir, [datetime]$Since, [int]$FirstWait = 50) {   # DC01 sets no RunLevel property (S7-6): poll a real AD call
  Start-Sleep -Seconds $FirstWait; $w = Join-Path $Dir 'ad-wait.txt'
  do { Start-Sleep -Seconds 10; $null = Guest 'Import-Module ActiveDirectory; (Get-ADDomain).DNSRoot' $w 60000
       $up = Select-String -Path $w -Pattern '^ad\.lab\.test' -Quiet } until ($up -or ((Get-Date) - $Since).TotalSeconds -gt 900)
  Remove-Item $w -Force -ErrorAction SilentlyContinue
  return [bool]$up
}
function Invoke-S5 {   # one S5 run from restore to ticket; exits the script
  $snap0 = Vm-SnapList
  $s5Fail = {
    param($m)
    Log "STOP: $m"; Say "STOP: $m (no ticket; details in $LogFile)"
    $r = Vm-Return $OpenFile $snap0
    Log "after the stop: $($r.line)"
    Remove-Item $Tmp -Recurse -Force -ErrorAction SilentlyContinue
    if ($r.back) { Say "$Vm is back as it was before this command."; Remove-Item $OpenFile -Force -ErrorAction SilentlyContinue }
    else { Say "$Vm could NOT be put back. Your work on it is safe in the snapshot $ret. Run range-handin.ps1 -Abandon to try again, or restore that snapshot in VirtualBox yourself." }
    exit 1
  }
  try {
    $st = Vm-State
    if ($st -ne 'poweroff' -and $st -ne 'aborted') { Log "STOP: $Vm is not switched off ($st)"; Say "STOP: $Vm is not switched off (VirtualBox says: $st). Shut Windows down in it first, then start again (no ticket, nothing changed)"; Remove-Item $OpenFile -Force; Remove-Item $Tmp -Recurse -Force -ErrorAction SilentlyContinue; exit 1 }
    # MF-208: the way back first. A new snapshot holds the VM as the learner left it, also what was done after its last snapshot;
    # nothing is restored before it is there. open-run.json names it before it is taken, so that a stop at any moment can be undone.
    $ret = "northstar-range-return-$stamp"
    [IO.File]::WriteAllText((Join-Path $Run 'dc01-snapshots-before.txt'), $snap0, $Utf8)
    Save-Text $OpenFile (ConvertTo-Json @{ run = $Run; started_utc = (Utc); kind = 's5'; vm = $Vm; return_snapshot = $ret; made_snapshot = $ret; pwfile = $PwFile })
    $null = Vb-Run snapshot $Vm take $ret --description 'Northstar range: this VM as it was before range-start. range-handin.ps1 goes back to it and deletes it.'
    if ($script:VbExit -ne 0 -or -not (Vm-HasSnap $ret)) { & $s5Fail "could not take the snapshot $ret of $Vm, so nothing was restored (is the disk full?)" }
    Log "range-start (B9, S5) on $env:COMPUTERNAME; answers from $(if ($UsePack) { "pack $Pack" } else { "key source $KeySource" }); seed list $(if ($SeedFile) { $SeedFile } else { 'pack.nsk:seeds.json' }); way back: snapshot $ret"
    foreach ($f in 'range-start.ps1', 'range-handin.ps1', 'range-vm.ps1', 'range-ad-baseline.ps1', 'range-ad-snapshot.ps1', 'pack.nsk') {
      $p = Join-Path $Here $f; if (Test-Path $p) { Log ("learner-side {0} sha256 {1}" -f $f, (Get-FileHash $p -Algorithm SHA256).Hash.Substring(0, 16).ToLower()) } }
    Log "picked (recorded in history.json once the ticket is out; not printed here)"
    Say "Northstar range: preparing your ticket on $Vm (about 6 minutes). Do not close this window."
    Save-Text $OpenFile (ConvertTo-Json @{ run = $Run; started_utc = (Utc); kind = 's5'; vm = $Vm; return_snapshot = $ret; made_snapshot = $ret; restoring = $true; pwfile = $PwFile })
    $null = Vb-Run snapshot $Vm restore $CleanSnap
    if ($script:VbExit -ne 0) { & $s5Fail "could not restore $Vm to $CleanSnap" }
    $t0 = Get-Date
    $null = Vb-Run startvm $Vm --type $(if ($NoTerminal) { 'headless' } else { 'gui' })
    if ($script:VbExit -ne 0) { & $s5Fail "could not start $Vm" }
    $dcStart = Utc
    Log "$Vm restored to $CleanSnap and started at $dcStart"
    $up = Wait-AD $Tmp $t0
    Log ("boot to AD ready: {0} s ({1})" -f [int]((Get-Date) - $t0).TotalSeconds, $up)
    if (-not $up) { & $s5Fail 'AD did not answer within 15 minutes (check the password file, that the VM boots, and that Guest Additions are installed in it: without them VirtualBox cannot run anything inside)' }
    $t1 = Get-Date
    $cb = Guest ([IO.File]::ReadAllText((Join-Path $Here 'range-ad-baseline.ps1'))) (Join-Path $Run 'ad-baseline-out.txt') 400000
    $c1 = Guest ([IO.File]::ReadAllText((Join-Path $Here 'range-ad-snapshot.ps1'))) (Join-Path $Run 'ad-baseline.txt')
    $snapOk = Select-String -Path (Join-Path $Run 'ad-baseline.txt') -Pattern '^NSJSON-END' -Quiet
    Log ("range-ad-baseline exit {0} ({1} s); baseline range-ad-snapshot exit {2}, {3}" -f $cb, [int]((Get-Date) - $t1).TotalSeconds, $c1, $(if ($snapOk) { 'kept as ad-baseline.txt' } else { 'NO SNAPSHOT' }))
    if ($cb -ne 0 -or $c1 -ne 0 -or -not $snapOk) { & $s5Fail 'the AD baseline failed (ad-baseline-out.txt, ad-baseline.txt)' }
    $KeyDir = Join-Path $Run "key\s5-$stamp"; New-Item -ItemType Directory -Force -Path $KeyDir | Out-Null
    $t1 = Get-Date
    $ci = Guest ("`$Seed = $($pick.seed)`r`n" + (Read-KeyMember 's5/inject.ps1')) (Join-Path $KeyDir 'inject-out.txt') 300000
    $txt = [IO.File]::ReadAllText((Join-Path $KeyDir 'inject-out.txt'))
    if ($txt -match '(?s)NSJSON-BEGIN\s*(\{.*\})\s*NSJSON-END') { [IO.File]::WriteAllText((Join-Path $KeyDir 'manifest.json'), $Matches[1], $Utf8) } else { $ci = 99 }
    Log ("injector exit {0} ({1} s); manifest {2}" -f $ci, [int]((Get-Date) - $t1).TotalSeconds, $(if ($ci -ne 99) { 'written to the run folder' } else { 'MISSING' }))
    if ($ci -ne 0) { & $s5Fail 'the injector failed (no ticket handed out)' }
    $m = [IO.File]::ReadAllText((Join-Path $KeyDir 'manifest.json')) | ConvertFrom-Json
    $ticket = [string]$m.fault.ticket_text
    if (-not $ticket) { & $s5Fail 'the manifest holds no ticket text' }
    [IO.File]::WriteAllText((Join-Path $Run 'ticket.txt'), $ticket.TrimEnd() + "`n", $Utf8)
    $hand = Utc
    $left = [int][math]::Floor(60 - ((Get-Date) - $t0).TotalMinutes)
    $hist += [pscustomobject]@{ utc = $hand; scenario = $pick.scenario; seed = $pick.seed; run = $stamp }
    Save-History $HistFile $hist
    Save-Text $OpenFile (ConvertTo-Json @{ run = $Run; started_utc = $hand; handed_utc = $hand; kind = 's5'; vm = $Vm; return_snapshot = $ret; made_snapshot = $ret; restoring = $true; pwfile = $PwFile; dc01_started_utc = $dcStart })
    [IO.File]::WriteAllText((Join-Path $Run 'handed.txt'), "Range handed to the learner at (UTC): $hand`nDC01 started at (UTC): $dcStart`n", $Utf8)
    Log ("ticket handed out at {0}; build took {1} s; about {2} minutes left in DC01's hour" -f $hand, [int]((Get-Date) - $t0).TotalSeconds, $left)
    Remove-Item $Tmp -Recurse -Force -ErrorAction SilentlyContinue
    Say ''
    Say 'Ticket ready.'
    Say '----------------------------------------------------------------------'
    Say $ticket.TrimEnd()
    Say '----------------------------------------------------------------------'
    Say "Range handed to you at (UTC): $hand   (write this into your report's header)"
    Say "Work on $Vm (its VirtualBox window): sign in as NSLAB\Administrator with the lab password you keep in your password file."
    Say "DC01 is an expired evaluation: it shuts itself down about an hour after it starts. It started at $dcStart (UTC); about $left minutes are left."
    Say 'If it shuts down before you are done, start it again in VirtualBox (Start, not a snapshot restore): your work is kept and the hour starts again.'
    Say 'When you are done: powershell -ExecutionPolicy Bypass -File range-handin.ps1 -Report <your filled report>'
    exit 0
  } catch { & $s5Fail $_.Exception.Message }
}
if ($Windows) {   # 9.3 rule (1): S5 is eligible only when all of this holds; with -Windows and any of it missing, refuse and say what
  $why = @()
  if (-not (Test-Path -LiteralPath $VBoxManage -PathType Leaf)) { $why += "VBoxManage not found at $VBoxManage" }
  else { $sl = @(Vb-Run snapshot $Vm list --machinereadable)
    if ($script:VbExit -ne 0 -or -not ($sl -match ('^SnapshotName(-[0-9-]+)?="' + [regex]::Escape($CleanSnap) + '"$'))) { $why += "VirtualBox lists no $Vm with the snapshot $CleanSnap (other names: -VmName and -Snapshot)" } }
  if (-not $PwFile) { $why += "no -PwFile given (the path of the file you wrote with the lab password of DC01's built-in Administrator)" }
  elseif (-not (Test-Path -LiteralPath $PwFile -PathType Leaf)) { $why += 'the password file given with -PwFile does not exist' }
  $ErrorActionPreference = 'Continue'; $pv = (& $Python -c "print('ns-ok')" 2>&1 | Out-String).Trim(); $ErrorActionPreference = 'Stop'
  if ($pv -ne 'ns-ok') { $why += "Python for Windows did not run ($Python): S5's judge runs on Windows" }
  if ($why.Count) { throw ('range-start -Windows: the Windows domain ticket cannot be offered: ' + ($why -join '; ')) }
  $Scen += 's5'
}

# ---- seeds, history, pick
$seeds = $(if ($SeedFile) { Read-Key $SeedFile } else { Read-KeyMember 'seeds.json' }) | ConvertFrom-Json
New-Item -ItemType Directory -Force -Path (Join-Path $StateDir 'runs') | Out-Null
$HistFile = Join-Path $StateDir 'history.json'
$OpenFile = Join-Path $StateDir 'open-run.json'
if ($PickOnly) {   # test seam: picks and records only, builds nothing (S7-10 step 3 checks the pick rules with it)
  $h = @(Read-History $HistFile)
  for ($i = 0; $i -lt $PickCount; $i++) { $p = Get-Pick $seeds $h $TestOnlyScenarios; $h += [pscustomobject]@{ utc = (Utc); scenario = $p.scenario; seed = $p.seed; run = 'pick-only' }; Say "PICK $($p.scenario) $($p.seed)" }
  Save-History $HistFile $h; exit 0
}
if (Test-Path $OpenFile) { throw "a run is open ($OpenFile): hand it in with range-handin.ps1 first, or give it up with range-handin.ps1 -Abandon" }
$names = @(wsl.exe -l -q | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if ($names -contains $Distro) { throw "a WSL distro named $Distro already exists but no run is open: remove it first with wsl --unregister $Distro" }
foreach ($s in $Scen) { $ij = if ($s -eq 's5') { 's5/inject.ps1' } else { "$s/inject.py" }
  if (-not (Test-KeyMember $ij)) { throw "missing $ij in $(if ($UsePack) { $Pack } else { $KeySource })" } }
$hist = @(Read-History $HistFile)
$pick = Get-Pick $seeds $hist $TestOnlyScenarios
if ($pick.scenario -ne 's5' -and -not (Test-Path $DistroImage)) { throw "missing $DistroImage" }   # S5 needs no distro image
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$Run = Join-Path $StateDir "runs\$stamp"
New-Item -ItemType Directory -Force -Path $Run | Out-Null
$Tmp = Join-Path $env:TEMP "northstar-range-$stamp"
New-Item -ItemType Directory -Force -Path $Tmp | Out-Null
(wsl.exe -l -v) | Out-File -Encoding utf8 (Join-Path $Run 'wsl-before.txt')
$Disk = Join-Path $StateDir 'disk'
$KeepAlive = $null
Save-Text $OpenFile (ConvertTo-Json @{ run = $Run; started_utc = (Utc); keepalive_pid = 0 })
$LogFile = Join-Path $Run 'range-start.txt'
function Log($m) { $line = "$(Utc) $m"; Add-Content -Encoding utf8 -Path $LogFile -Value $line }
if ($pick.scenario -eq 's5') { Invoke-S5 }   # B9: DC01, not WSL; Invoke-S5 ends the script

function Wsl-Exec([string]$ArgLine, [string]$In = '', [string]$Out = '', [string]$User = 'root') {
  # wsl.exe -e (no shell) with plain arguments; stdin and stdout as files (binary safe); returns the exit code
  if (-not $Out) { $Out = Join-Path $Tmp 'out.txt' }
  $err = "$Out.err"
  $a = @{ FilePath = 'wsl.exe'; ArgumentList = "-d $Distro -u $User -e $ArgLine"; NoNewWindow = $true; PassThru = $true; RedirectStandardOutput = $Out; RedirectStandardError = $err }
  if (-not $In) { $In = Join-Path $Tmp 'empty.txt'; if (-not (Test-Path $In)) { [IO.File]::WriteAllText($In, '') } }   # never inherit a console stdin
  $a.RedirectStandardInput = $In
  $p = Start-Process @a; $null = $p.Handle; $p.WaitForExit()
  if ((Test-Path $err) -and (Get-Item $err).Length -gt 0) { Get-Content $err | ForEach-Object { Log "  stderr: $_" } }
  return $p.ExitCode
}
function Wsl-Script([string]$Text, [string]$ArgLine = '', [string]$Out = '', [string]$User = 'root') {
  # S7-10: a step goes in as a file (dd) and runs from it with an empty stdin. Fed through stdin (bash -s), a child that reads
  # stdin (systemd-run -P inside range-snapshot) ate the rest of the script. Nothing is read through /mnt/c inside the distro.
  $id = [guid]::NewGuid().ToString('N'); $f = Join-Path $Tmp "step-$id.sh"
  [IO.File]::WriteAllText($f, ("rm -f `"`$0`"`n" + ($Text -replace "`r`n", "`n")), $Utf8)
  $rc = Wsl-Exec "dd of=/tmp/ns-step-$id.sh status=none" $f (Join-Path $Tmp 'dd-step.txt')
  Remove-Item $f -Force
  if ($rc -ne 0) { return $rc }
  return (Wsl-Exec "bash /tmp/ns-step-$id.sh $ArgLine" '' $Out $User)

}
function Teardown-OnFail {
  if ($KeepAlive -and -not $KeepAlive.HasExited) { Stop-Process -Id $KeepAlive.Id -Force -ErrorAction SilentlyContinue }
  $ErrorActionPreference = 'Continue'
  wsl.exe --terminate $Distro 2>&1 | Out-Null
  wsl.exe --unregister $Distro 2>&1 | Out-Null
  (wsl.exe -l -v) | Out-File -Encoding utf8 (Join-Path $Run 'wsl-after.txt')
  $same = (Get-Content (Join-Path $Run 'wsl-before.txt') -Raw) -eq (Get-Content (Join-Path $Run 'wsl-after.txt') -Raw)
  Log "teardown after a stop: distro unregistered, disk folder exists $(Test-Path $Disk), WSL LIST $(if ($same) {'IDENTICAL'} else {'DIFFERS'})"
  Remove-Item $OpenFile -Force -ErrorAction SilentlyContinue
  Remove-Item $Tmp -Recurse -Force -ErrorAction SilentlyContinue
}
function Fail($m) { Log "STOP: $m"; Say "STOP: $m (no ticket; details in $LogFile)"; Teardown-OnFail; exit 1 }

# ---- bash steps run inside the distro (fed through stdin)
$PrepSh = @'
set -u
echo northstar range throwaway > /etc/northstar-throwaway
if [ "$1" != - ]; then
  sed -i "s#http://archive.ubuntu.com/ubuntu/#$1#; s#http://security.ubuntu.com/ubuntu/#$1#" /etc/apt/sources.list.d/ubuntu.sources
  echo 'Acquire::ForceIPv4 true;' > /etc/apt/apt.conf.d/99force-ipv4; echo "apt mirror $1"; fi
id learner > /dev/null 2>&1 || useradd -m -s /bin/bash -G sudo learner
echo 'learner ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/90-northstar-learner; chmod 440 /etc/sudoers.d/90-northstar-learner
printf '%s\n' '[automount]' 'enabled=false' 'mountFsTab=false' '[interop]' 'enabled=false' 'appendWindowsPath=false' '[user]' 'default=learner' '[boot]' 'systemd=true' > /etc/wsl.conf
mkdir -p /root/.ns/out; chmod 700 /root/.ns   # out: range-up writes apt-range.txt there (S7-10: without it apt never ran)
echo "PREP OK"
'@
$CheckSh = @'
set -u; bad=0
echo "pid 1: $(ps -p 1 -o comm=)"; [ "$(ps -p 1 -o comm=)" = systemd ] || { echo "BAD: systemd is not PID 1"; bad=1; }
echo "wsl.conf:"; sed 's/^/  /' /etc/wsl.conf
echo "Windows file systems mounted (9p, drvfs, virtiofs):"; findmnt -rn -t 9p,drvfs,virtiofs -o TARGET,SOURCE,FSTYPE | sed 's/^/  /'
d=$(findmnt -rn -o TARGET,SOURCE | awk '$1 ~ "^/mnt/[a-z]$" || $2 ~ "^[A-Za-z]:"' | wc -l)
echo "drive mounts under /mnt: $d"; [ "$d" = 0 ] || bad=1
# With [interop] enabled=false a session gets no WSL_INTEROP socket, and a Windows program started by hand fails (S7-10; again
# December 31, 2026 with two distros). The range no longer writes 0 to /proc/sys/fs/binfmt_misc/WSLInterop: that entry belongs to
# the kernel ALL WSL 2 distros share, so the write switched Windows programs off in the learner's other distros too (MF-209).
echo "WSL_INTEROP: ${WSL_INTEROP:-unset}"; [ -z "${WSL_INTEROP:-}" ] || bad=1
command -v cmd.exe > /dev/null && { echo "BAD: cmd.exe on PATH"; bad=1; }
[ $bad = 0 ] && echo "CHECK OK" || echo "CHECK FAILED"
'@
$BaseSh = @'
set -u
install -m 755 -o learner -g learner /root/.ns/range/range-snapshot.sh /home/learner/range-snapshot.sh
rm -rf /home/learner/.ns-base
su - learner -c 'bash ~/range-snapshot.sh ~/.ns-base' || { echo "STOP: baseline snapshot failed"; exit 1; }
mkdir -p /root/.ns/base; mv /home/learner/.ns-base/range-snapshot-*.tar.gz /root/.ns/base/baseline.tar.gz; rm -rf /home/learner/.ns-base
[ -s /root/.ns/base/baseline.tar.gz ] && [ ! -e /home/learner/.ns-base ] && echo "BASELINE OK (moved out of the learner's home)"
'@
$SumsSh = @'
cd /root/range-run && find . -type f | LC_ALL=C sort | xargs -d '\n' sha256sum
'@
$CleanSh = @'
set -u
rm -rf /root/range-run /root/.ns/base /root/.ns/noble-base.tar.gz
left=$(find / -xdev \( -path /proc -o -path /sys -o -path /var/lib/northstar \) -prune -o \( -path '*range-run*' -o -name 'baseline.tar.gz' -o -name rogue_key \) -print 2>/dev/null | wc -l)
echo "run files left in the distro (outside the range hosts): $left"
# the peeking guards again, now with the range up and the keep-alive open
d=$(findmnt -rn -o TARGET,SOURCE | awk '$1 ~ "^/mnt/[a-z]$" || $2 ~ "^[A-Za-z]:"' | wc -l); echo "drive mounts under /mnt: $d"
i=0; echo "WSL_INTEROP: ${WSL_INTEROP:-unset}"; [ -z "${WSL_INTEROP:-}" ] || i=1
awk '/^\[/{s=$0} s=="[interop]" && $0=="enabled=false"{f=1} END{exit !f}' /etc/wsl.conf && echo "wsl.conf: interop off" || { echo "wsl.conf: interop NOT off"; i=1; }
[ ! -e /root/range-run ] && [ "$left" = 0 ] && echo "GONE INSIDE"
[ "$d" = 0 ] && [ $i = 0 ] && echo "GUARDS STILL ON"
'@
$TicketSh = @'
set -u
base64 -d > /home/learner/ticket.txt <<'NSB64'
@@B64@@
NSB64
chown learner:learner /home/learner/ticket.txt; chmod 644 /home/learner/ticket.txt
[ -s /home/learner/ticket.txt ] && echo "TICKET IN PLACE"
'@

# ---- the run
try {
  Log "range-start (B6, B8) on $env:COMPUTERNAME; course $Course; answers from $(if ($UsePack) { "pack $Pack" } else { "key source $KeySource" }); seed list $(if ($SeedFile) { $SeedFile } else { 'pack.nsk:seeds.json' })"
  foreach ($f in 'range-start.ps1', 'range-handin.ps1', 'range-up.sh', 'range-down.sh', 'range-history.py', 'range-snapshot.sh', 'pack.nsk') {
    $p = Join-Path $Here $f; if (Test-Path $p) { Log ("learner-side {0} sha256 {1}" -f $f, (Get-FileHash $p -Algorithm SHA256).Hash.Substring(0, 16).ToLower()) } }
  Log "picked (recorded in history.json once the ticket is out; not printed here)"
  # S7-15: the 3 to 5 minutes hold only with a saved base system (-Tree); without one range-up builds it from the Ubuntu mirror
  # S7-16: 5 to 11 from two builds from the mirror on one PC (329 s S7-15 run F, 649 s S7-14 run A)
  # first (649 s in S7-14's run A on a learner-like setup, one measurement).
  $mins = if ($Tree -and (Test-Path $Tree)) { 'about 3 to 5 minutes' } else { 'about 5 to 11 minutes: there is no saved base system, so it is built from the Ubuntu mirror first' }
  Say "Northstar range: building your range ($mins). Do not close this window."

  # (2) import
  $t0 = Get-Date
  $ErrorActionPreference = 'Continue'; $o = wsl.exe --import $Distro $Disk $DistroImage 2>&1; $ErrorActionPreference = 'Stop'; Log "import exit ${LASTEXITCODE}: $($o -join ' ')"
  if ($LASTEXITCODE -ne 0) { Fail 'wsl --import failed' }
  # (3) wsl.conf, then a full stop and a fresh start so the settings hold (Microsoft Learn, wsl-config; S7-9)
  $rc = Wsl-Script $PrepSh $(if ($AptMirror) { $AptMirror } else { '-' }) (Join-Path $Run 'prep.txt')
  if ($rc -ne 0 -or -not (Select-String -Path (Join-Path $Run 'prep.txt') -Pattern '^PREP OK' -Quiet)) { Fail "prep exit $rc" }
  wsl.exe --terminate $Distro | Out-Null
  $stopped = $false
  for ($i = 0; $i -lt 30; $i++) { $line = (wsl.exe -l -v) | Where-Object { $_ -match "\b$Distro\b" }; if ($line -match 'Stopped') { $stopped = $true; break }; Start-Sleep -Seconds 1 }
  Log "terminate: stopped $stopped after about $i s"
  if (-not $stopped) { Fail 'the distro did not stop after wsl --terminate' }
  $rc = Wsl-Script $CheckSh '' (Join-Path $Run 'check.txt')
  if ($rc -ne 0 -or -not (Select-String -Path (Join-Path $Run 'check.txt') -Pattern '^CHECK OK' -Quiet)) { Fail 'the wsl.conf check failed (check.txt)' }
  $du = Join-Path $Tmp 'defuser.txt'
  $null = Start-Process wsl.exe -ArgumentList "-d $Distro -e id -un" -NoNewWindow -PassThru -RedirectStandardOutput $du -RedirectStandardError "$du.err" -Wait
  $dflt = (Get-Content $du -Raw).Trim(); Log "default user after restart: $dflt"
  if ($dflt -ne 'learner') { Fail "default user is '$dflt', not learner" }
  # keep-alive: one hidden session held open for the whole run (S7-10 step 1)
  $KeepAlive = Start-Process wsl.exe -ArgumentList "-d $Distro -u root -e sleep infinity" -WindowStyle Hidden -PassThru
  Save-Text $OpenFile (ConvertTo-Json @{ run = $Run; started_utc = (Utc); keepalive_pid = $KeepAlive.Id })
  Log "keep-alive wsl.exe pid $($KeepAlive.Id)"
  # (4) the range scripts and the four course files range-up reads, in through stdin as one tar; the OS tree the same way
  $stage = Join-Path $Tmp 'stage'
  foreach ($d in 'range', 'course\_authoring\lessons\03-linux-fundamentals', 'course\_authoring\lessons\05-core-network-services', 'course\_authoring\lessons\06-network-defenses', 'course\_authoring\reviews\lab-runner') { New-Item -ItemType Directory -Force -Path (Join-Path $stage $d) | Out-Null }
  foreach ($f in 'range-up.sh', 'range-down.sh', 'range-history.py', 'range-snapshot.sh') { Copy-Item (Join-Path $Here $f) (Join-Path $stage 'range') }
  foreach ($f in '_authoring\lessons\03-linux-fundamentals\mission.md', '_authoring\lessons\05-core-network-services\05-01-dns.md', '_authoring\lessons\06-network-defenses\mission.md', '_authoring\reviews\lab-runner\solve-mission-3.sh', '_authoring\reviews\lab-runner\check-mission-3.sh') {
    $to = Join-Path $stage "course\$f"
    if (-not $UsePack) { $src = Join-Path $Here ('lab-runner\' + (Split-Path $f -Leaf)); if (-not (Test-Path $src)) { $src = Join-Path $Course $f }; if (-not (Test-Path $src)) { Fail "missing course file $f" }; Copy-Item $src $to }
    elseif ($f -like '_authoring\lessons\*') {   # B8: the three pages ship plain in range\course\ as .txt
      $src = Join-Path $Here ('course\' + $f.Substring(19) + '.txt'); if (-not (Test-Path $src)) { Fail "missing range file $src" }; Copy-Item $src $to }
    else { [IO.File]::WriteAllText($to, (Read-KeyMember ('course/' + ($f -replace '\\', '/'))), $Utf8) } }   # B8: Mission 3's lab scripts ride in the pack
  $tarIn = Join-Path $Tmp 'in.tar'
  & tar.exe -cf $tarIn -C $stage range course; if ($LASTEXITCODE -ne 0) { Fail 'tar.exe could not pack the range scripts' }
  $rc = Wsl-Exec 'tar -xf - -C /root/.ns' $tarIn (Join-Path $Tmp 'untar.txt'); Log "scripts in: exit $rc"
  if ($rc -ne 0) { Fail 'could not put the range scripts into the distro' }
  $treeArg = ''
  if (Test-Path $Tree) {
    $rc = Wsl-Exec 'dd of=/root/.ns/noble-base.tar.gz bs=1M status=none' $Tree (Join-Path $Tmp 'dd.txt')
    $null = Wsl-Exec 'sha256sum /root/.ns/noble-base.tar.gz' '' (Join-Path $Tmp 'treesum.txt')
    $in = (Get-Content (Join-Path $Tmp 'treesum.txt') -Raw).Substring(0, 64); $win = (Get-FileHash $Tree -Algorithm SHA256).Hash.ToLower()
    Log "OS tree in: exit $rc, sha256 inside $($in.Substring(0,16)), on Windows $($win.Substring(0,16)), $(if ($in -eq $win) {'EQUAL'} else {'DIFFER'})"
    if ($rc -ne 0 -or $in -ne $win) { Fail 'the OS tree did not arrive intact' }
    $treeArg = ' /root/.ns/noble-base.tar.gz'
  } else { Log "no saved OS tree at ${Tree}: range-up builds it with debootstrap (needs archive.ubuntu.com)" }
  # range-up
  $t1 = Get-Date
  $rc = Wsl-Exec "bash /root/.ns/range/range-up.sh /root/.ns/course /root/.ns/out$treeArg" '' (Join-Path $Run 'range-up.txt')
  Log ("range-up exit {0}, {1} s; last line: {2}" -f $rc, [int]((Get-Date) - $t1).TotalSeconds, (Get-Content (Join-Path $Run 'range-up.txt') -Tail 1))
  if ($rc -ne 0 -or (Select-String -Path (Join-Path $Run 'range-up.txt') -Pattern '^STOP:' -Quiet)) { Fail 'range-up failed (range-up.txt)' }
  # range-up carries on past a failed apt and a container that never answers; the launcher does not (S7-10)
  if (Select-String -Path (Join-Path $Run 'range-up.txt') -Pattern '^apt exit [1-9]', ': no answer' -Quiet) { Fail 'range-up: apt failed or a container did not answer (range-up.txt)' }
  # range-history with a fresh random seed (it changes the noise, not the answer)
  $hseed = 1 + (Get-Uniform 999999)
  $null = Wsl-Exec 'date +%F' '' (Join-Path $Tmp 'day.txt'); $day = (Get-Content (Join-Path $Tmp 'day.txt') -Raw).Trim()
  $rc = Wsl-Exec "python3 /root/.ns/range/range-history.py --seed $hseed --anchor $day" '' (Join-Path $Run 'history.txt')
  Log "range-history exit $rc (history seed $hseed, anchor $day)"
  if ($rc -ne 0) { Fail 'range-history failed' }
  # (5) baseline as learner, moved to /root (never left in the learner's home)
  $rc = Wsl-Script $BaseSh '' (Join-Path $Run 'baseline.txt')
  if ($rc -ne 0 -or -not (Select-String -Path (Join-Path $Run 'baseline.txt') -Pattern '^BASELINE OK' -Quiet)) { Fail 'baseline snapshot failed (baseline.txt)' }
  # (6, 7) the injector through stdin as root; its run files inside the distro under /root/range-run only
  $inj = Join-Path $Tmp 'inject.py'
  [IO.File]::WriteAllText($inj, ((Read-KeyMember "$($pick.scenario)/inject.py") -replace "`r`n", "`n"), $Utf8)
  $injOut = Join-Path $Run 'inject.txt'
  $rc = Wsl-Exec "python3 - --seed $($pick.seed) --baseline /root/.ns/base/baseline.tar.gz --runs /root/range-run" $inj $injOut
  Remove-Item $inj -Force
  $injLine = (Select-String -Path $injOut -Pattern '^INJECTED ' | Select-Object -First 1)
  Log "injector exit $rc; $(if ($injLine) {'INJECTED line present'} else {'no INJECTED line'})"
  if ($rc -ne 0 -or -not $injLine -or (Select-String -Path $injOut -Pattern '^STOP' -Quiet)) { Fail 'the injector failed (no ticket handed out)' }
  # copy the run files out, then prove every file arrived intact
  $kt = Join-Path $Tmp 'key.tgz'
  $rc = Wsl-Exec 'tar -C /root/range-run -czf - .' '' $kt
  if ($rc -ne 0) { Fail 'could not copy the run files out' }
  $KeyDir = Join-Path $Run 'key'; New-Item -ItemType Directory -Force -Path $KeyDir | Out-Null
  & tar.exe -xzf $kt -C $KeyDir; if ($LASTEXITCODE -ne 0) { Fail 'tar.exe could not unpack the run files' }
  Remove-Item $kt -Force
  $sums = Join-Path $Tmp 'sums.txt'; $null = Wsl-Script $SumsSh '' $sums
  $n = 0; $bad = 0
  foreach ($l in Get-Content $sums) { if ($l.Length -lt 67) { continue }; $n++; $h = $l.Substring(0, 64); $rel = $l.Substring(66) -replace '^\./', ''
    $wf = Join-Path $KeyDir ($rel -replace '/', '\'); if (-not (Test-Path $wf) -or (Get-FileHash $wf -Algorithm SHA256).Hash.ToLower() -ne $h) { $bad++ } }
  Log "run files copied out: $n files, $bad differ"
  if ($n -eq 0 -or $bad -ne 0) { Fail 'the run files did not arrive intact' }
  $rc = Wsl-Script $CleanSh '' (Join-Path $Run 'clean.txt')
  if (-not (Select-String -Path (Join-Path $Run 'clean.txt') -Pattern '^GONE INSIDE' -Quiet)) { Fail 'run files still inside the distro (clean.txt)' }
  if (-not (Select-String -Path (Join-Path $Run 'clean.txt') -Pattern '^GUARDS STILL ON' -Quiet)) { Fail 'a drive is mounted or Windows programs are back on (clean.txt)' }
  Log 'run files deleted inside the distro and checked gone; no drive mounted, Windows programs still off'
  # (8) the ticket
  $man = @(Get-ChildItem $KeyDir -Recurse -Filter manifest.json)
  if ($man.Count -ne 1) { Fail "expected one manifest.json in the run files, found $($man.Count)" }
  $m = (Read-Key $man[0].FullName) | ConvertFrom-Json
  $ticket = [string]$m.fault.ticket_text
  if (-not $ticket) { Fail 'the manifest holds no ticket text' }
  $tf = Join-Path $Run 'ticket.txt'; [IO.File]::WriteAllText($tf, $ticket.TrimEnd() + "`n", $Utf8)
  $ts = Join-Path $Tmp 'ticket.sh'; [IO.File]::WriteAllText($ts, (($TicketSh -replace "`r`n", "`n").Replace('@@B64@@', [Convert]::ToBase64String([IO.File]::ReadAllBytes($tf)))), $Utf8)
  $rc = Wsl-Script ([IO.File]::ReadAllText($ts)) '' (Join-Path $Run 'ticket-put.txt'); Remove-Item $ts -Force
  if (-not (Select-String -Path (Join-Path $Run 'ticket-put.txt') -Pattern '^TICKET IN PLACE' -Quiet)) { Fail 'could not write ticket.txt for the learner' }
  $hand = Utc
  $hist += [pscustomobject]@{ utc = $hand; scenario = $pick.scenario; seed = $pick.seed; run = $stamp }
  Save-History $HistFile $hist
  Save-Text $OpenFile (ConvertTo-Json @{ run = $Run; started_utc = $hand; handed_utc = $hand; keepalive_pid = $KeepAlive.Id })
  [IO.File]::WriteAllText((Join-Path $Run 'handed.txt'), "Range handed to the learner at (UTC): $hand`n", $Utf8)
  Log ("ticket handed out at {0}; build took {1} s" -f $hand, [int]((Get-Date) - $t0).TotalSeconds)
  Remove-Item $Tmp -Recurse -Force -ErrorAction SilentlyContinue
  Say ''
  Say 'Ticket ready.'
  Say '----------------------------------------------------------------------'
  Say $ticket.TrimEnd()
  Say '----------------------------------------------------------------------'
  Say "Range handed to you at (UTC): $hand   (write this into your report's header)"
  Say 'The ticket is also in ticket.txt in your home folder inside the range. Work as user learner (you have sudo).'
  Say 'Keep this PC on and do not run "wsl --shutdown": the range lives in the running distro.'
  Say 'When you are done: powershell -ExecutionPolicy Bypass -File range-handin.ps1 -Report <your filled report>'
  if (-not $NoTerminal) { Start-Process wsl.exe -ArgumentList "-d $Distro -u learner --cd ~" }
  exit 0
} catch {
  Log "STOP: $($_.Exception.Message)"
  Say "STOP: $($_.Exception.Message) (no ticket)"
  Teardown-OnFail
  exit 1
}

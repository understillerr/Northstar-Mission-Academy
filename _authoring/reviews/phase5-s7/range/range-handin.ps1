# Northstar range, build B6 (RANGE-DESIGN.txt section 9.1 and 9.5): range-handin, core scenarios S1 to S4.
# Built November 30, 2026 by chat S7-10. Learner side: this script knows no fault; it runs the key source's judge.
#   powershell -ExecutionPolicy Bypass -File range-handin.ps1 -Report <your filled hand-in report> 2> range-handin-err.txt
# In order: refuse a missing report or one that adds nothing to the blank template; range-snapshot as learner; write the
# report's SHA-256, the state bundle's SHA-256 and the UTC time to the run's handin.txt BEFORE anything about the answer
# shows (the lock); the judge on the bundle and the run files; then the judge's three lines, the must-find list, the debrief
# (none until B7), the self-mark sheet and last the scenario; then the teardown (R8): range-down inside, keep-alive stopped,
# wsl --unregister, the WSL list compared with the one taken before range-start. The run folder stays.
# B8 (S7-12): the judge and the debrief come from pack.nsk beside this script when it is there (a release), else from -KeySource,
# which must then be passed (Owner's runs from the course folder).
# -Marks: one value for every must-find item (1, 0.5 or 0) or a comma list, instead of asking (scripted runs).
param(
  [string]$Report = '',
  [string]$KeySource = '',
  [string]$StateDir = "$env:LOCALAPPDATA\Northstar-range",
  [string]$Marks = '',
  [switch]$KeepRange
)
$ErrorActionPreference = 'Stop'
$env:WSL_UTF8 = '1'
$Distro = 'northstar-lab'
$Marker = 'NORTHSTAR-FACILITATOR-KEY'
$Here = $PSScriptRoot
$Utf8 = New-Object System.Text.UTF8Encoding($false)
function Say($m) { Write-Output $m }
function Utc() { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
function Read-Key($path) {
  $t = [IO.File]::ReadAllText($path); $nl = $t.IndexOf("`n")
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
$Course = if ($UsePack) { Split-Path $Here -Parent } else { (Resolve-Path (Join-Path $Here '..\..\..\..')).Path }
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
$OpenFile = Join-Path $StateDir 'open-run.json'
if (-not (Test-Path $OpenFile)) { throw "no open run ($OpenFile): start one with range-start.ps1" }
$open = Get-Content $OpenFile -Raw | ConvertFrom-Json
$Run = $open.run
if (-not $open.handed_utc) { throw "the open run never handed out a ticket ($Run)" }
$HandinFile = Join-Path $Run 'handin.txt'
if (Test-Path $HandinFile) { throw "this run is already handed in ($HandinFile)" }
$LogFile = Join-Path $Run 'range-handin.txt'
function Log($m) { Add-Content -Encoding utf8 -Path $LogFile -Value "$(Utc) $m" }
$Tmp = Join-Path $env:TEMP ('northstar-handin-' + (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'))
New-Item -ItemType Directory -Force -Path $Tmp | Out-Null
function Wsl-Exec([string]$ArgLine, [string]$In = '', [string]$Out = '', [string]$User = 'root') {
  if (-not $Out) { $Out = Join-Path $Tmp 'out.txt' }
  $err = "$Out.err"
  $a = @{ FilePath = 'wsl.exe'; ArgumentList = "-d $Distro -u $User -e $ArgLine"; NoNewWindow = $true; PassThru = $true; RedirectStandardOutput = $Out; RedirectStandardError = $err }
  if (-not $In) { $In = Join-Path $Tmp 'empty.txt'; if (-not (Test-Path $In)) { [IO.File]::WriteAllText($In, '') } }   # never inherit a console stdin
  $a.RedirectStandardInput = $In
  $p = Start-Process @a; $null = $p.Handle; $p.WaitForExit()
  if ((Test-Path $err) -and (Get-Item $err).Length -gt 0) { Get-Content $err | ForEach-Object { Log "  stderr: $_" } }
  return $p.ExitCode
}
function Wsl-Script([string]$Text, [string]$ArgLine = '', [string]$Out = '') {
  # S7-10: a step goes in as a file (dd) and runs from it with an empty stdin. Fed through stdin (bash -s), a child that reads
  # stdin (systemd-run -P inside range-snapshot) ate the rest of the script. Nothing is read through /mnt/c inside the distro.
  $id = [guid]::NewGuid().ToString('N'); $f = Join-Path $Tmp "step-$id.sh"
  [IO.File]::WriteAllText($f, ("rm -f `"`$0`"`n" + ($Text -replace "`r`n", "`n")), $Utf8)
  $rc = Wsl-Exec "dd of=/tmp/ns-step-$id.sh status=none" $f (Join-Path $Tmp 'dd-step.txt')
  Remove-Item $f -Force
  if ($rc -ne 0) { return $rc }
  return (Wsl-Exec "bash /tmp/ns-step-$id.sh $ArgLine" '' $Out)

}

# (1) the report: present, and more than the blank template
if (-not $Report) { $Report = Read-Host 'Path of your filled hand-in report' }
if (-not (Test-Path -LiteralPath $Report -PathType Leaf)) { throw "no report at '$Report'" }
$Report = (Resolve-Path -LiteralPath $Report).Path
$page = Join-Path $Course '02_Capstones\07_Unscripted_Range.md'
$tpl = @()
if (Test-Path $page) {
  $inT = $false; $after = $false
  foreach ($l in Get-Content $page) {
    if ($l -match '^## Hand-in template') { $after = $true; continue }
    if ($after -and $l -match '^```') { if ($inT) { break } else { $inT = $true; continue } }
    if ($inT) { $tpl += $l.Trim() } }
}
$norm = { param($lines) @($lines | ForEach-Object { ($_ -replace '\s+', ' ').Trim() } | Where-Object { $_ }) }
$tplSet = @(& $norm $tpl)
$mine = @(& $norm (Get-Content -LiteralPath $Report))
$added = @($mine | Where-Object { $tplSet -notcontains $_ })
Log "report ${Report}: $($mine.Count) non-empty lines, $($added.Count) not in the blank template ($($tplSet.Count) template lines read from the page)"
if ($tplSet.Count -eq 0) { throw "could not read the blank template from $page" }
if ($added.Count -eq 0) { throw 'the report adds nothing to the blank template: fill it in first' }

# which scenario this run is (history.json; the launcher never printed it)
$stamp = Split-Path $Run -Leaf
$hist = @((Get-Content (Join-Path $StateDir 'history.json') -Raw | ConvertFrom-Json).runs)
$me = @($hist | Where-Object { $_.run -eq $stamp })
if ($me.Count -ne 1) { throw "history.json has no single entry for run $stamp" }
$scen = [string]$me[0].scenario
$keyRuns = @(Get-ChildItem (Join-Path $Run 'key') -Directory)
if ($keyRuns.Count -ne 1) { throw "expected one run folder under $Run\key, found $($keyRuns.Count)" }

# (2) the state bundle, taken as learner with a fresh copy of range-snapshot.sh
$t0 = Get-Date
$rc = Wsl-Exec 'dd of=/tmp/ns-handin-snap.sh status=none' (Join-Path $Here 'range-snapshot.sh') (Join-Path $Tmp 'dd.txt')
$SnapSh = @'
set -u; chmod 755 /tmp/ns-handin-snap.sh; rm -rf /tmp/ns-handin; install -d -o learner -g learner /tmp/ns-handin
su - learner -c 'bash /tmp/ns-handin-snap.sh /tmp/ns-handin' || { echo "STOP: range-snapshot failed"; exit 1; }
n=$(ls /tmp/ns-handin/ | grep -c '\.tar\.gz$'); [ "$n" = 1 ] || { echo "STOP: $n archives"; exit 1; }
echo "ARCHIVE $(cd /tmp/ns-handin && ls *.tar.gz) $(cut -c1-64 /tmp/ns-handin/*.tar.gz.sha256)"
'@
$rc = Wsl-Script $SnapSh '' (Join-Path $Run 'handin-snapshot.txt')
$al = Select-String -Path (Join-Path $Run 'handin-snapshot.txt') -Pattern '^ARCHIVE (\S+) ([0-9a-f]{64})$'
if ($rc -ne 0 -or -not $al) { throw 'range-snapshot as learner failed (handin-snapshot.txt)' }
$aname = $al.Matches[0].Groups[1].Value; $ahash = $al.Matches[0].Groups[2].Value
$bundle = Join-Path $Run $aname
$rc = Wsl-Exec "cat /tmp/ns-handin/$aname" '' $bundle
$whash = (Get-FileHash $bundle -Algorithm SHA256).Hash.ToLower()
if ($rc -ne 0 -or $whash -ne $ahash) { throw "the state bundle did not arrive intact ($whash vs $ahash)" }
Log "state bundle $aname copied out, SHA-256 equal on both sides"

# (3) THE LOCK: written before anything about the answer is shown or even computed
$JudgeFile = Join-Path $Run 'judge.txt'
if (Test-Path $JudgeFile) { throw "a judge output already exists ($JudgeFile): the lock must come first" }
$rhash = (Get-FileHash -LiteralPath $Report -Algorithm SHA256).Hash.ToLower()
Copy-Item -LiteralPath $Report (Join-Path $Run 'report-as-handed-in.txt')
$lockAt = Utc
[IO.File]::WriteAllText($HandinFile, ("LOCKED AT HAND-IN {0}: report SHA-256 {1} ({2}); state bundle {3} SHA-256 {4}`n" -f $lockAt, $rhash, $Report, $aname, $ahash), $Utf8)
Log "lock written to handin.txt at $lockAt"
Say "Report locked at hand-in, SHA-256: $rhash"
Say "State bundle: $aname, SHA-256: $ahash"
Say "Handed in at (UTC): $lockAt"

# (4) the judge, on the bundle and the run files (copied in for the judge only, deleted after)
$jt = Join-Path $Tmp 'judge-in.tgz'
& tar.exe -czf $jt -C $Run key; if ($LASTEXITCODE -ne 0) { throw 'tar.exe could not pack the run files for the judge' }
$null = Wsl-Script 'rm -rf /root/.ns/judge; mkdir -p /root/.ns/judge; chmod 700 /root/.ns/judge' ''
$rc = Wsl-Exec 'tar -xzf - -C /root/.ns/judge' $jt (Join-Path $Tmp 'jin.txt'); if ($rc -ne 0) { throw 'could not put the run files in for the judge' }
$jpy = Join-Path $Tmp 'judge.py'
[IO.File]::WriteAllText($jpy, ((Read-KeyMember "$scen/judge.py") -replace "`r`n", "`n"), $Utf8)
$jrc = Wsl-Exec "python3 - /tmp/ns-handin/$aname /root/.ns/judge/key/$($keyRuns[0].Name)" $jpy $JudgeFile
Remove-Item $jpy -Force
$null = Wsl-Script 'rm -rf /root/.ns/judge /tmp/ns-handin-snap.sh; [ ! -e /root/.ns/judge ] && echo "JUDGE FILES GONE"' '' (Join-Path $Tmp 'jgone.txt')
Log "judge exit $jrc; judge.txt written $((Get-Item $JudgeFile).LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')); $((Get-Content (Join-Path $Tmp 'jgone.txt') -Raw).Trim())"
$j = Get-Content $JudgeFile
$fault = ($j | Where-Object { $_ -match '^FAULT: ' } | Select-Object -First 1)
$decoy = ($j | Where-Object { $_ -match '^DECOY: ' } | Select-Object -First 1)
$other = ($j | Where-Object { $_ -match '^ANYTHING ELSE CHANGED: ' } | Select-Object -First 1)
if (-not ($fault -and $decoy -and $other)) { throw "the judge did not print its three lines (judge.txt, exit $jrc)" }
# the must-find list: the last run of numbered lines the judge prints
$items = @(); $cur = @()
foreach ($l in $j) { if ($l -match '^  \d+\. ') { $cur += $l } elseif ($cur.Count) { $items = $cur; $cur = @() } }
if ($cur.Count) { $items = $cur }
if ($items.Count -eq 0) { throw 'the judge printed no must-find list' }

# (5) shown in this order (9.5): the judge's three lines, the must-find list, the debrief, the self-mark sheet, last the scenario
Say ''
Say 'JUDGE'
Say "  $fault"; Say "  $decoy"; Say "  $other"
Say ''
Say 'MUST-FIND LIST (what a full report shows, with evidence)'
$items | ForEach-Object { Say $_ }
Say ''
$man = (Read-Key (Join-Path $keyRuns[0].FullName 'manifest.json')) | ConvertFrom-Json
$variant = if ($null -ne $man.fault.variant) { [int]$man.fault.variant } else { 0 }
$deb = "debriefs/{0}-v{1}.txt" -f $scen, $variant
$hasDeb = Test-KeyMember $deb
Say 'DEBRIEF'
if ($hasDeb) { (Read-KeyMember $deb) -split "`n" | ForEach-Object { Say "  $_" } } else { Say '  (no debrief written yet for this ticket: debriefs are build B7)' }
Say ''
Say 'SELF-MARK: for each item, 1 = found it with evidence in your report, 0.5 = found it without evidence, 0 = missed'
$given = @(); if ($Marks) { $given = @($Marks -split ',' | ForEach-Object { $_.Trim() }) }
$score = 0.0; $sheet = @()
for ($k = 0; $k -lt $items.Count; $k++) {
  $v = if ($given.Count -eq 1) { $given[0] } elseif ($given.Count -gt $k) { $given[$k] } else { Read-Host ("Item {0}: 1, 0.5 or 0" -f ($k + 1)) }
  while (@('1', '0.5', '0') -notcontains $v) { $v = Read-Host ("Item {0}: answer 1, 0.5 or 0" -f ($k + 1)) }
  $score += [double]::Parse($v, [Globalization.CultureInfo]::InvariantCulture); $sheet += "item $($k + 1): $v"
}
$faultGone = $fault -match '^FAULT: GONE'; $decoyOk = $decoy -match '^DECOY: INTACT'
$pen = if ($decoyOk) { 0 } else { 1 }
$final = [math]::Max(0, $score - $pen)
Say ("  your marks: {0}" -f ($sheet -join '; '))
Say ("  decoy {0}: {1}" -f $(if ($decoyOk) { 'intact' } else { 'BROKEN' }), $(if ($decoyOk) { 'no deduction' } else { 'one item off (breaking something the business needs costs marks)' }))
Say ("  part 4 (the fix): {0}" -f $(if ($faultGone) { 'the judge says the fault is gone' } else { 'scores 0: the judge says the fault is still present' }))
Say ("  SCORE: {0} of {1}" -f $final, $items.Count)
Say ''
Say ("SCENARIO: {0}, variant {1}" -f $scen.ToUpper(), $variant)
Add-Content -Encoding utf8 -Path $HandinFile -Value @(
  "JUDGE (exit $jrc): $fault", "JUDGE: $decoy", "JUDGE: $other",
  "SELF-MARK: $($sheet -join '; '); decoy deduction $pen; part 4 $(if ($faultGone) {'credited'} else {'0 (fault present)'}); SCORE $final of $($items.Count)",
  ("SCENARIO {0} variant {1}; shown to the learner at {2}" -f $scen.ToUpper(), $variant, (Utc)))
Log "verdict, must-find ($($items.Count) items), debrief $(if ($hasDeb) {'shown'} else {'none yet'}), self-mark and scenario shown"

# (6) teardown (R8)
if ($KeepRange) { Say 'Range kept (-KeepRange). The run stays open; tear it down yourself: wsl --unregister northstar-lab, then delete open-run.json.'; Remove-Item $Tmp -Recurse -Force -ErrorAction SilentlyContinue; exit 0 }
$rc = Wsl-Script ([IO.File]::ReadAllText((Join-Path $Here 'range-down.sh'))) '' (Join-Path $Run 'range-down.txt')
$inside = (Select-String -Path (Join-Path $Run 'range-down.txt') -Pattern 'TEARDOWN INSIDE: [A-Z ]+' | Select-Object -First 1)
$insideTxt = if ($inside) { $inside.Matches[0].Value } else { 'TEARDOWN INSIDE: NO LINE' }
Log "range-down exit $rc; $insideTxt"
if ($open.keepalive_pid) { Stop-Process -Id ([int]$open.keepalive_pid) -Force -ErrorAction SilentlyContinue }
$ErrorActionPreference = 'Continue'
wsl.exe --terminate $Distro 2>&1 | Out-Null
$o = wsl.exe --unregister $Distro 2>&1; Log "unregister exit $LASTEXITCODE"
(wsl.exe -l -v) | Out-File -Encoding utf8 (Join-Path $Run 'wsl-after.txt')
$same = (Get-Content (Join-Path $Run 'wsl-before.txt') -Raw) -eq (Get-Content (Join-Path $Run 'wsl-after.txt') -Raw)
$disk = Test-Path (Join-Path $StateDir 'disk')
$td = "TEARDOWN: $insideTxt; keep-alive stopped; distro unregistered; disk folder left $disk; WSL LIST $(if ($same) {'IDENTICAL'} else {'DIFFERS'}) to the one before range-start"
Add-Content -Encoding utf8 -Path $HandinFile -Value $td
Log $td; Say ''; Say $td
Remove-Item $OpenFile -Force
Remove-Item $Tmp -Recurse -Force -ErrorAction SilentlyContinue
Say ("Hand-in done in {0} s. Your run folder (report, bundle, judge, marks): {1}" -f [int]((Get-Date) - $t0).TotalSeconds, $Run)
if ($insideTxt -ne 'TEARDOWN INSIDE: CLEAN' -or -not $same -or $disk) { exit 2 }
exit 0

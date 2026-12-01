# range-evidence.ps1: the ADVISORY report checker (Phase 5 step 7, chat S7-18, December 1, 2026; RANGE-DESIGN 9.5).
# Dot-sourced by range-handin.ps1 after the self-mark. For each must-find item it looks in the LOCKED report (the run's
# report-as-handed-in.txt) for any of that item's evidence patterns and prints "evidence found: <the matching lines>" or
# "no evidence found" beside the learner's own mark. It never changes the score and never overrules the learner: it is
# keyword matching, so pasted words fool it and honest wording can slip past it. It holds no answer: the patterns come
# from the pack (evidence/sN.txt) or the key source, read by range-handin.ps1 and passed in as text.
# Pattern file: [vN] or [all] sections; "N: p1 | p2"; plain = case-insensitive substring; "re:" = .NET regex, case-
# insensitive, per line; {a.b.0} = a manifest value ("re:" escapes it); {x|hhmm} and {x|date} cut an ISO time.

function Get-EvValue($obj, [string]$path) {
  $cur = $obj
  foreach ($part in $path.Split('.')) {
    if ($null -eq $cur) { return $null }
    if ($part -match '^\d+$' -and ($cur -is [System.Collections.IList])) {
      $i = [int]$part; if ($i -ge $cur.Count) { return $null }; $cur = $cur[$i]; continue }
    $p = $cur.PSObject.Properties[$part]; if (-not $p) { return $null }; $cur = $p.Value
  }
  if ($null -eq $cur -or ($cur -is [System.Collections.IList]) -or ($cur -is [System.Management.Automation.PSCustomObject])) { return $null }
  $s = [string]$cur; if ($s.Trim() -eq '') { return $null }; return $s
}

function Resolve-EvPattern([string]$pat, $manifest) {
  # $null when a placeholder has no value (the pattern is dropped); else @{ Regex = bool; Text = string }
  $isRe = $pat.StartsWith('re:'); $body = if ($isRe) { $pat.Substring(3) } else { $pat }
  $out = New-Object System.Text.StringBuilder; $pos = 0
  foreach ($m in [regex]::Matches($body, '\{([A-Za-z0-9_.]+)(\|(hhmm|date))?\}')) {
    [void]$out.Append($body.Substring($pos, $m.Index - $pos)); $pos = $m.Index + $m.Length
    $v = Get-EvValue $manifest $m.Groups[1].Value
    if ($null -eq $v) { return $null }
    if ($m.Groups[3].Value -eq 'hhmm') { $t = [regex]::Match($v, 'T(\d\d:\d\d)'); if (-not $t.Success) { return $null }; $v = $t.Groups[1].Value }
    elseif ($m.Groups[3].Value -eq 'date') { $t = [regex]::Match($v, '^(\d{4}-\d\d-\d\d)'); if (-not $t.Success) { return $null }; $v = $t.Groups[1].Value }
    if ($isRe) { $v = [regex]::Escape($v) }
    [void]$out.Append($v)
  }
  [void]$out.Append($body.Substring($pos))
  $text = $out.ToString().Trim(); if ($text -eq '') { return $null }
  return @{ Regex = $isRe; Text = $text }
}

function Read-EvSpec([string]$specText, [int]$variant) {
  # item number -> list of raw patterns, for [all] plus [v<variant>]; throws on a malformed line
  $items = @{}; $on = $false
  foreach ($raw in ($specText -split "`n")) {
    $l = $raw.TrimEnd("`r").Trim()
    if ($l -eq '' -or $l.StartsWith('#') -or $l -eq 'NORTHSTAR-FACILITATOR-KEY') { continue }
    if ($l -match '^\[(all|v(\d+))\]$') { $on = ($Matches[1] -eq 'all') -or ([int]$Matches[2] -eq $variant); continue }
    if ($l -notmatch '^(\d+):\s*(.+)$') { throw 'malformed pattern line' }
    if (-not $on) { continue }
    $n = [int]$Matches[1]; if ($items.ContainsKey($n)) { throw "item $n listed twice for this variant" }
    $items[$n] = @($Matches[2] -split '\s\|\s' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
  }
  return $items
}

function Test-EvLine([string]$line, $p) {
  if ($p.Regex) { return [regex]::IsMatch($line, $p.Text, [Text.RegularExpressions.RegexOptions]::IgnoreCase) }
  return $line.IndexOf($p.Text, [StringComparison]::OrdinalIgnoreCase) -ge 0
}

function Invoke-EvidenceCheck {
  # Returns @{ Show = lines for the screen; Handin = lines for handin.txt; Status = 'checked' | 'skipped' }.
  # Never throws: any problem becomes a "skipped" result, so a hand-in can never fail here.
  param([string]$SpecText, [int]$Variant, $Manifest, [string]$ReportPath, [int]$ItemCount, [string[]]$Marks)
  $head = 'REPORT CHECKER (advisory only: keyword matching. It can be fooled by pasted words and can miss honest wording. It never changes your score.)'
  try {
    if (-not $SpecText) { $r = 'skipped (no evidence patterns for this ticket in this pack)'; return @{ Show = @("REPORT CHECKER: $r"); Handin = @("CHECKER: $r"); Status = 'skipped' } }
    $spec = Read-EvSpec $SpecText $Variant
    $want = @(1..$ItemCount)
    $have = @($spec.Keys | Sort-Object)
    if ($have.Count -ne $ItemCount -or (Compare-Object $want $have)) {
      $r = "skipped (the pattern file lists $($have.Count) items for this ticket, the must-find list has $ItemCount)"
      return @{ Show = @("REPORT CHECKER: $r"); Handin = @("CHECKER: $r"); Status = 'skipped' } }
    $lines = @([IO.File]::ReadAllLines($ReportPath))
    $show = @($head); $hand = @('CHECKER (advisory, keyword matching; the score above is unchanged):')
    for ($k = 1; $k -le $ItemCount; $k++) {
      $pats = @($spec[$k] | ForEach-Object { Resolve-EvPattern $_ $Manifest } | Where-Object { $null -ne $_ })
      $hits = @()
      for ($i = 0; $i -lt $lines.Count; $i++) {
        $ln = $lines[$i]; if ($ln.Trim() -eq '') { continue }
        foreach ($p in $pats) { if (Test-EvLine $ln $p) { $hits += $i; break } }
      }
      $mark = if ($Marks -and $Marks.Count -ge $k) { $Marks[$k - 1] } else { '?' }
      $found = $hits.Count -gt 0
      $differs = ($found -and $mark -eq '0') -or (-not $found -and ($mark -eq '1' -or $mark -eq '0.5'))
      $note = if ($differs) { if ($found) { ' (differs from your mark)' } else { ' (differs from your mark: worth a second look)' } } else { '' }
      if ($pats.Count -eq 0) { $show += "  item ${k}: your mark $mark -> no patterns usable for this run"; $hand += "CHECKER item ${k}: mark $mark; no patterns usable"; continue }
      if ($found) {
        $show += "  item ${k}: your mark $mark -> evidence found:$note"
        foreach ($i in ($hits | Select-Object -First 3)) { $t = $lines[$i].Trim(); if ($t.Length -gt 150) { $t = $t.Substring(0, 147) + '...' }; $show += "      line $($i + 1): $t" }
        if ($hits.Count -gt 3) { $show += "      (and $($hits.Count - 3) more lines)" }
        $hand += "CHECKER item ${k}: mark $mark; evidence found (report lines $((($hits | ForEach-Object { $_ + 1 }) -join ', ')))$note"
      } else {
        $show += "  item ${k}: your mark $mark -> no evidence found$note"
        $hand += "CHECKER item ${k}: mark $mark; no evidence found$note"
      }
    }
    return @{ Show = $show; Handin = $hand; Status = 'checked' }
  } catch {
    $r = "skipped (checker error: $($_.Exception.GetType().Name))"
    return @{ Show = @("REPORT CHECKER: $r"); Handin = @("CHECKER: $r"); Status = 'skipped' }
  }
}

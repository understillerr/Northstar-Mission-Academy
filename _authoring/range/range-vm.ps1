# Northstar range: the VirtualBox steps range-start.ps1 and range-handin.ps1 share for the optional Windows ticket (S5).
# Learner side: this file knows no fault. Both scripts dot-source it; it reads their $VBoxManage and $Vm.
# Why it exists (audit MF-208): range-start used to restore the domain snapshot straight away, so everything done on the VM
# after its last snapshot was lost. Now range-start first takes a snapshot of its own of the VM as it stands, and Vm-Return
# puts the VM back on that one, deletes it only after the return has worked, and compares the snapshot list with the start.
function Vb-Run {   # VBoxManage with the given arguments; output as strings; sets $script:VbExit
  $ErrorActionPreference = 'Continue'
  $o = @(& $VBoxManage @args 2>&1 | ForEach-Object { "$_" }); $script:VbExit = $LASTEXITCODE; return $o
}
function Vm-SnapList { (Vb-Run snapshot $Vm list --machinereadable) -join "`n" }
function Vm-Snaps {   # a list that VirtualBox could not give is an error, never "the snapshot is not there"
  for ($n = 1; $n -le 3; $n++) {
    $list = @(Vb-Run snapshot $Vm list --machinereadable)
    if ($script:VbExit -eq 0) { return $list }
    Start-Sleep -Seconds 2 }
  throw "VirtualBox could not list the snapshots of $Vm"
}
function Vm-HasSnap([string]$Name) { return [bool]@(Vm-Snaps | Where-Object { $_ -match ('^SnapshotName(-[0-9-]+)?="' + [regex]::Escape($Name) + '"$') }).Count }
function Vm-Running { foreach ($l in (Vb-Run list runningvms)) { if ($l -match ('^"' + [regex]::Escape($Vm) + '" ')) { return $true } }; return $false }
function Vm-State { foreach ($l in (Vb-Run showvminfo $Vm --machinereadable)) { if ($l -match '^VMState="(.*)"$') { return $Matches[1] } }; return 'unknown' }
function Save-Text([string]$Path, [string]$Text) {   # whole or not at all: a stop halfway never leaves half a file
  $t = "$Path.new"; [IO.File]::WriteAllText($t, $Text, (New-Object System.Text.UTF8Encoding($false)))
  if (Test-Path -LiteralPath $Path) { [IO.File]::Replace($t, $Path, [NullString]::Value) } else { [IO.File]::Move($t, $Path) }
}
function Vm-Return([string]$OpenPath, [string]$ListBefore) {
  # Puts $Vm back as it was before range-start, from open-run.json: return_snapshot (where to go back to), made_snapshot (the same
  # name when range-start took it itself, so it may be deleted), restoring (true from just before range-start changes the VM) and
  # returned (true once the way back has worked: a second call then restores nothing, so work done on the VM since is safe).
  # When the VM still stands on the range's own snapshot (VirtualBox calls it the current one), it was never changed or is back already:
  # nothing is restored then either, whatever the flags say, so a stop between two steps cannot cost work done since.
  # The range's own snapshot can be the only copy of the learner's work: it is deleted only when the VM is known to be back.
  # Returns @{ ok; back; line }.
  $o = [IO.File]::ReadAllText($OpenPath) | ConvertFrom-Json
  $to = [string]$o.return_snapshot; $made = [string]$o.made_snapshot; $rex = 0
  $no = { param($why) return @{ ok = $false; back = $false; line = "TEARDOWN: $Vm NOT put back: $why" } }
  if (-not $to) { return (& $no 'open-run.json names no snapshot') }
  try { $there = Vm-HasSnap $to; $on = $made -and (@(Vm-Snaps) -contains ('CurrentSnapshotName="' + $made + '"')) } catch { return (& $no $_.Exception.Message) }
  $how = "restored to $to"; $own = $false
  if ($o.returned) { $how = 'was already put back' }
  elseif ($on) { $own = $true; $how = "needed no restore (it still stands on the range's own snapshot)" }
  elseif (-not $there -and $made -and -not $o.restoring) { $how = "was never changed (range-start stopped before its snapshot $made was there)" }
  elseif (-not $there) { return (& $no "the snapshot $to is gone") }
  else {
    if (Vm-Running) { $null = Vb-Run controlvm $Vm poweroff; Start-Sleep -Seconds 5 }
    $null = Vb-Run snapshot $Vm restore $to; $rex = $script:VbExit
    if ($rex -ne 0) { return (& $no "VirtualBox could not restore $to (exit $rex)") }
    $o | Add-Member -NotePropertyName returned -NotePropertyValue $true -Force; Save-Text $OpenPath (ConvertTo-Json $o)
  }
  $del = ''
  if ($made -and $there) {
    $null = Vb-Run snapshot $Vm delete $made
    $del = if ($script:VbExit -eq 0) { "; the range's own snapshot deleted" } else { "; the range's own snapshot $made could NOT be deleted (delete it in VirtualBox)" }
  }
  $same = (Vm-SnapList) -eq $ListBefore
  $run = (Vm-Running) -and -not $own   # a VM the range never changed may be running for the learner
  $line = "TEARDOWN: $Vm $how (exit $rex)$del; snapshot list $(if ($same) {'EQUAL'} else {'DIFFERS'}) to the one before range-start; $Vm running $(if ($run) {'YES'} else {'no'})"
  return @{ ok = ($same -and -not $run); back = $true; line = $line }
}

NORTHSTAR SELF-SERVE RANGE (range\ in a release; Phase 5 step 7, build B8, November 30, 2026; updated December 31, 2026)

STATUS: NOT PROVEN. Tested by scripted runs only; the one human run (the author, December 1, 2026) stopped at the start of the ticket.

THE GUIDE: the learner page Capstones\07_Unscripted_Range.md (in the app: Portfolio, Capstones). It has the rules, what
you need, the self-mark, the optional Windows ticket, the limits and the hand-in template. Read it before range-start.
This README is a short summary of the folder.

WHAT IS HERE
- range-start.ps1    builds a throwaway WSL distro (northstar-lab), picks a ticket at random and hands it to you.
- range-handin.ps1   locks your report (SHA-256 and time), then shows the verdict, the must-find list, a debrief, the
                     self-mark sheet and an advisory report checker, and removes the distro. If it breaks off after the
                     lock, run it again: it goes on from the locked copy.
- report-template.md the blank report from the guide. Copy it and fill in the copy.
- range-up.sh, range-down.sh, range-history.py, range-snapshot.sh   run inside the distro; the launcher feeds them in.
- range-vm.ps1, range-ad-baseline.ps1, range-ad-snapshot.ps1   for the optional Windows domain ticket: range-start feeds the last two
                     into the VirtualBox VM NSLAB-DC01. Offered only with -Windows -PwFile <file holding DC01's Administrator
                     password>, when VirtualBox has NSLAB-DC01 with the snapshot g10-domain-ready-2026-11-15 (other
                     names: -VmName, -Snapshot) and Python for Windows runs. Shut the VM down first. range-start takes
                     a snapshot of it as you left it before it restores anything, and range-handin returns to that one. DC01 shuts itself down about an hour after it starts: start it again (no
                     snapshot restore) and your work is kept; range-handin starts it again if it is off.
- course\            three course pages range-up reads (their text is also in the lessons).
- pack.nsk           the answers: every scenario's fault injector and judge, the seed list, the debriefs, and two Mission 3
                     lab scripts. It is ENCODED, NOT ENCRYPTED: the launcher holds the key, so anyone who reads
                     range-start.ps1 can decode it. It only keeps the answers out of grep, file previews and the app's
                     search. Self-serve is practice on the honor system, not an exam: do not open the pack.

HOW TO RUN (Windows 11 with WSL2, the Ubuntu 24.04 WSL image ubuntu-24.04.5-wsl-amd64.wsl from releases.ubuntu.com/noble/,
and network to archive.ubuntu.com; the first build takes about 5 to 11 minutes, because it builds the base system from the mirror)
  powershell -ExecutionPolicy Bypass -File range-start.ps1 -DistroImage <Ubuntu 24.04 .wsl image> 2> range-start-err.txt
  ... work the ticket inside the range as user learner, fill in the hand-in report ...
  powershell -ExecutionPolicy Bypass -File range-handin.ps1 -Report <your filled report> 2> range-handin-err.txt
To give up an open run without handing in, or to close one whose hand-in broke off (nothing about the answer is shown; the run can never be handed in):
  powershell -ExecutionPolicy Bypass -File range-handin.ps1 -Abandon 2> range-handin-err.txt
Keep the PC on and never run "wsl --shutdown" while a run is open: the range lives in the running distro.
Your runs (ticket, report lock, verdict, marks) stay in %LOCALAPPDATA%\Northstar-range\runs, outside the course.

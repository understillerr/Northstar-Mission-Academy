# The Northstar range: one ticket, no checker

Prerequisites: every Mission, and every lesson that is not marked optional. The range comes after Module 28, like the capstones, and it assumes every Mission.

Not there yet? Stop here and come back after Module 28. The core tickets lean on Missions 3 to 6 (Linux services, DNS, the firewall, central logs); without them a ticket gives you nothing to start from.

Everything here is something an earlier Mission taught you. Nothing tells you which one.

You run the range yourself, with no facilitator. One command builds a running copy of Northstar's network, puts one problem into it, picks your ticket at random and hands it to you: one or two sentences and nothing else. There is no checker you can run while you work, no hint, and no score in the app; the app shows this page and nothing else about the range. You investigate, fix, prove the fix and write a report from the hand-in template at the end of this page. A second command locks your report, takes the range's state, and only then shows you how you did and asks you to mark yourself.

## The two commands

The range is only in the release ZIP. A clone of the repository and the online edition hold this page, but not the `range` folder. Get it like this:

1. Open the [Releases page](https://github.com/understillerr/Northstar-Mission-Academy/releases) and download the ZIP of the newest release.
2. Check the file: `Get-FileHash` in PowerShell must print the SHA-256 that stands beside the ZIP in the release notes.
3. Unpack it into a folder of its own, for example under `Documents`. The `range` folder lies beside `Capstones`.

**Release 12 or older:** the hand-in of Releases 5 to 12 refuses every report, because it looks for this page in a folder with an old name. Take a newer release. If there is none yet, make a folder `02_Capstones` in the unpacked release and copy `Capstones\07_Unscripted_Range.md` into it before you hand in.

The `range` folder holds the two launcher scripts, the scripts the range runs inside, a blank report (`report-template.md`) and `pack.nsk`, the answers. The full course folder has the scripts under `_authoring\range` but not the answers.

You need Windows with WSL2 (the range was built and tested on Windows 11), network to the Ubuntu mirror (`archive.ubuntu.com`) while the range builds, and the Ubuntu 24.04 WSL image `ubuntu-24.04.5-wsl-amd64.wsl` from `releases.ubuntu.com/noble/`. Open PowerShell in the release's `range` folder.

```
# Start a run: build the range, pick a ticket at random, print it and open a terminal in the range
powershell -ExecutionPolicy Bypass -File range-start.ps1 -DistroImage C:\path\to\ubuntu-24.04.5-wsl-amd64.wsl 2> range-start-err.txt
```

```
# Hand in: lock your report, take the range's state, then show the verdict, the must-find list, the debrief and the self-mark sheet
powershell -ExecutionPolicy Bypass -File range-handin.ps1 -Report C:\path\to\your-report.md 2> range-handin-err.txt
```

- Type both lines as shown. Where PowerShell's execution policy blocks scripts (Restricted, as on the PC the range was built on, where no policy is set), a script started with `-File` alone does not run at all. `-ExecutionPolicy Bypass` lets this one command run without changing your policy, and `2>` puts any error into a file you can read when a command stops.
- `range-start.ps1` says it takes about 3 to 5 minutes; that is with a saved copy of the base system. Your PC has none, so it builds one from the mirror first: in the two test runs that took about 5 and 11 minutes in all. It builds a throwaway WSL distro named `northstar-lab`, prints the ticket and the time it handed the range to you in UTC (write that into your report's header), and opens a terminal in the range as user `learner`. The ticket is also in `ticket.txt` in that account's home folder. Work as `learner`, not as root, and use sudo where you need it.
- Keep the PC on and do not run `wsl --shutdown` while a run is open: the range lives in the running distro, and the launcher holds it up with a hidden session until you hand in.
- `range-handin.ps1` refuses a report that is missing or still the blank template. After a core ticket it removes the distro and checks that WSL's list of distros is back to what it was before `range-start`.
- If the hand-in breaks off after it has locked your report (you closed the window, the PC restarted, a step failed), run the same command again. It goes on from the locked copy: it takes no new report, keeps the marks you already gave and repeats only what was not finished. The screen says why it stopped.
- To stop a run without handing in (the ticket is beyond you for now, or you started by mistake), give up the run instead. It takes the range down as hand-in does (for the Windows ticket, DC01 goes back to where it was), shows nothing about the answer and marks the run abandoned, so it can never be handed in. It also closes a run whose hand-in broke off and that you don't want to finish; the locked report stays in the run folder, marked as not finished. Your next run still gets a different problem, as after any run.

```
# Give up the open run: tear the range down, show nothing about the answer
powershell -ExecutionPolicy Bypass -File range-handin.ps1 -Abandon 2> range-handin-err.txt
```

- Each run keeps a folder under `%LOCALAPPDATA%\Northstar-range\runs`, outside the course: the ticket, the hand-over time, a copy of your report as handed in, the lock, the state bundle, the verdict and your marks. That folder stays after hand-in, for your portfolio.

## Rules

1. Work only on the range's hosts (for the Windows ticket, on DC01).
2. Some things in the range look wrong and are normal, documented and needed by the business. Find out before you change anything. Breaking something the business needs costs marks.
3. A finding counts only with its evidence attached: the log line, the command and its output, the file. A right answer with no evidence is a lucky guess and gets half.
4. Two runs can get different versions of the same problem, and the launcher never gives you the scenario of your last run twice in a row. Your write-up is your own.
5. Every time in your report is UTC.
6. One run at a time. `range-start` refuses while a run is open or a distro named `northstar-lab` exists: hand the open run in first. Do not take the range down, rebuild it or roll it back while you work; hand-in takes the state as you left it.
7. You do not get the range's own acceptance test while you work a ticket. Proving that nothing broke is part of your job (hand-in part 5).
8. Write the whole report before you hand in. Hand-in records your report's SHA-256 and the UTC time, and keeps a copy, before it shows anything about the answer. That lock lets you show later that your report came first.
9. Honor system. The answers ship with the release and nothing on your PC can hide them from you: do not open `pack.nsk`, `history.json` or a run folder's `key` folder, and do not read the range's design notes in the full course folder.

## Where to start

The ticket tells you what someone noticed, not what is wrong. Start the same way every time. This is a general first look that fits any ticket, not a hint about yours.

1. Read the ticket as claims. Write down each host or service it names, each time it gives ("since last week") and each claim ("it used to work"). Every one is something to check, not something to believe.
2. Get onto the host it names. The table under The network says whether it is a container or a namespace, and that section shows the command for each.
3. Take a first look and write down what you see: what runs there (services, timers, cron), what it has logged since the time the ticket gives (its journal, and the central logs on `logs`), what changed since then (files, and the config repo's history on `adm`), and what it listens on and talks to.
4. Compare odd against normal. When something looks wrong, find what it should be (the config repo, the change register, another host) before you decide it is the fault: rule 2.
5. Before you change anything, note the evidence and the UTC time (`date -u`). The report needs both.

## After hand-in: the self-mark

`range-handin.ps1` shows, in this order: the judge's three lines (the fault gone or still present, the decoy intact or broken, anything else changed), the must-find list for your ticket, a short debrief, the self-mark sheet, the report checker, and last the name of the scenario and its version.

- Mark each must-find item against your own report: 1 if you found it and your report shows the evidence, 0.5 if you found it without evidence, 0 if you missed it. The script asks item by item.
- After your marks, the report checker looks in your locked report for evidence of each must-find item and prints, item by item, "evidence found" with up to three matching lines, or "no evidence found", and says when that differs from your mark. It is keyword matching: pasted words fool it and honest wording can slip past it. It never changes your score and never overrules your mark; a "differs" line is a reason to reread that part of your report. Its lines go into `handin.txt` too.
- The verdict can be wrong. It was tried with only one repair for each ticket, so it can call a different repair that works "fault still present". Keep your proof from part 5 and compare it with the debrief before you believe the verdict.
- The judge's lines are not yours to mark. A broken decoy takes one item off your score.
- With the fault still present, the sheet says part 4 (the fix) scores 0. Your score counts the must-find items only, so a fix that did not hold shows beside the score, not in it.
- The score, the marks and the judge's lines go into the run's `handin.txt` beside the lock. It is your own mark: the app shows nothing.

## The network

The hosts and addresses are the ones from Missions 3 to 6, plus one host for central logs.

| Host | Address | What it is |
| --- | --- | --- |
| `ws` | DHCP, 10.20.30.100 to 10.20.30.199 | a researcher's workstation |
| `adm` | 10.20.30.5 | the IT admin workstation; it holds the config repo `/srv/northstar-config` |
| `ns1` | 10.20.30.65 | DNS for `lab.test` |
| `portal` | 10.20.40.10 | the research portal |
| `db` | 10.20.40.50 | the database |
| `logs` | 10.20.40.30 | central logs: every host Northstar manages sends its syslog here |
| `guest` | 10.20.50.20 | a visitor's laptop on the guest Wi-Fi |
| `instr` | 10.20.60.15 | the lab instrument's web panel |
| `inet` | 198.51.100.25 | stands in for the internet |
| `rtr` | .1 on each network | the router: routing, DHCP for staff, the firewall |

`rtr`, `adm`, `ns1`, `portal`, `db` and `logs` are containers, each with its own accounts, files, services and logs. `ws`, `guest`, `instr` and `inet` are network namespaces, as in Missions 4 to 6. The range's own scripts reach them like this:

```
# Run one command on a namespace host (here ws) with that host's network
sudo ip netns exec ws ip address
# Run one command inside a container (here portal) and print its output here
sudo systemd-run -M portal --wait -q -P hostname
```

The network has a past. The config repo on `adm` holds about ten weeks of commits and a change register, and `logs` holds about three weeks of earlier log lines. That history is written by a script and is invented lab data: each archive file's first line says so, and it is thinner than a real network's (the same daily shape every weekday).

Inside the range the Windows drives are not mounted and Windows programs do not run. That stops accidents, not you: see Limits.

## The optional Windows ticket

One problem runs on the course's Active Directory lab instead of the WSL network. It is not connected to the WSL network: it shares the story, not the cable. Without that lab, skip it; the core range stands alone.

- It needs VirtualBox with the lab's domain controller `NSLAB-DC01` with Guest Additions installed (domain `ad.lab.test`, 192.168.56.10 on the host-only network) with a snapshot of the finished domain, Python for Windows (the hand-in judges this ticket on Windows), about 4 GB of memory while DC01 runs, about 5 GB of free space on the disk that holds the VM, and a password file: a text file you write yourself holding the password of DC01's built-in Administrator on one line. The scripts hand that file to VirtualBox and never print it.
- Start the run with two more options. The Windows ticket then joins the random pick beside the core problems. If anything it needs is missing, `range-start` refuses and says which.
- The snapshot must hold what Mission 11 has after task 11: the domain, OU Lab, and the accounts `jlee`, `kpatel` and `svc-web`. It must also hold VirtualBox's Guest Additions, because the scripts work inside the VM through them. To add them later: shut Windows down and take a snapshot of the VM as it is now, so nothing gets lost. Then restore the domain snapshot, start the VM, choose **Devices > Insert Guest Additions CD Image**, run the installer from the CD drive, shut Windows down and take a new snapshot. The scripts look for the names of the lab they were built on, a VM `NSLAB-DC01` with a snapshot `g10-domain-ready-2026-11-15`. Yours are probably different: add `-VmName` and `-Snapshot` with your own names.
- Shut DC01 down first. Before it changes anything, `range-start` takes a snapshot of DC01 as you left it, so work done after your last snapshot is kept. If that snapshot fails, it stops and restores nothing.

```
# Start a run that may pick the Windows ticket (keep -DistroImage: the pick may still be a core problem)
powershell -ExecutionPolicy Bypass -File range-start.ps1 -Windows -VmName NSLAB-DC01 -Snapshot domain-ready -PwFile C:\path\to\dc01-admin.pw -DistroImage C:\path\to\ubuntu-24.04.5-wsl-amd64.wsl 2> range-start-err.txt
```

- If the pick is the Windows ticket, preparing takes about 6 minutes: DC01 goes to the snapshot of the finished domain, starts in its own window, gets the range's audit baseline, then the problem. Sign in there as `NSLAB\Administrator`. The ticket names DC01, so for this one you know which problem you got.
- DC01 is an expired evaluation: it shuts itself down about an hour after it starts. The launcher prints the minutes left. If DC01 shuts down before you are done, start it again in VirtualBox (Start, not a snapshot restore): your work is kept and the hour starts again. Hand-in starts it again itself if it is off.
- At the end of hand-in DC01 is powered off and put back exactly as it was before `range-start`: your changes from the ticket are gone, your own work from before is there, and the range's own snapshot is deleted. The AD snapshot in your run folder keeps the record.
- The audit baseline is a lab setting the range adds; Modules 7 and 11 did not configure it. It turns on Directory Service Changes auditing, adds audit entries on OU Lab, adds some groups and an account (each documented in its description and info fields), resets the passwords of Jordan Lee (`jlee`), kpatel and the new account, and makes a few minutes of normal Kerberos ticket traffic. Those events are in the Security log before you start, and they are the range's own.
- The domain's normal history is minutes, not weeks. DC01's log cannot be backdated: it still holds the lab's November 15 events, then a gap.
- The normal ticket traffic is made on DC01 itself, so its events show the client address `::1`. There is no workstation in this story.

## The state bundle

The state bundle shows the range as you left it. It judges nothing: it cannot tell you whether you fixed anything. Hand-in takes it for you and records its SHA-256 in the lock.

- Core range: `range-snapshot.sh`, run as `learner`. It collects listed state from every host: rulesets, the DNS zone, DHCP leases, unit files, owners and modes of listed paths, every `authorized_keys` file, listening sockets, the config repo's log, and recent logs. A copy sits in your home folder in the range; running it yourself (`bash range-snapshot.sh`) is optional and changes nothing.
- Windows ticket: `range-ad-snapshot.ps1`, run on DC01 as the built-in Administrator. It prints the audit policy and every object in OU Lab with its owner, permissions and audit entries, and refuses without an elevated session, so that an unreadable audit list can't pass for "no auditing". `range-start` takes one at hand-over and hand-in takes another; both stay in your run folder.

## Limits, said plainly

- The answers ship with the release. `pack.nsk` is encoded, not encrypted: the key is in plain sight in `range-start.ps1`, so anyone can decode it. It keeps the answers out of search, file previews and the app, nothing more. Your run folder and `history.json` also name the problem you got. Inside the range you have root, and root can mount the Windows drives again. Self-serve is honest practice, not an exam. The lock proves only that an honest learner wrote first.
- The full course folder also holds the range's design notes, and they name every problem.
- Not proven yet: the launcher, the hand-in and every problem are tested by scripted runs only. The Windows ticket's way back to your own work (December 31, 2026) was tried on an empty test VM, not yet on a domain controller. The one human run so far (the course's author, December 1, 2026, before finishing the prerequisites) stopped at the start of the ticket, so how long a ticket takes, and whether the tickets, must-find lists and debriefs read fairly, has not been measured.
- The Windows ticket needs VirtualBox, DC01 with a snapshot of the finished domain, Python for Windows, your password file, about 4 GB of memory and about 5 GB of disk space.
- Each problem comes in a few versions. Play often and you will meet one again.
- In the build runs the core range used about 160 MB of memory above an idle WSL distro.

## Hand-in template

Copy this block into a file of your own (for example a folder you make in `My_Work`) and fill it in. In a release the same block is the file `report-template.md` in the `range` folder: copy that file, don't fill in the original. Keep this page's copy blank. Hand in the report with the last three header lines empty: `range-handin.ps1` prints those three values after it has locked the report. Note them beside the report, not in it, because changing the file afterward changes its SHA-256 (the run folder keeps the copy you handed in).

```
# Northstar range hand-in

Name:
Ticket, word for word:
Range handed to me at (UTC):
Handed in at (UTC):
State bundle (printed at hand-in), SHA-256:
Report locked at hand-in, SHA-256:

## 1. What is wrong
Two sentences a manager can read.

## 2. Timeline (UTC)
| Time (UTC) | What happened | Evidence: the log line or command output, and where it came from |
| --- | --- | --- |

## 3. Root cause
What caused it, and how it got there if the evidence shows it.

## 4. The fix
The commands, in order, each with the host it ran on.

## 5. Proof
That the fix holds, and that nothing the business needs broke: what you tested and its output.

## 6. What I checked and ruled out
Each thing that looked wrong and turned out normal, with the evidence that it is.

## 7. What I did not check
What you left alone, and why.
```

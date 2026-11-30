# The Northstar range: one ticket, no checker

Prerequisites: the whole course. The range comes after Module 28, like the capstones, and it assumes every Mission.

Everything here is something an earlier Mission taught you. Nothing tells you which one.

You get three things: a ticket of one or two sentences, a running copy of Northstar's network with a problem in it, and the hand-in template at the end of this page. There is no checker you can run, no hint, and no score in the app; the app shows this page and nothing else about the range. You investigate, fix, prove the fix, and hand in a report and a state bundle. A facilitator marks both against an answer you never see.

## Who runs what

The range needs a facilitator: someone who sets it up, puts one problem into it, hands you the ticket, and marks what you hand in. The facilitator keeps the injectors, the tickets and the marking key outside the course folder.

- The range scripts are in the full course folder under `_authoring\reviews\phase5-s7\range`. A release folder does not contain them, so a learner working from a release gets the range from the facilitator.
- The core range runs in one throwaway WSL2 Ubuntu distro made only for it. The facilitator builds the network, adds its history and the problem, makes you a normal account with sudo, and hands it over. Work as that account, not as root, and use sudo where you need it.
- When you have handed in, the facilitator takes the range down and removes the distro.

## Rules

1. Work only on the range's hosts.
2. Some things in the range look wrong and are normal, documented and needed by the business. Find out before you change anything. Breaking something the business needs costs marks.
3. A finding counts only with its evidence attached: the log line, the command and its output, the file. A right answer with no evidence is a lucky guess and gets half.
4. Two learners can get different versions of the same ticket. Your write-up is your own.
5. Every time in your report is UTC.
6. Do not take the range down, rebuild it or roll it back. Your state bundle has to show the range as you left it.
7. You do not get the range's own acceptance test while you work a ticket. Proving that nothing broke is part of your job (hand-in part 5).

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

## The optional Windows domain problem

One problem runs on the course's Active Directory lab instead of the WSL network. You need VirtualBox and the lab's domain controller DC01 (domain `ad.lab.test`, 192.168.56.10 on the host-only network), and about 4 GB of memory while DC01 runs. It is not connected to the WSL network: it shares the story, not the cable. Without that lab, skip it; the core range stands alone.

- Before handing over, the facilitator restores DC01 to its clean snapshot and runs the range's audit baseline. That baseline is a lab setting the range adds; Modules 7 and 11 did not configure it. It turns on Directory Service Changes auditing, adds audit entries on OU Lab, adds some groups and an account (each documented in its description and info fields), resets the passwords of jlee, kpatel and the new account, and makes a few minutes of normal Kerberos ticket traffic. Those events are in the Security log before you start, and they are the range's own.
- The domain's normal history is minutes, not weeks. DC01's log cannot be backdated: it still holds the lab's November 15 events, then a gap.
- The normal ticket traffic is made on DC01 itself, so its events show the client address `::1`. There is no workstation in this story.
- The facilitator gives you a way to sign in to DC01 that can read the Security log and change AD, and keeps that sign-in afterwards.

## The state bundle

The state bundle shows the range as you left it. It judges nothing: it cannot tell you whether you fixed anything.

- `range-snapshot.sh`: the facilitator puts it in your home folder. Run it as your own account, not as root, with `bash range-snapshot.sh`, after your proof and as your last step. It writes `range-snapshot-<UTC time>.tar.gz` to your home folder (or to a folder you name after the script), with a `SHA256SUMS` file inside and the archive's own SHA-256 in a `.sha256` file beside it. It collects listed state from every host: rulesets, the DNS zone, DHCP leases, unit files, owners and modes of listed paths, every `authorized_keys` file, listening sockets, the config repo's log, and recent logs.
- For the Windows domain problem, also `range-ad-snapshot.ps1`: it runs on DC01 as the built-in Administrator and prints the audit policy and every object in OU Lab with its owner, permissions and audit entries. It refuses without an elevated session, so that an unreadable audit list can't pass for "no auditing". The facilitator takes a copy at handover and another when you hand in; your hand-in names both and their SHA-256.

## Limits, said plainly

- On your own machine you have root, so nothing put into the range can be hidden from you: you could compare it with the clean scripts. Done alone, the range is honest practice, not an exam. It is an assessment only when a facilitator sets the problem and keeps the answer.
- The full course folder also holds the range's design notes, and they name the problems. A learner who has the full folder can find the answers there. For an assessed run, the learner gets only the range from the facilitator, not the full course folder.
- How long one ticket takes a learner has not been measured: no learner has worked one yet.
- In the build runs the core range used about 160 MB of memory above an idle WSL distro.

## Hand-in template

Copy this block into a file of your own (for example a folder you make in `06_My_Work`) and fill it in. Keep this page's copy blank.

```
# Northstar range hand-in

Name:
Ticket, word for word:
Range handed to me at (UTC):
Handed in at (UTC):
State bundle: range-snapshot-<time>.tar.gz, SHA-256:
Windows domain problem only: AD snapshot at handover, SHA-256:      at hand-in, SHA-256:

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

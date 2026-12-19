# Lesson C.17: Microsoft 365 mailbox takeover from the logs

Elective C: Attack and defense pairs · about 85 minutes · status: published · facts checked 2026-12-12

## Why this matters

Lesson C.8 replayed a stolen session against a lab identity provider and stopped there: the attacker was in, and the lesson was about the session. In a Microsoft 365 tenant, getting in is only the start. Microsoft's guide to responding to a compromised email account lists what usually follows: inbox rules that forward mail to unknown addresses, rules that move messages into the Notes, Junk Email or RSS Subscriptions folders, mail sent that the user never wrote, and recently added external forwarding. MITRE ATT&CK names the same moves: hiding rules (T1564.008), forwarding rules (T1114.003), and stealing an application access token through a consent the user grants (T1528). ATT&CK's page on forwarding rules adds the part that makes them dangerous: they can keep giving the attacker the victim's mail after the password has been reset.

Each of those steps lands in a different log. The sign-in is in the Microsoft Entra sign-in log, the consent in the Entra audit log, the rules and the mail reading in the Microsoft 365 unified audit log, and the forwarded mail in mail flow. A defender who reads one of them sees one piece. This lesson works a whole takeover, from the phishing proxy to the consent, across all four, writes a detection for each step, closes every door in the order Microsoft's guide gives, and tests what the controls do and do not stop.

Nothing here needs a Microsoft tenant, an account or a trial. The tenant is a short Python model, `m365sim.py`, that writes made-up records shaped like Microsoft's published log schemas, with the field names from Microsoft Learn's table and schema references. It is a teaching model, not Microsoft 365: it shows where each step is recorded and what each control changes, and the lesson says where the real service may differ.

## Before you start

This lesson builds on these:

- Entra ID, hybrid identity, and the sign-in and audit logs you read in [Entra ID and hybrid identity](../11_Enterprise_directories/11-06_entra-id.md) (Lesson 11.6): `ResultType`, `IsInteractive`, `ConditionalAccessStatus`, and an audit record that changed a Conditional Access policy.
- The adversary-in-the-middle proxy that relays a password and an MFA answer, the session ID used from two addresses, revocation, and why a passkey refuses a lookalike site, from [Session replay past MFA](C-08_session-replay-past-mfa.md) (Lesson C.8) (Lesson C.8).
- Inbox rules, forwarding, delegated apps and illicit consent grants, from [Mailbox and collaboration risks](../25_Data_email_and_endpoint_security/25-04_mailbox-risks.md) (Lesson 25.4) (Lesson 25.4).
- Correlating events from several sources on a shared key, such as a user or a session ID, from [Searching and correlating events](../15_Detection_engineering/15-01_event-search.md) (Lesson 15.1) (Lesson 15.1).

Everything runs as your ordinary user in WSL (Python 3, standard library only), in `~/mClab/m365`. No VM, no network, nothing to install. Run the blocks in order: each one uses the files the one before it left.

## What you'll be able to do

- Name the log that records each step of a Microsoft 365 mailbox takeover (sign-in, session replay, inbox rules, mail reading, app consent, forwarding) and the fields that tie them together.
- Read a takeover from four logs as one timeline, and tell the attacker's records from the user's own on the same account.
- Write detections for a replayed session, hiding and forwarding rules, risky consent, and mail read from a new address, and check that an ordinary week raises none of them.
- Close every door in order (password, sessions, rules, consent grants), set the two tenant controls, and show which steps of a second attack they stop and which they only make visible.

## Following a mailbox takeover through the sign-in, audit and mailbox logs

### The problem

On December 8, 2026 at 10:41 UTC, jlee in Northstar's finance team signs in to what looks like the Microsoft sign-in page, from a link in a message about a shared invoice. Her authenticator app asks her to approve, and she does. Nothing seems wrong. Two days later a supplier phones: the payment they were promised never arrived, and the new bank details "you sent last week" were not theirs. jlee never sent bank details, and the supplier's earlier emails about the payment are nowhere in her inbox. The security lead wants the whole story, from the logs, before anyone touches the account.

### Four logs, one account

**The Microsoft Entra sign-in log.** Every sign-in, with the `SigninLogs` columns you met in Lesson 11.6: who, from which address and country, which app, `ResultType` (0 for success, an error code otherwise), and `IsInteractive`. Microsoft's table reference says an interactive sign-in is one where the user provides a factor, and a non-interactive one is where a client signs in on the user's behalf with a token or code the user already has. That is exactly what a replayed session looks like. The column that ties a replay to its theft is `SessionId`: the same session from two addresses is Lesson C.8's signal, in Microsoft's field name.

**The Microsoft Entra audit log.** Changes to the directory: users, groups, roles, policies and applications. Microsoft's audit activity reference lists "Consent to application" and "Add delegated permission grant" under application management. A user who approves an app's request for access to their mailbox appears here, with the app's name and the permissions it got.

**The unified audit log.** The **unified audit log** holds the Microsoft 365 services' own audit records, searched in Microsoft Purview or read through the Office 365 Management Activity API. Every record shares a common schema: `CreationTime` in UTC, `RecordType`, `Workload` (the service), `Operation`, `UserId`, `ClientIP` and `ResultStatus`. Two record types matter here:

- `RecordType` 1, Exchange admin, records cmdlets run against Exchange. The schema says that for Exchange admin activity, `Operation` is the name of the cmdlet that was run, and `Parameters` holds the name and value of every parameter used with it. An inbox rule made in Outlook on the web is a `New-InboxRule` record, and its parameters show exactly what the rule does. Purview's activity list adds `Set-InboxRule` for a changed rule, and `UpdateInboxRules` for a rule made or changed from the Outlook client.
- `RecordType` 50 holds `MailItemsAccessed`, the mailbox auditing action that records mail being read. Microsoft's investigation guide says it is part of Audit (Standard) and on by default for users with an Office 365 or Microsoft 365 E3 or E5 licence. It covers both protocols that sync whole folders and protocols that open single messages, which Microsoft calls bind. Binds within a two-minute interval are combined into one record with an `OperationCount`, and every record carries the `ClientIPAddress` and `SessionId` the reading came from.

Microsoft's audit activity page says mailbox audit records are kept for 180 days by default, and that Exchange admin logging leaves out cmdlets that only read, such as `Get-` and `Search-` cmdlets. So an attacker who lists the rules learns what's there without leaving a record of it; only the change is logged.

**Mail flow.** What happened to each message: delivered, forwarded, bounced. Microsoft's page on external forwarding gives the bounce text a blocked forward produces: "5.7.520 Access denied, Your organization does not allow external forwarding." The model writes one line per forwarded message into `mailflow.log`; it is the one file here that isn't shaped like a Microsoft schema.

**The rules an attacker leaves.** An **email hiding rule** is an inbox rule an attacker makes to keep the user from seeing certain mail, ATT&CK's T1564.008: it moves messages to a folder nobody opens, marks them read, or deletes them, usually filtered on keywords. Here the keywords are about money, so the supplier's questions never reach jlee while the attacker answers them. `New-InboxRule`'s documentation gives the parameters such a rule uses: `-SubjectOrBodyContainsWords`, `-MoveToFolder`, `-MarkAsRead`, `-DeleteMessage` and `-StopProcessingRules`, which stops any later rule from acting on the message. A forwarding rule, T1114.003, uses `-ForwardTo`, `-RedirectTo` or `-ForwardAsAttachmentTo`. Whether a forward to an outside address actually leaves the tenant depends on the outbound spam policy's automatic forwarding setting: Automatic (system-controlled, which Microsoft says has meant Off for new organizations since 2021 but may still be On for older ones), On, or Off.

![Four logs for one account: the Entra sign-in log, where SessionId ties a replay to its theft, the Entra audit log of consents and grants, the unified audit log with inbox rule cmdlets and MailItemsAccessed, and mail flow. Read-only cmdlets aren't logged, so only changes leave a record.](assets/c-17-four-logs.svg)

### Worked example: the tenant and the attack

`m365sim.py` keeps the tenant's settings in `tenant.json` and appends records to four files. `reset` writes an ordinary week for jlee, December 1 to 7: a sign-in each morning from the office (`192.0.2.10`, or `192.0.2.77` from home on the Saturday), her own mail reading, one rule she made herself that files newsletters, and one app she consented to, the company's expenses app from a verified publisher. Northstar's forwarding setting starts at On, because someone set it years ago for a shared mailbox and nobody turned it off. `attack --day` then runs the six steps against whatever the settings are on that day.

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
  m365sim.py revoke USER, reset-password USER, remove-rules USER, remove-grant APP, status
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
    save({"forwarding": "On", "consent": "all", "mfa": "app", "revoked": [], "rules": [], "grants": [], "sessions": []})
    t = load()
    for d in range(1, 8):
        day = f"2026-12-0{d}"
        ip = HOME if d == 6 else OFFICE                      # Saturday from home, the other days from the office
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

The addresses are from the ranges set aside for documentation (`192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24`), so nothing here can point at a real network. Step 1 is the proxy from Lesson C.8: jlee typed her password and approved the push on the attacker's page, which passed both to Microsoft and kept the session. Every step after it used that session.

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

- **10:41:07, sign-in log.** An interactive success with MFA from `203.0.113.80`, an address jlee has never used. On its own it looks like jlee. `ConditionalAccessStatus` is success: the policy asked for MFA and got it, because the proxy relayed it.
- **10:44:52, sign-in log.** The same session ID, `6f1c2d8e`, from `198.51.100.23`, non-interactive. Nobody typed anything; a client presented the session. One session from two addresses within four minutes is the replay.
- **10:47:30 and 10:48:05, unified audit log, record type 1.** Two `New-InboxRule` records from `198.51.100.23`. The first is the hiding rule: anything about invoices, payments or wires goes to RSS Subscriptions, marked read, and no later rule touches it. The second forwards everything to an address outside the company. The rule names, `.` and `..`, are chosen to be easy to overlook in a list.
- **10:52:00, record type 50.** `MailItemsAccessed`, 37 messages opened within two minutes, from the attacker's address, in the stolen session. Microsoft's guide says to assume that more mail was seen than the records show, and that a sync record means every item in the folder.
- **10:58:12, Entra audit log.** jlee's account consented to "Mail Sync Helper", an app from an unverified publisher, for `Mail.Read`, `Mail.Send` and `offline_access`. Consent type Principal means it covers one user's data, not the tenant's. With `offline_access` the app can get refresh tokens, so it keeps reading mail without jlee, the session or her password; ATT&CK's T1528 says such a token can give long-term access.
- **11:20:03, mail flow.** A supplier's invoice arrives, and the forwarding rule sends it out. The supplier's next message about the payment would go to RSS Subscriptions, unread, where jlee would never look.

December 3 is what normal looks like on this account: a sign-in from the office, reading in the same session, and jlee's own newsletters rule, made from the office address, moving mail to a folder named after it, without marking it read.

The fields that tie the day together are the account, the session ID and the address. The sign-in log and `MailItemsAccessed` both carry the session ID; the rules carry the address. Microsoft's schema page says the mailbox `SessionId` helps tell an attacker's actions from day-to-day activity on the same account, which is what it did here: every record after 10:44 is in a session that started at the proxy.

### Check your understanding

1. Which two sign-in log records, and which field in them, show that the session was replayed?
2. The hiding rule moved mail to RSS Subscriptions and marked it read. Why does it also set `StopProcessingRules`?
3. Why does the consent to "Mail Sync Helper" matter even after jlee's password is changed and her sessions are revoked?

## Detecting the takeover and closing every door it opened

### The problem

The timeline is a story told after the fact. The security lead wants two things for next time: detections that would have fired on December 8, each tied to one step, that stay quiet on an ordinary week; and a response that removes everything the attacker left, in an order that doesn't let them back in halfway through. The response must be tested, not assumed: a second attack against the cleaned-up tenant shows what each control really does.

### What to watch, and the order to close it

One rule per step. Each uses only fields the logs above carry.

- **A session from two addresses.** The same `SessionId` with successful sign-ins from more than one address. It can fire for a user whose address changes mid-session, for example on a phone moving between networks, so it needs a look, not an automatic lockout.
- **Hiding rules.** `New-InboxRule`, `Set-InboxRule` or `UpdateInboxRules` that moves mail to Notes, Junk Email or RSS Subscriptions, deletes it, or marks it read. Microsoft's response guide names those three folders as signs of a compromise. Watch `Set-InboxRule` too: changing an innocent rule the user already has is as good as a new one.
- **Forwarding out.** Any rule whose `ForwardTo`, `RedirectTo` or `ForwardAsAttachmentTo` names an address outside the organization's domains.
- **Risky consent.** "Consent to application" where the app's publisher is unverified, or where the permissions include one of the families Microsoft's consent investigation playbook says attackers misuse: `Mail.*`, `Files.*`, `Contacts.*`, `MailboxSettings.*`, `Notes.*` and `People.*`. The playbook says a combination of the first six root permissions it lists is used in 99% of consent phishing attacks.
- **Mail read from a new address.** `MailItemsAccessed` from an address the user never signed in from interactively. A replayed session is made somewhere else, so its reading comes from an address the sign-in log only shows as non-interactive.
- **The right password, then MFA not done.** `ResultType` 50074 or 50076 from an unfamiliar address, as in Lesson 11.6: someone has the password. After a reset, this is how you learn that it was phished again.

Then the response. Microsoft's guide to a compromised email account gives the steps, and the order matters:

1. **Take back the sign-in.** Reset the password (or disable the account), so the attacker can't sign in again with what they phished. For a synchronized account, the guide says to reset it in on-premises AD, twice, and it warns that a reset doesn't remove app passwords.
2. **Revoke the sessions.** `Revoke-MgUserSignInSession` ends the user's sessions and invalidates their refresh tokens. A password reset alone leaves a stolen session working.
3. **Review the MFA methods.** An attacker in the account may have added a phone or an app of their own.
4. **Remove consent grants the user didn't mean to give.** The guide says to review the applications with user consent and remove or revoke them. Microsoft's user consent page adds that changing the consent setting affects only future consent: grants already given stay until someone removes them.
5. **Review admin roles**, in case the account had any.
6. **Remove forwarding and rules.** The guide gives `Get-Mailbox` for forwarding set on the mailbox and `Get-InboxRule -IncludeHidden` for rules, looking at `RedirectTo`, `ForwardTo` and `ForwardAsAttachmentTo`. ATT&CK's page warns that rules can be hidden from Outlook and most admin tools, which is why the guide asks for hidden rules too.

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

Five alerts, one per step, and nothing from December 1 to 7: jlee's own newsletters rule moves mail to a folder that isn't on the list and marks nothing read, and the expenses app is from a verified publisher with only `User.Read`. Rule 6 is quiet because nobody failed MFA. The rule list is the detection's weakness as much as its strength: an attacker who knows it can pick a folder that isn't there, which Try it Part 2 tests.

### Worked example: closing the doors, then a second attack

The response in the guide's order, the two tenant settings, and then, on December 9, the attacker's next two moves: reuse the stolen session, and when that fails, phish jlee again through the same proxy.

**Linux**

```bash
# Work in the lab folder
cd ~/mClab/m365
# Close the doors in the order Microsoft's response guide gives. First the sign-in: a new password
python3 m365sim.py reset-password jlee@northstar.test
# End every session and refresh token jlee has, the stolen one included
python3 m365sim.py revoke jlee@northstar.test
# Remove the rules the attacker made
python3 m365sim.py remove-rules jlee@northstar.test
# Remove the app's consent grant
python3 m365sim.py remove-grant "Mail Sync Helper"
# Tenant setting 1: no automatic forwarding to outside addresses
python3 m365sim.py set forwarding Off
# Tenant setting 2: users may consent only to apps from verified publishers
python3 m365sim.py set consent verified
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
Password of jlee@northstar.test reset (rules and app grants are not touched by this)
Sessions and refresh tokens of jlee@northstar.test revoked: 6f1c2d8e-0a41-4c77-9b2e-5d0e9a1b7c33
Inbox rules removed from jlee@northstar.test: ., ..
Consent grant removed: Mail Sync Helper
forwarding set to Off
consent set to verified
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

The revocation ended the stolen session: the replay was refused. The forwarding setting turned the forward into a bounce, and the consent setting refused the app, so neither the forwarded invoices nor the app's tokens left the tenant this time. But the second phish worked exactly like the first. jlee approved the push on the proxy again, the session was replayed, the hiding rule was made again, and 37 messages were read again. Four alerts fire for December 9; the consent alert is gone because there was no consent. The controls took away the two things that would have outlived the response, and left everything that starts with a relayed sign-in.

That start is what Lesson C.8 said a passkey stops: the browser only uses it on the site it was made for, so a proxy on another name can't get an answer to relay. The last block cleans up again and moves jlee to a passkey, with no method left that a proxy could relay, because C.8 showed that a phishable fallback beside the passkey keeps the account phishable.

**Linux**

```bash
# Work in the lab folder
cd ~/mClab/m365
# Clean up after the second attack, as before: end the new session
python3 m365sim.py revoke jlee@northstar.test
# And remove the rules it made again
python3 m365sim.py remove-rules jlee@northstar.test
# The control for the start of the chain: a phishing-resistant method (a passkey) instead of the authenticator app
python3 m365sim.py set mfa passkey
# December 10: the same phish
python3 m365sim.py attack --day 2026-12-10
# The sign-in log's record for that attempt
python3 trail.py 2026-12-10
# And the detection for December 10
python3 takeover.py 2026-12-10
```

Expected result:

```text
Sessions and refresh tokens of jlee@northstar.test revoked: 6f1c2d8e-0a41-4c77-9b2e-5d0e9a1b7c33, 090a9e7d-5b2c-4f10-8d6e-1c3b5a7f9e20
Inbox rules removed from jlee@northstar.test: ., ..
mfa set to passkey
Attack on 2026-12-10:
  1 sign-in through the proxy: refused, the passkey only answers the real sign-in site, so MFA is not done (50074)
10:41:07 SIGN-IN     203.0.113.80   50074 interactive     session -
2026-12-10T10:41:07 MFA NOT DONE password accepted from 203.0.113.80, MFA not done (50074)
1 alert(s)
```

The chain stopped at step 1. The model writes what such an attempt looks like to Entra: the proxy passed jlee's password, which was right, and then couldn't complete MFA, so the sign-in log records 50074 from the proxy's address and nothing else follows. Rule 6 fires on it, which is the signal to reset the password again: someone has it, even if it no longer gets them in.

### What a defender watches for

- **The sign-in log first.** A success from a new address followed within minutes by the same session non-interactively from another address is the takeover starting. If the tenant has Microsoft's risk detections, they add context, but this rule needs only the sign-in log's own columns.
- **Every rule change, not only new rules.** `New-InboxRule`, `Set-InboxRule` and `UpdateInboxRules`, with their parameters. Rules that move, delete or mark read on keywords about money or security, and any forward outside the organization.
- **Consent as an event.** "Consent to application" for mail, file or contact permissions, or from an unverified publisher, reviewed the same day.
- **Reading from where the user never signed in.** `MailItemsAccessed` from an address that only appears non-interactively in the sign-in log.
- **The settings themselves.** The outbound spam policy's forwarding setting and the user consent setting are tenant-wide changes. Microsoft's audit activity reference lists Conditional Access policy changes in the Entra audit log; watch for any change that weakens these controls, the way Lesson 11.6 found a policy exclusion.

### Check your understanding

4. After the response, the attack on December 9 still made a hiding rule and read 37 messages. Which control stopped neither, and which one stopped the next attack at step 1?
5. Why does the response revoke sessions after the password reset instead of relying on the reset alone?
6. On December 9 the consent alert was gone. Why, and would it be gone in a real tenant that had set user consent to verified publishers after the first attack but not removed the grant?

## Common mistakes

**Changing the password and stopping there.** A reset doesn't end a stolen session, doesn't remove inbox rules or forwarding, and doesn't revoke an app's consent. ATT&CK's forwarding page says the rule keeps working after the credentials are reset. Revoke the sessions, then remove the rules and the grants.

**Looking only at new rules.** `Set-InboxRule` on a rule the user made themselves is as effective as a new one, and a rule list reviewed by name alone misses a harmless-looking name with harmful actions. Read every rule's actions, hidden rules included.

**Treating a tenant setting as a cleanup.** Turning external forwarding off and limiting consent to verified publishers stop future forwards and future consents. A consent grant already given stays until someone removes it, and the hiding rule isn't touched by either setting.

**Reading one log.** The sign-in log shows the session but not the rules; the unified audit log shows the rules but not the proxy; the consent is in the Entra audit log. The session ID, the account and the address are what join them.

**Calling MFA the end of it.** The account had MFA, and Conditional Access said success. A relayed push or code is still MFA. Only a method bound to the real site, with no relayable fallback, stopped the start of the chain.

## Try it

This exercise takes about 25 minutes. Everything runs in WSL in `~/mClab/m365`, with the files the worked examples left. Part 3 is written, not run.

**Part 1: Prove the detection is quiet, then try the variant**

Purpose: check that `takeover.py` raises nothing on an ordinary week, and still catches a hiding rule made by editing an existing one.

Do: start over, run the detection on the ordinary week alone, then run the attack with `--variant`, which changes jlee's own newsletters rule with `Set-InboxRule` instead of making a new rule.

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

What to try next: run `python3 m365sim.py remove-rules jlee@northstar.test` and then `status`. The model keeps the rule named `Newsletters`, because it was jlee's own. What would a real response have to do differently with that rule?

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

What to try next: the list will always be one folder short. Write a second condition that flags any rule that moves or deletes mail on keywords about money (`invoice`, `payment`, `wire`, `bank`) or about security (`phish`, `hacked`, `password`), whatever the folder, and check that jlee's newsletters rule still doesn't fire.

**Part 3: Write the response for a second account**

Purpose: plan a response from the evidence, in the right order, without the model.

Do: suppose `takeover.py` fires SESSION, FORWARD OUT and MAIL READ for another user, aokafor, on December 11, and no CONSENT. Write the steps you would take, in order, with what each one removes, and say which log you would read to confirm each step worked.

Success check: your list starts with the sign-in (password, then sessions), checks the MFA methods, looks for consent grants even though no alert fired, removes the rules (hidden ones included) and any forwarding set on the mailbox, and names a log record for each step.

## Summary

- A Microsoft 365 mailbox takeover crosses four logs: the Entra sign-in log (the sign-in and the replayed session), the unified audit log (inbox rules as record type 1, `MailItemsAccessed` as record type 50), the Entra audit log (consent to an app) and mail flow (the forwarded or bounced messages).
- The account, the session ID and the address join them. One session from two addresses, the second non-interactive, is the replay.
- The attacker hid replies about money with an inbox rule, forwarded mail out, read 37 messages and consented to an app with `Mail.Read`, `Mail.Send` and `offline_access`, so access would outlive a password change.
- `takeover.py` raised one alert per step and none on the ordinary week. A hiding rule in a folder that isn't on its list was missed until the list grew.
- The response, in Microsoft's order: password, sessions, MFA methods, consent grants, roles, rules and forwarding. Turning external forwarding off and limiting consent to verified publishers stopped the forward and the consent in the second attack, not the sign-in, the hiding rule or the reading.
- A passkey with no relayable fallback stopped the third attack at the sign-in, which the log recorded as 50074: the password was right and MFA wasn't done.

### Key terms

- **Unified audit log:** The Microsoft 365 services' audit records, searched in Microsoft Purview or read through the Office 365 Management Activity API, with a common schema (`CreationTime`, `RecordType`, `Operation`, `UserId`, `ClientIP`).
- **Email hiding rule:** An inbox rule an attacker makes to keep the user from seeing certain mail, by moving it to a folder nobody opens, marking it read or deleting it (ATT&CK T1564.008).
- **Verified publisher:** An app publisher whose organization Microsoft has verified as authentic, shown by a blue badge on the consent prompt; Microsoft recommends allowing user consent only for apps from one.

## Check your answers

1. **The 10:41:07 and 10:44:52 sign-ins, and their `SessionId`.** Both carry session `6f1c2d8e`, the first interactive from the proxy's address, the second non-interactive from `198.51.100.23`.
2. **So that no later rule acts on the message.** `New-InboxRule`'s documentation says `-StopProcessingRules $true` stops processing more rules, so a rule further down, such as one that forwards a copy to the finance team, never sees the hidden mail.
3. **Because the app has its own tokens.** The consent gave it `Mail.Read`, `Mail.Send` and `offline_access`, so it can get refresh tokens and keep reading and sending mail as jlee without her password or her session. Only removing the grant ends that.
4. **Turning off external forwarding and limiting consent stopped neither the hiding rule nor the reading; the passkey stopped the next attack at step 1.** The two settings took away the forward and the consent. A passkey with no relayable fallback meant the proxy couldn't complete MFA, so there was no session to replay.
5. **Because a reset doesn't end sessions that already exist.** The stolen session would keep working after the reset. `Revoke-MgUserSignInSession` ends the sessions and invalidates the refresh tokens, and the replay on December 9 was refused because of it.
6. **Because the consent was refused, so no "Consent to application" record was written.** In a real tenant that only changed the setting, the first grant would still be there: Microsoft says consent settings affect only future consent, and existing grants remain until someone removes them. There would be no new alert, but the app would still be reading mail.

**Try it answers.**

1. Part 1: 0 alerts on the ordinary week; after the variant, the `Set-InboxRule` hiding alert on `Newsletters` and the forwarding alert. `remove-rules` keeps `Newsletters` because the model only removes rules jlee didn't make. A real response has to read every rule's actions, and restore or remove any rule the attacker changed, even one the user made.
2. Part 2: 2 alerts before the change (the hiding rule and the forward), 3 after. A keyword condition catches rules in any folder. Keep it quiet for the newsletters rule by requiring a move, delete or mark-read action together with one of the listed keywords.
3. Part 3: reset the password (confirm with an Entra audit "Reset password" record), revoke sessions (a replay of the old session fails, a 50074 or nothing after it), review MFA methods (Entra audit records for methods added), look for consent grants anyway ("Consent to application" in the Entra audit log), remove the rules and mailbox forwarding (`Remove-InboxRule` and `Set-InboxRule` records in the unified audit log, and no more forwarded messages in mail flow), then watch `MailItemsAccessed` for the account from any address it didn't sign in from.

## Sources and further reading

Sources and facts checked as of December 12, 2026, read in a browser on the author's PC. Every block above ran in WSL2 Ubuntu 24.04 as an ordinary user, in a fresh home folder, and every output is copied from that run. The records are made up; their field names and values come from the pages below.

- Microsoft Learn, [SigninLogs table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs): `ResultType`, `IsInteractive` and what interactive and non-interactive mean, `ConditionalAccessStatus`, `AuthenticationRequirement` and `SessionId`.
- Microsoft Learn, [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities): "Consent to application", "Add delegated permission grant", "Reset password" and the Conditional Access policy activities.
- Microsoft Learn, [Office 365 Management Activity API schema](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema): the common schema, record types 1 and 50, `Operation` as the cmdlet name, `Parameters`, and the mailbox `SessionId`.
- Microsoft Learn, [Use MailItemsAccessed to investigate compromised accounts](https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts): on by default with E3 and E5, sync and bind, two-minute aggregation and `OperationCount`.
- Microsoft Learn, [Audit log activities](https://learn.microsoft.com/en-us/purview/audit-log-activities): `New-InboxRule`, `Set-InboxRule`, `UpdateInboxRules`, 180-day mailbox audit retention, and Exchange admin logging leaving out `Get-` and `Search-` cmdlets.
- Microsoft Learn, [New-InboxRule](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/new-inboxrule): `-SubjectOrBodyContainsWords`, `-MoveToFolder`, `-MarkAsRead`, `-DeleteMessage`, `-StopProcessingRules` and `-ForwardTo`.
- Microsoft Learn, [Responding to a compromised email account](https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account): the symptoms (forwarding to unknown addresses, rules moving mail to Notes, Junk Email or RSS Subscriptions) and the response steps, `Revoke-MgUserSignInSession` and `Get-InboxRule -IncludeHidden`.
- Microsoft Learn, [Control automatic external email forwarding](https://learn.microsoft.com/en-us/defender-office-365/outbound-spam-policies-external-email-forwarding): Automatic, On and Off, and the 5.7.520 bounce.
- Microsoft Learn, [Configure how users consent to applications](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/configure-user-consent): the default user consent, the verified publisher recommendation, and existing grants remaining.
- Microsoft Learn, [Publisher verification](https://learn.microsoft.com/en-us/entra/identity-platform/publisher-verification-overview): a verified publisher's organization has been verified as authentic by Microsoft, and the blue badge on the consent prompt.
- Microsoft Learn, [App consent grant investigation](https://learn.microsoft.com/en-us/security/zero-trust/security-operations-playbook-app-consent): Principal and AllPrincipals consent, and the root delegated permissions misused in consent phishing.
- MITRE ATT&CK, [T1564.008 Email Hiding Rules](https://attack.mitre.org/techniques/T1564/008/), [T1114.003 Email Forwarding Rule](https://attack.mitre.org/techniques/T1114/003/) and [T1528 Steal Application Access Token](https://attack.mitre.org/techniques/T1528/).
- IETF, [RFC 5737: IPv4 Address Blocks Reserved for Documentation](https://www.rfc-editor.org/rfc/rfc5737): the three address ranges the records use.

---

Previous: [DSRM and LSA packages on a domain controller](C-16_dsrm-and-lsa-packages-on-a-domain-controller.md) (Lesson C.16)

[Elective C overview](00_Module_overview.md)

Next: [Mission C](99_Mission.md)

# Lesson 25.4: Mailbox and collaboration risks

Module 25: Data, email and endpoint security · about 110 minutes · status: reviewed · facts checked 2026-12-19

## Why this matters

On January 25, 2024, Microsoft Threat Intelligence published guidance on an attack against Microsoft's own corporate systems, detected on January 12. Midnight Blizzard, a Russia-based actor, used a password spray to take over a legacy, non-production test tenant account that had no multifactor authentication. From there it compromised a legacy test OAuth application with elevated access to Microsoft's corporate environment, created more malicious OAuth applications, created a new user account to grant them consent, and used the test app to grant those applications the Office 365 Exchange Online `full_access_as_app` role, which allows access to mailboxes. The applications then authenticated to Exchange Online and targeted corporate email accounts. Microsoft told defenders to review any application holding `EWS.full_access_as_app` or `EWS.AccessAsUser.All`. EWS is Exchange Web Services, an older programming interface that apps use to reach Exchange mailboxes.

No mail was forwarded and no password was needed after the first step. The access lived in an app's permissions, which most mailbox reviews never look at. This lesson covers the settings that quietly move mail and files out of an organization: mail rules, mailbox delegates, sharing links and app grants, and how a phishing report leads you to them.

On January 6, 2027, Jordan Lee (`jlee`) reviews Northstar's mailbox and sharing settings while the phishing report queue fills up.

## Before you start

- Complete [Analyzing a phishing report](../14_Logging_SIEM_and_security_operations/14-05_phishing-analysis.md) (Lesson 14.5); this lesson reuses its samples and its terms Message-ID, Authentication-Results header and Defanging.
- Recall BEC and Out-of-band verification from [Social engineering and phishing](../12_Threats_attacks_and_threat_modeling/12-01_phishing.md) (Lesson 12.1), OAuth 2.0 and OAuth scope from [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5), Pivoting from [Scoping and building a timeline](../16_Incident_response/16-02_incident-scoping.md) (Lesson 16.2) and Containment from [Containment decisions](../16_Incident_response/16-03_containment.md) (Lesson 16.3). DMARC comes from [Email authentication: SPF, DKIM and DMARC](25-03_spf-dkim-dmarc.md) (Lesson 25.3) and the labels Restricted and Confidential from [The data lifecycle](25-01_data-lifecycle.md) (Lesson 25.1).
- Work in WSL2 Ubuntu 24.04 (or another Debian-family Linux) as an ordinary user. Only Python's standard library is needed. Tested on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1) with Python 3.12.3: every captured output in this lesson was confirmed there on November 13, 2026. No apt packages are needed, so a learner in the lab guest or on a stock Ubuntu 24.04 VM needs no install and no sudo.

Everything here is offline. The admin exports, sharing records, app grants, messages and logs are FAKE files shaped after documented Microsoft 365 settings, written by the blocks; they are models, not real export formats. The reviewers implement a stated subset of the documented rules and are not products.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

**If you have not read one of these, this is enough to start:**

- [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5): OAuth 2.0 lets a user give an app limited access to their data without sharing their password. The app gets an access token instead. Its scope is the named set of permissions that token carries.

## What you'll be able to do

- Find mail rules and mailbox forwarding that send or hide mail, and delegates whose approval has lapsed.
- Tell a link anyone can open from a specific-people link, and a delegated app permission from an application permission.
- Cluster phishing reports into campaigns and scope who received, clicked and was compromised.
- Produce a purge list and a response record that closes every path an attacker opened.
- Write content search queries in KeyQL (participants, subject, dates, prefix wildcards) and use the results to check a purge list and find mail that nobody reported.

## Forwarding and mailbox delegation

### The problem

Mail can leave a mailbox without anyone pressing Send: a rule or a mailbox setting copies it out, or another account reads and sends from it with its own password. None of this shows in Sent Items, and all of it survives a password change.

### Inbox rules and forwarding

An **inbox rule** is a condition and action stored in a mailbox that the mail server applies to every arriving message, such as moving, deleting, marking as read, forwarding or redirecting it. Exchange's `New-InboxRule` documents conditions like `From` and `SubjectOrBodyContainsWords` and actions like `ForwardTo`, `ForwardAsAttachmentTo`, `RedirectTo`, `MoveToFolder`, `DeleteMessage` and `MarkAsRead`. Rules run on the server, even when the user is offline.

Microsoft's alert playbook for suspicious inbox rules describes what attackers do with them after taking over a mailbox: delete mail, move it to a less noticeable folder such as RSS (RSS Feeds is a folder for news-feed subscriptions that most people never open), mark it read, or forward it to an external account, often triggered by words like "invoice", "phish" or "suspicious email". It calls these rules common in BEC and phishing campaigns.

The second path is mailbox forwarding (SMTP forwarding), which an admin sets on the mailbox itself. In Exchange Online, the outbound spam policy's automatic forwarding setting controls both paths to outside addresses:

- `On` allows them.
- `Off` blocks them, and the sender gets a non-delivery report with code 5.7.520 ("Access denied, Your organization does not allow external forwarding").
- `Automatic`, the default, has meant `Off` since 2021 for new organizations and for older ones that were not using forwarding. It can still mean `On` for organizations that already relied on it.

Microsoft recommends choosing `On` or `Off` explicitly. Forwarding between internal users is not affected. Remote domain settings and mail flow rules (transport rules) can also block automatic forwarding; when one setting allows it and another blocks it, the block typically wins.

### Mailbox delegation

**Mailbox delegation** is granting another account rights over a mailbox, so it can read the mailbox or send from it without the owner's password. Exchange Online has three permissions:

- Full Access lets the delegate open the mailbox and view, add and remove its contents, but not send from it.
- **Send as** lets the delegate send messages that appear to come directly from the mailbox, with nothing showing who really sent them. It does not allow reading.
- Send on Behalf also sends from the mailbox, but the From line reads "delegate on behalf of mailbox". If a delegate has both, Send as wins.

Delegation is normal for shared mailboxes (a team mailbox such as lab-bench that people open through their own delegate rights) and for assistants, but each grant is standing access: it needs an approval with an end date and a review.

### Worked example: what the export holds

`export.json` models what an admin would collect with `Get-Mailbox`, `Get-InboxRule`, `Get-MailboxPermission` and `Get-RecipientPermission`, plus the outbound spam policy. Keys written like `ForwardingSmtpAddress`, `GrantSendOnBehalfTo`, `MailboxOwnerId`, `AccessRights`, `Trustee` and `AutoForwardingMode` copy real property names; the lowercase keys and `Type` are the model's own. A real mailbox also has `DeliverToMailboxAndForward`, which decides whether forwarded mail also stays in the mailbox; the model leaves it out. `approvals.json` holds Pat Walsh's (`pwalsh`) dated approvals for this whole lesson.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m25lab/mailbox if it is not there yet and work in it
mkdir -p ~/m25lab/mailbox && cd ~/m25lab/mailbox
# Write export.json: a FAKE mailbox export (forwarding policy, mailboxes, inbox rules, permissions)
cat > export.json <<'EOF'
{"_note": "FAKE teaching model shaped after Exchange Online admin output (Get-Mailbox, Get-InboxRule, Get-MailboxPermission, Get-RecipientPermission, outbound spam policy). Not a real export format.",
 "exported": "2027-01-06T07:00:00Z",
 "accepted_domains": ["lab.test"],
 "outbound_spam_policy": {"Name": "Default", "AutoForwardingMode": "On"},
 "mailboxes": [
  {"Identity": "dana@lab.test", "Type": "UserMailbox", "ForwardingSmtpAddress": null, "GrantSendOnBehalfTo": []},
  {"Identity": "pwalsh@lab.test", "Type": "UserMailbox", "ForwardingSmtpAddress": null, "GrantSendOnBehalfTo": ["jdoe@lab.test"]},
  {"Identity": "jlee@lab.test", "Type": "UserMailbox", "ForwardingSmtpAddress": null, "GrantSendOnBehalfTo": []},
  {"Identity": "jdoe@lab.test", "Type": "UserMailbox", "ForwardingSmtpAddress": null, "GrantSendOnBehalfTo": []},
  {"Identity": "mpatel@lab.test", "Type": "UserMailbox", "ForwardingSmtpAddress": null, "GrantSendOnBehalfTo": []},
  {"Identity": "lab-bench@lab.test", "Type": "SharedMailbox", "ForwardingSmtpAddress": "smtp:bench-pager@example.net", "GrantSendOnBehalfTo": []}],
 "inbox_rules": [
  {"MailboxOwnerId": "dana@lab.test", "Name": "Kestrel newsletters", "Enabled": true, "From": ["news@kestrel-lab.example"], "MoveToFolder": "Newsletters"},
  {"MailboxOwnerId": "pwalsh@lab.test", "Name": "Leave cover", "Enabled": true, "ForwardTo": ["jlee@lab.test"]},
  {"MailboxOwnerId": "jdoe@lab.test", "Name": "Personal copy", "Enabled": true, "ForwardTo": ["jdoe.home@example.net"]},
  {"MailboxOwnerId": "mpatel@lab.test", "Name": ".", "Enabled": true, "SubjectOrBodyContainsWords": ["invoice", "phish", "suspicious"], "MoveToFolder": "RSS Feeds", "MarkAsRead": true},
  {"MailboxOwnerId": "mpatel@lab.test", "Name": "..", "Enabled": true, "RedirectTo": ["m.patel.files@example.net"]},
  {"MailboxOwnerId": "lab-bench@lab.test", "Name": "Drop build noise", "Enabled": true, "From": ["ci@lab.test"], "DeleteMessage": true}],
 "mailbox_permissions": [
  {"Identity": "dana@lab.test", "User": "jlee@lab.test", "AccessRights": ["FullAccess"], "IsInherited": false},
  {"Identity": "lab-bench@lab.test", "User": "dana@lab.test", "AccessRights": ["FullAccess"], "IsInherited": false},
  {"Identity": "lab-bench@lab.test", "User": "jlee@lab.test", "AccessRights": ["FullAccess"], "IsInherited": false},
  {"Identity": "lab-bench@lab.test", "User": "jdoe@lab.test", "AccessRights": ["FullAccess"], "IsInherited": false}],
 "recipient_permissions": [
  {"Identity": "lab-bench@lab.test", "Trustee": "jdoe@lab.test", "AccessRights": ["SendAs"]},
  {"Identity": "lab-bench@lab.test", "Trustee": "mpatel@lab.test", "AccessRights": ["SendAs"]}]}
EOF
# Write approvals.json: the dated approvals each grant or forward should have
cat > approvals.json <<'EOF'
[{"id": "A-104", "kind": "send_on_behalf", "target": "pwalsh@lab.test", "who": ["jdoe@lab.test"], "approved": "2026-10-01", "expires": "2027-03-31"},
 {"id": "A-107", "kind": "full_access", "target": "dana@lab.test", "who": ["jlee@lab.test"], "approved": "2026-12-01", "expires": "2026-12-31"},
 {"id": "A-109", "kind": "full_access", "target": "lab-bench@lab.test", "who": ["dana@lab.test", "jlee@lab.test", "jdoe@lab.test"], "approved": "2026-09-01", "expires": "2027-08-31"},
 {"id": "A-110", "kind": "send_as", "target": "lab-bench@lab.test", "who": ["jdoe@lab.test"], "approved": "2026-09-01", "expires": "2027-08-31"},
 {"id": "A-112", "kind": "forward", "target": "jdoe@lab.test", "who": ["jdoe.home@example.net"], "approved": "2026-06-15", "expires": "2026-12-31"},
 {"id": "A-115", "kind": "share", "target": "research/studies/s1-summary.xlsx", "who": ["ethics-board@example.net"], "approved": "2026-12-02", "expires": "2027-03-31"},
 {"id": "A-118", "kind": "forward", "target": "lab-bench@lab.test", "who": ["bench-pager@example.net"], "approved": "2026-11-02", "expires": "2027-06-30"},
 {"id": "A-121", "kind": "app", "target": "Research Backup Helper", "who": ["Sites.Selected"], "approved": "2026-12-09", "expires": "2027-12-09"},
 {"id": "A-122", "kind": "app", "target": "Northstar Portal Export", "who": ["Sites.Selected"], "approved": "2026-11-20", "expires": "2027-11-20"},
 {"id": "A-123", "kind": "app", "target": "Kestrel Calendar Sync", "who": ["User.Read", "Calendars.Read"], "approved": "2026-11-14", "expires": "2027-11-14"}]
EOF
# Print the forwarding policy, every mailbox forwarding address and every inbox rule from the export
python3 - <<'PY'
import json
x = json.load(open('export.json'))
print('AutoForwardingMode:', x['outbound_spam_policy']['AutoForwardingMode'])
for m in x['mailboxes']:
    if m['ForwardingSmtpAddress']:
        print('mailbox forwarding: %s -> %s' % (m['Identity'], m['ForwardingSmtpAddress']))
for r in x['inbox_rules']:
    rest = {k: v for k, v in r.items() if k not in ('MailboxOwnerId', 'Name', 'Enabled')}
    print('rule %-18s %-22r %s' % (r['MailboxOwnerId'], r['Name'], json.dumps(rest)))
PY
)
```
```text
AutoForwardingMode: On
mailbox forwarding: lab-bench@lab.test -> smtp:bench-pager@example.net
rule dana@lab.test      'Kestrel newsletters'  {"From": ["news@kestrel-lab.example"], "MoveToFolder": "Newsletters"}
rule pwalsh@lab.test    'Leave cover'          {"ForwardTo": ["jlee@lab.test"]}
rule jdoe@lab.test      'Personal copy'        {"ForwardTo": ["jdoe.home@example.net"]}
rule mpatel@lab.test    '.'                    {"SubjectOrBodyContainsWords": ["invoice", "phish", "suspicious"], "MoveToFolder": "RSS Feeds", "MarkAsRead": true}
rule mpatel@lab.test    '..'                   {"RedirectTo": ["m.patel.files@example.net"]}
rule lab-bench@lab.test 'Drop build noise'     {"From": ["ci@lab.test"], "DeleteMessage": true}
```

Six rules and one mailbox forward. Two rules belong to Maya Patel (`mpatel`) and have names made of dots.

### Worked example: review against approvals

`mbxreview.py` checks a stated subset: external targets of rules and mailbox forwarding, rules that move mail to hiding folders or delete it when the rule also watches for security or payment words or marks mail read, and every Full Access, Send as and Send on Behalf grant against an approval valid on the review date.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/mailbox
# Write mbxreview.py: flags external forwarding, rules that hide mail and grants without a valid approval
cat > mbxreview.py <<'EOF'
#!/usr/bin/env python3
"""Review a FAKE mailbox export against dated approvals. Usage: mbxreview.py [ASOF] [EXPORT]
Stated subset: external forwarding (inbox rules and mailbox forwarding), rules that hide mail,
and Full Access, Send As and Send on Behalf grants without a valid approval. A teaching model."""
import json, sys
ASOF = sys.argv[1] if len(sys.argv) > 1 else '2027-01-06'
x = json.load(open(sys.argv[2] if len(sys.argv) > 2 else 'export.json'))
approvals = json.load(open('approvals.json'))
HOME = set(x['accepted_domains'])
MODE = x['outbound_spam_policy']['AutoForwardingMode']
HIDE_FOLDERS = {'RSS Feeds', 'RSS Subscriptions', 'Conversation History', 'Archive', 'Deleted Items', 'Junk Email'}
WATCH = {'invoice', 'payment', 'bank', 'phish', 'suspicious', 'hacked', 'password'}
found = []

def external(addr):
    return addr.split('@')[-1].lower() not in HOME

def approval(kind, target, who):
    note = 'no approval'
    for a in approvals:
        if a['kind'] == kind and a['target'] == target and who in a['who']:
            if a['approved'] <= ASOF <= a['expires']:
                return 'approved %s until %s' % (a['id'], a['expires']), True
            note = 'approval %s expired %s' % (a['id'], a['expires'])
    return note, False

def forward(what, owner, how, addr):
    if not external(addr):
        found.append(('INFO', what, owner, '%s %s (internal)' % (how, addr)))
        return
    note, ok = approval('forward', owner, addr)
    if MODE == 'Off':
        note += '; policy Off: bounces with 5.7.520'
    found.append(('OK' if ok else 'HIGH', what, owner, '%s %s (external), %s' % (how, addr, note)))

for m in x['mailboxes']:
    if m['ForwardingSmtpAddress']:
        forward('mailbox forwarding', m['Identity'], '->', m['ForwardingSmtpAddress'].split(':', 1)[1])
for r in x['inbox_rules']:
    if not r['Enabled']:
        continue
    what, owner = 'rule %r' % r['Name'], r['MailboxOwnerId']
    for how in ('ForwardTo', 'ForwardAsAttachmentTo', 'RedirectTo'):
        for addr in r.get(how, []):
            forward(what, owner, how, addr)
    hides = r.get('MoveToFolder') in HIDE_FOLDERS or r.get('DeleteMessage')
    words = sorted(WATCH & {w.lower() for w in r.get('SubjectOrBodyContainsWords', [])})
    if hides and (words or r.get('MarkAsRead')):
        found.append(('HIGH', what, owner, 'hides mail with %s: %s%s' % (words, r.get('MoveToFolder') or 'delete',
                                                                         ', mark read' if r.get('MarkAsRead') else '')))
    elif hides:
        found.append(('INFO', what, owner, '%s mail from %s' % ('moves' if r.get('MoveToFolder') else 'deletes',
                                                                ', '.join(r.get('From', ['anyone'])))))
grants = [('full_access', p['Identity'], p['User']) for p in x['mailbox_permissions']
          if 'FullAccess' in p['AccessRights'] and not p['IsInherited']]
grants += [('send_as', p['Identity'], p['Trustee']) for p in x['recipient_permissions'] if 'SendAs' in p['AccessRights']]
grants += [('send_on_behalf', m['Identity'], d) for m in x['mailboxes'] for d in m['GrantSendOnBehalfTo']]
for kind, mailbox, who in grants:
    note, ok = approval(kind, mailbox, who)
    found.append(('OK' if ok else 'MED' if 'expired' in note else 'HIGH', kind, mailbox, '%s, %s' % (who, note)))
print('as of %s, AutoForwardingMode=%s%s' % (ASOF, MODE, '' if MODE == 'Off' else ' (external auto-forwarding not blocked)'))
order = ['HIGH', 'MED', 'INFO', 'OK']
for f in sorted(found, key=lambda f: order.index(f[0])):
    print('%-4s  %-23s  %-18s  %s' % f)
print('findings: ' + ', '.join('%s=%d' % (k, sum(f[0] == k for f in found)) for k in order))
EOF
# Review the export as of January 6, 2027 (the script's defaults)
python3 mbxreview.py
)
```
```text
as of 2027-01-06, AutoForwardingMode=On (external auto-forwarding not blocked)
HIGH  rule 'Personal copy'     jdoe@lab.test       ForwardTo jdoe.home@example.net (external), approval A-112 expired 2026-12-31
HIGH  rule '.'                 mpatel@lab.test     hides mail with ['invoice', 'phish', 'suspicious']: RSS Feeds, mark read
HIGH  rule '..'                mpatel@lab.test     RedirectTo m.patel.files@example.net (external), no approval
HIGH  send_as                  lab-bench@lab.test  mpatel@lab.test, no approval
MED   full_access              dana@lab.test       jlee@lab.test, approval A-107 expired 2026-12-31
INFO  rule 'Leave cover'       pwalsh@lab.test     ForwardTo jlee@lab.test (internal)
INFO  rule 'Drop build noise'  lab-bench@lab.test  deletes mail from ci@lab.test
OK    mailbox forwarding       lab-bench@lab.test  -> bench-pager@example.net (external), approved A-118 until 2027-06-30
OK    full_access              lab-bench@lab.test  dana@lab.test, approved A-109 until 2027-08-31
OK    full_access              lab-bench@lab.test  jlee@lab.test, approved A-109 until 2027-08-31
OK    full_access              lab-bench@lab.test  jdoe@lab.test, approved A-109 until 2027-08-31
OK    send_as                  lab-bench@lab.test  jdoe@lab.test, approved A-110 until 2027-08-31
OK    send_on_behalf           pwalsh@lab.test     jdoe@lab.test, approved A-104 until 2027-03-31
findings: HIGH=4, MED=1, INFO=2, OK=6
```

Four HIGH findings. Joe Doe's (`jdoe`) "Personal copy" rule was approved in June, but approval A-112 ended on December 31 and the rule kept forwarding. Maya's rule "." files anything mentioning invoices, phishing or suspicious mail into RSS Feeds and marks it read, and ".." redirects every message to an outside address; neither has an approval. Maya also holds Send as on the shared lab-bench mailbox with no approval, so mail she sends from it looks exactly like the lab's own. Jordan's Full Access to Dana's (`dana`) mailbox outlived its year-end approval: stale delegation, MED, because it was approved once. The lab-bench pager forward is external but approved until June.

How the approval check works: `approval()` accepts an approval only when its kind and target are equal to the finding's and the delegate or address is one whole entry of its `who` list (`in` on a list compares whole entries, so `jdoe@lab.test` never matches `jdoe.home@example.net`). Dates are compared as text, which works because YYYY-MM-DD strings sort in date order, and an approval counts on its first and last day. In this model an expired approval lowers a delegate grant to MED but leaves an external forward HIGH, because the forward keeps copying mail outside every day it runs; that is why Joe's lapsed forward is HIGH and Jordan's lapsed Full Access is MED.

The first line explains why nothing stopped the external forwards: `AutoForwardingMode=On`. What the export cannot say is when Maya's rules appeared and from where. That needs the audit log, in the third section.

### Check your understanding

1. Joe set up "Personal copy" with an approval, yet the review flags it HIGH. Why, and what are two ways to close it?
2. Which permission lets a delegate read Dana's mail but not send as her, and which one lets a delegate send mail that recipients cannot tell apart from Dana's own?

## Sharing and delegated apps

### The problem

Data also leaves through paths a mail gateway never sees: a link that works for anyone, and an app reading data through an API with permissions someone clicked through months ago.

### Sharing links

SharePoint and OneDrive offer three kinds of sharing link that grant access: Anyone, People in your organization, and Specific people (shown to users as People you choose). A fourth option, People with existing access, grants nothing new: it sends a link that works only for people who already have permission. An **anonymous sharing link** is a link to a file or folder that works for anyone who has it, with no sign-in, so access cannot be tied to a person; Microsoft calls these Anyone links. Microsoft's documentation says people can pass them on freely, and that by default an Anyone link to a folder lets people view, edit and upload. Admins can require Anyone links to expire after a set number of days; once a link expires, it stops working. A Specific-people link works only for the people named, who must authenticate as that person, so it cannot be passed on and their access can be tracked.

An Anyone link to a public flyer that expires in a month is reasonable. The same link to Restricted research data is a copy waiting for whoever finds the URL.

### Delegated and application permissions

An app reaches Microsoft 365 data with OAuth 2.0 tokens limited by their OAuth scope, as in [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5). Microsoft's identity platform has two kinds of permission:

- Delegated permissions act on behalf of a signed-in user. The app can never reach more than that user can, so `Files.Read.All` reads only files the user can read.
- Application permissions act with no user. The app can reach everything the permission covers, so `Files.Read.All` reads every file in the tenant. Generally only an administrator can grant them.

**OAuth consent** is the approval, by a user for their own data or by an administrator for the organization, that lets an app hold a set of permissions; it stays in place until someone revokes it. Microsoft's default for new tenants, "Let Microsoft manage your consent settings", lets users consent to any delegated permission that does not need an administrator, except a Microsoft-maintained list of file, site, mail, calendar and chat permissions such as `Files.Read.All`, `Mail.Read` and `Calendars.Read`; those need an administrator. Older tenants can still allow more: Northstar's tenant was set years ago to let users consent to any app, which is how the user grants in the export below happened. Microsoft recommends allowing user consent only for apps from verified publishers. A verified publisher has proved who it is to Microsoft; the badge says nothing about the app's quality or safety.

The narrow alternative to a tenant-wide file scope is `Sites.Selected`: an app consented to it reaches no site at all until an administrator grants it access to specific sites, one at a time. Northstar's approvals for app access ask for that.

An **illicit consent grant** is an attack in which someone tricks a user or administrator into consenting to an app the attacker controls, giving it account-level access to mail or files without the account's password. Microsoft's playbook stresses the hard part: resetting the password or requiring MFA does not stop it, because the app holds its own grant. It says to search the audit log for "Consent to application", look for grants covering all users and permissions containing Read, Write or All, and remediate by revoking the grant and removing the app.

### Worked example: links and app grants

`sharing.json` models sharing links (scope, type, expiry, the item's label from [The data lifecycle](25-01_data-lifecycle.md) (Lesson 25.1)), and `apps.json` models app grants (kind, permissions, publisher, who consented and when). `collab-review.py` flags anonymous links to Confidential or Restricted items (HIGH, even with an expiry), anonymous links to other items that never expire (MED), specific-people links to outside recipients without a matching approval, and broad permissions (anything ending `.All`, any `Mail.` permission, `full_access_as_app`) that are application permissions or come from an unverified publisher. A link already past its expiry is INFO, and a People in your organization link is always OK in this model, even with no expiry. An app approval matches only if every permission the app holds is in the approval's `who` list (`set(wanted) <= set(a['who'])` is Python's subset test).

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/mailbox
# Write sharing.json: FAKE sharing links with their scope, type, label and expiry
cat > sharing.json <<'EOF'
[{"item": "research/studies/", "label": "Restricted", "scope": "anonymous", "type": "edit", "created_by": "dana@lab.test", "created": "2026-10-28", "expires": null, "recipients": []},
 {"item": "research/studies/s1-summary.xlsx", "label": "Confidential", "scope": "users", "type": "view", "created_by": "dana@lab.test", "created": "2026-12-02", "expires": "2027-03-31", "recipients": ["ethics-board@example.net"]},
 {"item": "lab/equipment/calibration-2027.xlsx", "label": "Internal", "scope": "organization", "type": "edit", "created_by": "jdoe@lab.test", "created": "2026-12-15", "expires": null, "recipients": []},
 {"item": "lab/public/seminar-flyer.pdf", "label": "Public", "scope": "anonymous", "type": "view", "created_by": "pwalsh@lab.test", "created": "2026-12-20", "expires": "2027-01-31", "recipients": []},
 {"item": "onedrive/jdoe/portal-export-runbook.docx", "label": "Internal", "scope": "anonymous", "type": "view", "created_by": "jdoe@lab.test", "created": "2026-12-22", "expires": "2027-01-05", "recipients": []}]
EOF
# Write apps.json: FAKE app grants with their permissions, publisher and who consented
cat > apps.json <<'EOF'
[{"app": "Kestrel Calendar Sync", "publisher": "Kestrel Lab Services", "verified": true, "kind": "delegated", "consent": "user", "consented_by": "pwalsh@lab.test", "when": "2026-11-14T10:02:11Z", "scopes": ["User.Read", "Calendars.Read"]},
 {"app": "Northstar Portal Export", "publisher": "registered in lab.test", "verified": false, "kind": "application", "consent": "admin", "consented_by": "pwalsh@lab.test", "when": "2026-11-20T16:40:05Z", "scopes": ["Sites.Selected"]},
 {"app": "Research Backup Helper", "publisher": "Vellum Backup (FAKE)", "verified": true, "kind": "application", "consent": "admin", "consented_by": "jdoe@lab.test", "when": "2026-12-10T15:22:48Z", "scopes": ["Files.Read.All", "Mail.Read"]},
 {"app": "PDF Toolbox Pro", "publisher": "", "verified": false, "kind": "delegated", "consent": "user", "consented_by": "mpatel@lab.test", "when": "2027-01-05T08:41:37Z", "scopes": ["User.Read", "Mail.Read", "Files.Read.All", "offline_access"]}]
EOF
# Write collab-review.py: flags risky sharing links and app grants against the approvals
cat > collab-review.py <<'EOF'
#!/usr/bin/env python3
"""Review FAKE sharing links and app grants against dated approvals. Usage: collab-review.py [ASOF] [SHARING] [APPS]
Stated subset: link scope (anonymous, organization, users), expiry and the item's label; delegated versus
application permissions, broad scopes, publisher verification and consent. A teaching model, not a product."""
import json, sys
ASOF = sys.argv[1] if len(sys.argv) > 1 else '2027-01-06'
shares = json.load(open(sys.argv[2] if len(sys.argv) > 2 else 'sharing.json'))
apps = json.load(open(sys.argv[3] if len(sys.argv) > 3 else 'apps.json'))
approvals = json.load(open('approvals.json'))
SENSITIVE = {'Confidential', 'Restricted'}
found = []

def broad(scope):
    return scope.endswith('.All') or scope.startswith('Mail.') or scope == 'full_access_as_app'

def approval(kind, target, wanted):
    note = 'no approval'
    for a in approvals:
        if a['kind'] == kind and a['target'] == target:
            if not set(wanted) <= set(a['who']):
                note = 'approval %s covers only %s' % (a['id'], ', '.join(a['who']))
            elif a['approved'] <= ASOF <= a['expires']:
                return 'approved %s until %s' % (a['id'], a['expires']), True
            else:
                note = 'approval %s expired %s' % (a['id'], a['expires'])
    return note, False

for s in shares:
    where = 'link  %s [%s]' % (s['item'], s['label'])
    life = 'expires ' + s['expires'] if s['expires'] else 'never expires'
    if s['expires'] and s['expires'] < ASOF:
        found.append(('INFO', where, '%s link expired %s, no longer works; delete it' % (s['scope'], s['expires'])))
    elif s['scope'] == 'anonymous':
        level = 'HIGH' if s['label'] in SENSITIVE else 'OK' if s['expires'] else 'MED'
        found.append((level, where, 'anyone with the link, no sign-in, %s, %s, made by %s on %s'
                      % (s['type'], life, s['created_by'], s['created'])))
    elif s['scope'] == 'users':
        outside = [r for r in s['recipients'] if not r.endswith('@lab.test')]
        note, ok = approval('share', s['item'], outside) if outside else ('inside lab.test', True)
        level = 'OK' if ok else 'HIGH' if s['label'] in SENSITIVE else 'MED'
        found.append((level, where, 'specific people %s, %s, %s, %s' % (', '.join(s['recipients']), s['type'], life, note)))
    else:
        found.append(('OK', where, 'people in the organization, %s' % s['type']))
for a in apps:
    wide = [s for s in a['scopes'] if broad(s)]
    note, ok = approval('app', a['app'], a['scopes'])
    if ok:
        level = 'OK'
    elif wide and (a['kind'] == 'application' or not a['verified']):
        level = 'HIGH'
    else:
        level = 'MED' if wide else 'INFO'
    found.append((level, 'app   ' + a['app'], '%s: %s; publisher %s (%s); %s consent by %s at %s; %s'
                  % (a['kind'], ' '.join(a['scopes']), a['publisher'] or 'none', 'verified' if a['verified'] else 'unverified',
                     a['consent'], a['consented_by'], a['when'], note)))
order = ['HIGH', 'MED', 'INFO', 'OK']
for level, where, detail in sorted(found, key=lambda f: order.index(f[0])):
    print('%-4s  %s\n      %s' % (level, where, detail))
print('findings: ' + ', '.join('%s=%d' % (k, sum(f[0] == k for f in found)) for k in order))
EOF
# Review the links and app grants (the script's default date and files)
python3 collab-review.py
)
```
```text
HIGH  link  research/studies/ [Restricted]
      anyone with the link, no sign-in, edit, never expires, made by dana@lab.test on 2026-10-28
HIGH  app   Research Backup Helper
      application: Files.Read.All Mail.Read; publisher Vellum Backup (FAKE) (verified); admin consent by jdoe@lab.test at 2026-12-10T15:22:48Z; approval A-121 covers only Sites.Selected
HIGH  app   PDF Toolbox Pro
      delegated: User.Read Mail.Read Files.Read.All offline_access; publisher none (unverified); user consent by mpatel@lab.test at 2027-01-05T08:41:37Z; no approval
INFO  link  onedrive/jdoe/portal-export-runbook.docx [Internal]
      anonymous link expired 2027-01-05, no longer works; delete it
OK    link  research/studies/s1-summary.xlsx [Confidential]
      specific people ethics-board@example.net, view, expires 2027-03-31, approved A-115 until 2027-03-31
OK    link  lab/equipment/calibration-2027.xlsx [Internal]
      people in the organization, edit
OK    link  lab/public/seminar-flyer.pdf [Public]
      anyone with the link, no sign-in, view, expires 2027-01-31, made by pwalsh@lab.test on 2026-12-20
OK    app   Kestrel Calendar Sync
      delegated: User.Read Calendars.Read; publisher Kestrel Lab Services (verified); user consent by pwalsh@lab.test at 2026-11-14T10:02:11Z; approved A-123 until 2027-11-14
OK    app   Northstar Portal Export
      application: Sites.Selected; publisher registered in lab.test (unverified); admin consent by pwalsh@lab.test at 2026-11-20T16:40:05Z; approved A-122 until 2027-11-20
findings: HIGH=3, MED=0, INFO=1, OK=5
```

Three HIGH findings:

- Dana's link to `research/studies/` is anonymous, allows editing and never expires. She made it on October 28 for one review, and anyone holding the URL can still read, change and add files in Restricted research data. The record cannot say who has used it.
- Research Backup Helper holds application permissions `Files.Read.All` and `Mail.Read`: every file and every mailbox, with no user involved. Joe granted it as an admin, but approval A-121 covered only `Sites.Selected`. This is the Midnight Blizzard shape, a grant far wider than anyone approved.
- PDF Toolbox Pro has no publisher and no approval, and Maya consented to `Mail.Read`, `Files.Read.All` and `offline_access` (a scope that lets the app keep renewing its access without Maya signing in again) at 08:41 on January 5. Its reach is limited to Maya's own access, and it keeps that reach after her password is reset.

The expired runbook link is INFO: it no longer works, but delete it anyway. Northstar Portal Export is unverified because it is Northstar's own app; verification matters for outside publishers.

### Check your understanding

3. Research Backup Helper and PDF Toolbox Pro both hold `Files.Read.All`. Whose files can each one read, and why the difference?
4. Maya's password was reset this morning and she thinks PDF Toolbox Pro is locked out. Explain whether it can still read her mail and what would stop it.

## Phishing reporting and response

### The problem

One campaign produces several reports with different senders and subjects, most recipients never report, and the person who clicked often stays quiet. Analyzing each report on its own, as in [Analyzing a phishing report](../14_Logging_SIEM_and_security_operations/14-05_phishing-analysis.md) (Lesson 14.5), answers "is this malicious?" but not "who else got it, who acted, and what did the attacker change?"

### From reports to campaigns

Group reports by what a campaign cannot easily vary between messages: the sender address, the host the link really goes to and the SHA-256 of any attachment. Any shared value puts two reports in the same cluster, and clusters chain: if A shares a host with B and B shares a hash with C, all three are one campaign. Then compare each cluster's values with indicators from earlier cases. The MFA lure in [Analyzing a phishing report](../14_Logging_SIEM_and_security_operations/14-05_phishing-analysis.md) (Lesson 14.5) had attachment hash `d3097912...` and link host `portal.lab.test.account-verify.example`, so `iocs.txt` starts with those.

Read the authentication results, but do not let them decide. lab.test is moving to an enforcing DMARC policy after the review in [Email authentication: SPF, DKIM and DMARC](25-03_spf-dkim-dmarc.md) (Lesson 25.3), so attackers who want their mail to pass authentication use a domain they own instead: sending from it with SPF, DKIM and DMARC all passing is easy. A pass says which domain sent the message, not whether it is safe.

### Worked example: triage the queue

`make-reports.py` builds four reported messages as inert `.eml` files, reusing the attachment builder from [Analyzing a phishing report](../14_Logging_SIEM_and_security_operations/14-05_phishing-analysis.md) (Lesson 14.5) byte for byte. The block also writes the queue, the indicators and three FAKE logs: mail deliveries, proxy visits and an audit log. `triage.py` clusters the reports without following links or opening attachments.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/mailbox
# Make the folder for the reported messages
mkdir -p reported
# Write make-reports.py: builds the FAKE reported messages (with 14.5's inert attachment)
cat > make-reports.py <<'EOF'
#!/usr/bin/env python3
"""Build the FAKE reported messages for Lesson 25.4. The attachment is 14.5's inert placeholder, built
byte for byte the same way, so its hash matches 14.5's report. No real links, no real code."""
import base64, io, zipfile

def b64(data):
    s = base64.b64encode(data).decode()
    return '\n'.join(s[i:i + 76] for i in range(0, len(s), 76))

buf = io.BytesIO()
with zipfile.ZipFile(buf, 'w') as z:
    for name, text in [('[Content_Types].xml', '<Types/>'),
                       ('word/document.xml', '<document>Please enable editing to view the form.</document>'),
                       ('word/vbaProject.bin', 'LAB PLACEHOLDER: stands in for a macro project. Contains no code.')]:
        z.writestr(zipfile.ZipInfo(name, (2026, 11, 3, 8, 0, 0)), text)
FORM = ('MFA_Renewal_Form.docm', buf.getvalue())
PDF = ('KLS-2417.pdf', b'%PDF-1.4\n% LAB PLACEHOLDER: invoice KLS-2417, no content\n%%EOF\n')
EVIL = 'mail.account-verify.example (unknown [198.51.100.23])'
EVIL_AUTH = ('spf=pass smtp.mailfrom=account-verify.example;\n dkim=pass header.d=account-verify.example;'
             ' dmarc=pass header.from=account-verify.example')

def eml(date, relay, auth, sender, subject, msgid, href, shown, text, att):
    return '\n'.join([
        'Received: from %s\n\tby mx1.lab.test; %s' % (relay, date),
        'Authentication-Results: mx1.lab.test; ' + auth,
        'From: ' + sender, 'To: undisclosed-recipients:;', 'Subject: ' + subject, 'Date: ' + date,
        'Message-ID: ' + msgid, 'MIME-Version: 1.0', 'Content-Type: multipart/mixed; boundary="mix"', '',
        '--mix', 'Content-Type: text/html; charset=utf-8', '',
        '<p>%s <a href="%s">%s</a></p>' % (text, href, shown),
        '--mix', 'Content-Type: application/octet-stream; name="%s"' % att[0],
        'Content-Disposition: attachment; filename="%s"' % att[0], 'Content-Transfer-Encoding: base64', '',
        b64(att[1]), '--mix--', ''])

a = eml('Tue, 5 Jan 2027 08:12:03 +0000', EVIL, EVIL_AUTH, '"Northstar IT Service Desk" <it-servicedesk@account-verify.example>',
        'Action required: renew your MFA today', '<9104.renew@account-verify.example>',
        'https://portal.lab.test.account-verify.example/mfa', 'https://portal.lab.test/mfa', 'Your MFA expires today. Renew it here:', FORM)
b = eml('Tue, 5 Jan 2027 13:40:16 +0000', EVIL, EVIL_AUTH, '"Northstar IT Helpdesk" <it-helpdesk@account-verify.example>',
        'Reminder: MFA renewal closes today', '<9188.reminder@account-verify.example>',
        'https://portal.lab.test.account-verify.example/mfa/renew', 'https://portal.lab.test/mfa', 'Last chance to renew:', FORM)
e = eml('Tue, 5 Jan 2027 09:47:28 +0000', 'out.kestrel-lab.example (out.kestrel-lab.example [203.0.113.80])',
        'spf=pass smtp.mailfrom=kestrel-lab.example;\n dkim=pass header.d=kestrel-lab.example; dmarc=pass (p=reject) header.from=kestrel-lab.example',
        '"Kestrel Lab Services" <billing@kestrel-lab.example>', 'Invoice KLS-2417 for December calibration', '<kls-2417@kestrel-lab.example>',
        'https://billing.kestrel-lab.example/invoice/KLS-2417', 'https://billing.kestrel-lab.example/invoice/KLS-2417', 'Invoice KLS-2417:', PDF)
for name, text in [('r1', a), ('r2', a), ('r3', e), ('r4', b)]:
    open('reported/%s.eml' % name, 'w').write(text)
EOF
# Build the reported messages in reported/
python3 make-reports.py
# Write queue.jsonl: the report queue (who reported which message, when)
cat > queue.jsonl <<'EOF'
{"id": "r1", "reporter": "dana", "time": "2027-01-05T08:15:30Z", "file": "reported/r1.eml"}
{"id": "r2", "reporter": "jlee", "time": "2027-01-05T08:26:02Z", "file": "reported/r2.eml"}
{"id": "r3", "reporter": "pwalsh", "time": "2027-01-05T10:05:44Z", "file": "reported/r3.eml"}
{"id": "r4", "reporter": "jdoe", "time": "2027-01-05T13:52:09Z", "file": "reported/r4.eml"}
EOF
# Write iocs.txt: the indicators already known from 14.5's report (a file hash and a link host)
cat > iocs.txt <<'EOF'
sha256 d3097912452f7794d2a0c828422c5d554572a87b5a4f1bb4fbf00c84b807b376 14.5 report-1.eml, 2026-11-03
host portal.lab.test.account-verify.example 14.5 report-1.eml, 2026-11-03
EOF
# Write maillog.jsonl: the FAKE mail delivery log
cat > maillog.jsonl <<'EOF'
{"time": "2027-01-05T08:12:05Z", "msgid": "<9104.renew@account-verify.example>", "from": "it-servicedesk@account-verify.example", "rcpt": "dana@lab.test", "subject": "Action required: renew your MFA today"}
{"time": "2027-01-05T08:12:05Z", "msgid": "<9104.renew@account-verify.example>", "from": "it-servicedesk@account-verify.example", "rcpt": "jlee@lab.test", "subject": "Action required: renew your MFA today"}
{"time": "2027-01-05T08:12:06Z", "msgid": "<9104.renew@account-verify.example>", "from": "it-servicedesk@account-verify.example", "rcpt": "mpatel@lab.test", "subject": "Action required: renew your MFA today"}
{"time": "2027-01-05T08:12:06Z", "msgid": "<9104.renew@account-verify.example>", "from": "it-servicedesk@account-verify.example", "rcpt": "lab-bench@lab.test", "subject": "Action required: renew your MFA today"}
{"time": "2027-01-05T09:02:15Z", "msgid": "<c41.fwd@mail.lab.test>", "from": "mpatel@lab.test", "rcpt": "dana@lab.test", "subject": "Fwd: MFA renewal form"}
{"time": "2027-01-05T09:02:15Z", "msgid": "<c41.fwd@mail.lab.test>", "from": "mpatel@lab.test", "rcpt": "jdoe@lab.test", "subject": "Fwd: MFA renewal form"}
{"time": "2027-01-05T09:02:16Z", "msgid": "<c41.fwd@mail.lab.test>", "from": "mpatel@lab.test", "rcpt": "jlee@lab.test", "subject": "Fwd: MFA renewal form"}
{"time": "2027-01-05T09:02:16Z", "msgid": "<c41.fwd@mail.lab.test>", "from": "mpatel@lab.test", "rcpt": "pwalsh@lab.test", "subject": "Fwd: MFA renewal form"}
{"time": "2027-01-05T09:47:30Z", "msgid": "<kls-2417@kestrel-lab.example>", "from": "billing@kestrel-lab.example", "rcpt": "pwalsh@lab.test", "subject": "Invoice KLS-2417 for December calibration"}
{"time": "2027-01-05T10:15:02Z", "msgid": "<wk2-plan@mail.lab.test>", "from": "jlee@lab.test", "rcpt": "dana@lab.test", "subject": "Week 2 analysis plan"}
{"time": "2027-01-05T13:40:18Z", "msgid": "<9188.reminder@account-verify.example>", "from": "it-helpdesk@account-verify.example", "rcpt": "jdoe@lab.test", "subject": "Reminder: MFA renewal closes today"}
{"time": "2027-01-05T13:40:18Z", "msgid": "<9188.reminder@account-verify.example>", "from": "it-helpdesk@account-verify.example", "rcpt": "pwalsh@lab.test", "subject": "Reminder: MFA renewal closes today"}
{"time": "2027-01-06T07:58:40Z", "msgid": "<d7.bank@example.net>", "from": "accounts@example.net", "rcpt": "pwalsh@lab.test", "subject": "Updated bank details for Kestrel invoices"}
{"time": "2027-01-06T07:58:40Z", "msgid": "<d7.bank@example.net>", "from": "accounts@example.net", "rcpt": "jdoe@lab.test", "subject": "Updated bank details for Kestrel invoices"}
EOF
# Write proxy.jsonl: the FAKE web proxy log (who visited which host)
cat > proxy.jsonl <<'EOF'
{"time": "2027-01-05T08:19:40Z", "user": "mpatel", "host": "portal.lab.test.account-verify.example", "method": "GET", "status": 200}
{"time": "2027-01-05T08:20:02Z", "user": "mpatel", "host": "portal.lab.test.account-verify.example", "method": "POST", "status": 302}
{"time": "2027-01-05T09:50:12Z", "user": "pwalsh", "host": "billing.kestrel-lab.example", "method": "GET", "status": 200}
{"time": "2027-01-05T13:44:51Z", "user": "jdoe", "host": "portal.lab.test.account-verify.example", "method": "GET", "status": 200}
EOF
# Write audit.jsonl: the FAKE mailbox audit log (sign-ins, rule changes)
cat > audit.jsonl <<'EOF'
{"time": "2026-12-18T16:05:31Z", "user": "pwalsh", "op": "Set-InboxRule", "object": "Leave cover", "ip": "10.20.30.17"}
{"time": "2027-01-05T07:55:12Z", "user": "jdoe", "op": "UserLoggedIn", "object": "", "ip": "10.20.30.52"}
{"time": "2027-01-05T08:02:44Z", "user": "mpatel", "op": "UserLoggedIn", "object": "", "ip": "10.20.30.41"}
{"time": "2027-01-05T08:31:10Z", "user": "mpatel", "op": "UserLoggedIn", "object": "", "ip": "198.51.100.40"}
{"time": "2027-01-05T08:34:22Z", "user": "mpatel", "op": "New-InboxRule", "object": ".", "ip": "198.51.100.40"}
{"time": "2027-01-05T08:35:01Z", "user": "mpatel", "op": "New-InboxRule", "object": "..", "ip": "198.51.100.40"}
{"time": "2027-01-05T08:41:37Z", "user": "mpatel", "op": "Consent to application", "object": "PDF Toolbox Pro", "ip": "198.51.100.40"}
{"time": "2027-01-05T14:10:05Z", "user": "jdoe", "op": "UserLoggedIn", "object": "", "ip": "10.20.30.52"}
EOF
# Write triage.py: groups reports that share a sender, a link host or an attachment hash (reads the messages as text only)
cat > triage.py <<'EOF'
#!/usr/bin/env python3
"""Cluster reported messages (FAKE) that share a sender address, a link host or an attachment SHA-256.
Reads queue.jsonl and the .eml files it lists as text: never follows links or opens attachments."""
import email, email.policy, hashlib, json, re
from urllib.parse import urlsplit

def defang(s):
    return s.replace('.', '[.]')

iocs = {}
for line in open('iocs.txt'):
    kind, value, note = line.rstrip('\n').split(' ', 2)
    iocs[value] = note
info = {}
for r in map(json.loads, open('queue.jsonl')):
    msg = email.message_from_binary_file(open(r['file'], 'rb'), policy=email.policy.default)
    keys, atts = {'sender ' + msg['From'].addresses[0].addr_spec.lower()}, set()
    for part in msg.walk():
        if part.is_multipart():
            continue
        if part.get_filename():
            digest = hashlib.sha256(part.get_payload(decode=True)).hexdigest()
            keys.add('sha256 ' + digest)
            atts.add('%s %s...' % (part.get_filename(), digest[:16]))
        elif part.get_content_type() == 'text/html':
            for url in re.findall(r'href="([^"]+)"', part.get_content()):
                keys.add('host ' + urlsplit(url).hostname)
    dmarc = re.search(r'dmarc=\w+', str(msg['Authentication-Results']))
    info[r['id']] = dict(r, keys=keys, atts=atts, msgid=msg['Message-ID'], dmarc=dmarc.group(0) if dmarc else 'dmarc=?')
parent = {i: i for i in info}               # union-find: reports that share any key join one cluster

def find(i):
    while parent[i] != i:
        i = parent[i]
    return i

first_seen = {}
for i, r in info.items():
    for k in r['keys']:
        if k in first_seen:
            parent[find(i)] = find(first_seen[k])
        else:
            first_seen[k] = i
groups = {}
for i in info:
    groups.setdefault(find(i), []).append(i)
clusters = {}
for n, ids in enumerate(sorted(groups.values(), key=lambda g: min(info[i]['time'] for i in g)), 1):
    rs = [info[i] for i in sorted(ids)]
    keys = set().union(*(r['keys'] for r in rs))
    vals = lambda kind: sorted(k.split(' ', 1)[1] for k in keys if k.startswith(kind + ' '))
    shared = sorted({k.split()[0] for k in keys if sum(k in r['keys'] for r in rs) > 1})
    known = ['%s (%s)' % (k.split()[0], iocs[k.split()[1]]) for k in sorted(keys) if k.split()[1] in iocs]
    cid = 'C%d' % n
    clusters[cid] = {'reports': [r['id'] for r in rs], 'reporters': sorted({r['reporter'] for r in rs}),
                     'opened': min(r['time'] for r in rs), 'msgids': sorted({r['msgid'] for r in rs}),
                     'senders': vals('sender'), 'hosts': vals('host'), 'sha256': vals('sha256')}
    print('%s  reports: %s' % (cid, ', '.join('%s %s' % (r['id'], r['reporter']) for r in rs)))
    print('    message-ids: ' + ' '.join(clusters[cid]['msgids']))
    print('    senders:     ' + ', '.join(map(defang, vals('sender'))))
    print('    link hosts:  ' + ', '.join(map(defang, vals('host'))))
    print('    attachments: ' + (', '.join(sorted(set().union(*(r['atts'] for r in rs)))) or 'none'))
    print('    auth:        ' + ', '.join(sorted({r['dmarc'] for r in rs})))
    print('    shared keys: ' + (', '.join(shared) or 'single report'))
    print('    known IOCs:  ' + ('; '.join(known) or 'none'))
json.dump(clusters, open('clusters.json', 'w'), indent=1)
print('%d reports, %d clusters -> clusters.json' % (len(info), len(clusters)))
EOF
# Cluster the reported messages
python3 triage.py
)
```
```text
C1  reports: r1 dana, r2 jlee, r4 jdoe
    message-ids: <9104.renew@account-verify.example> <9188.reminder@account-verify.example>
    senders:     it-helpdesk@account-verify[.]example, it-servicedesk@account-verify[.]example
    link hosts:  portal[.]lab[.]test[.]account-verify[.]example
    attachments: MFA_Renewal_Form.docm d3097912452f7794...
    auth:        dmarc=pass
    shared keys: host, sender, sha256
    known IOCs:  host (14.5 report-1.eml, 2026-11-03); sha256 (14.5 report-1.eml, 2026-11-03)
C2  reports: r3 pwalsh
    message-ids: <kls-2417@kestrel-lab.example>
    senders:     billing@kestrel-lab[.]example
    link hosts:  billing[.]kestrel-lab[.]example
    attachments: KLS-2417.pdf 73278c522fd2e62f...
    auth:        dmarc=pass
    shared keys: single report
    known IOCs:  none
4 reports, 2 clusters -> clusters.json
```

Two clusters. C1 holds three reports and two different messages: r4 came from a different sender with a different Message-ID, but it shares the link host and the attachment hash, so it joined. Both values match the indicators from [Analyzing a phishing report](../14_Logging_SIEM_and_security_operations/14-05_phishing-analysis.md) (Lesson 14.5): the November campaign is back. Every message passed DMARC, for `account-verify.example`. C2 is Pat's report of a Kestrel invoice: one report, passing DMARC under Kestrel's `p=reject`, nothing known. It is most likely legitimate, and Pat can confirm it out of band with Kestrel's known contact.

How `triage.py` chains reports: `parent` starts with every report as its own group. The first report to show a key owns it, and each later report holding the same key is joined to the owner's group; `find()` follows the joins to the group's root, so A-B-C chains end up together. Because any one shared key joins reports, a value that unrelated senders also use (a popular file-sharing host, say) would merge two campaigns. Read the `shared keys` line before you trust a cluster.

### Scope, purge and record

Now pivot, as in 16.2. The Message-IDs find every delivered copy in the mail log. The link host finds every visit in the proxy log. Each visitor's account then gets a 24-hour look in the audit log for sign-ins from a new address, new inbox rules, new consent grants and mail it sent. A phished account is often where rules and app grants come from.

A **message purge** is removing every delivered copy of a message from all recipients' mailboxes, found by Message-ID or similar properties, rather than relying on each person to delete it. Microsoft Defender for Office 365 takes these actions from Threat Explorer, Advanced hunting or an automated investigation, and offers soft delete, which users and admins can still recover, and hard delete, which admins can still recover with single-item recovery (an Exchange feature that keeps purged items for a retention period). An admin without the Search and Purge role can only queue an action for someone who has it to approve, and the history is kept in the Action center. A purge removes the lure; it does nothing about an account that has already been taken over, which is containment's job.

The scope ends in a response record: defanged indicators, the purge list and each action with an owner and a status.

### Worked example: scope cluster C1

`scope.py` reads the logs only. It writes `purge-C1.csv` and `response-C1.json` and changes nothing. `when()` turns each RFC 3339 time into a `datetime` (the `replace` swaps `Z` for `+00:00`, which `fromisoformat` needed before Python 3.11), and `day` is a `timedelta` of 24 hours, so `click <= t <= click + day` is the look-back window after the click. The purge list is a set of (Message-ID, mailbox) pairs, so a copy found twice counts once.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/mailbox
# Write scope.py: scopes one cluster over the logs (recipients, visits, next 24 hours), writes a purge list and a response record
cat > scope.py <<'EOF'
#!/usr/bin/env python3
"""Scope one cluster from triage.py over FAKE logs: recipients, link visits, what each visitor's account did
in the next 24 hours, a purge list and a response record. Usage: scope.py CLUSTER. Reads logs; changes nothing."""
import csv, datetime as dt, json, sys
cid = sys.argv[1]
c = json.load(open('clusters.json'))[cid]
mail, proxy, audit = ([json.loads(l) for l in open(f)] for f in ('maillog.jsonl', 'proxy.jsonl', 'audit.jsonl'))
when = lambda s: dt.datetime.fromisoformat(s.replace('Z', '+00:00'))
name = lambda addr: addr.split('@')[0]
day = dt.timedelta(hours=24)
got = [m for m in mail if m['msgid'] in c['msgids']]
rcpts = sorted({name(m['rcpt']) for m in got})
start = min(when(m['time']) for m in got)
print('%s: %d message-id(s) delivered to %d mailbox(es): %s' % (cid, len(c['msgids']), len(rcpts), ', '.join(rcpts)))
print('reported by %s; not reported by %s' % (', '.join(c['reporters']),
                                               ', '.join(r for r in rcpts if r not in c['reporters']) or 'nobody'))
visitors = {}
for p in proxy:
    if p['host'] in c['hosts'] and when(p['time']) >= start:
        visitors.setdefault(p['user'], []).append(p)
purge = {(m['msgid'], m['rcpt']) for m in got}
actions = []
for user, visits in sorted(visitors.items()):
    click = when(visits[0]['time'])
    posted = any(v['method'] == 'POST' for v in visits)
    print('%s visited the link host: %s' % (user, ', '.join('%s %s' % (v['method'], v['time'][11:19]) for v in visits)))
    known_ips = {a['ip'] for a in audit if a['user'] == user and when(a['time']) < click}
    after = [a for a in audit if a['user'] == user and click <= when(a['time']) <= click + day]
    new_ip = False
    for a in after:
        new = a['ip'] not in known_ips
        new_ip = new_ip or new
        print('  %s %s%s from %s%s' % (a['time'][11:19], a['op'], " '%s'" % a['object'] if a['object'] else '',
                                       a['ip'], '  NEW ADDRESS' if new else ''))
    sent = [m for m in mail if m['from'] == user + '@lab.test' and click <= when(m['time']) <= click + day]
    for msgid in sorted({m['msgid'] for m in sent}):
        copies = [m for m in sent if m['msgid'] == msgid]
        print('  %s sent %s "%s" to %s' % (copies[0]['time'][11:19], msgid, copies[0]['subject'],
                                           ', '.join(name(m['rcpt']) for m in copies)))
        purge |= {(m['msgid'], m['rcpt']) for m in copies}
    if posted or new_ip:
        actions.append('contain %s: reset password, revoke sessions, review sign-ins (jdoe)' % user)
        actions += ["remove inbox rule '%s' from %s (jdoe)" % (a['object'], user) for a in after if a['op'] == 'New-InboxRule']
        actions += ["revoke consent grant '%s' by %s (jdoe)" % (a['object'], user) for a in after if a['op'] == 'Consent to application']
    else:
        actions.append('confirm with %s by phone: visited, no form post, no new sign-in address (jlee)' % user)
if not visitors:
    print('nobody visited the link hosts')
actions.append('purge %d copies by message-id, soft delete, after jlee approves (jdoe)' % len(purge))
actions.append('block %d sender(s), %d link host(s), %d attachment hash(es) at gateway, proxy and EDR (jdoe)'
               % (len(c['senders']), len(c['hosts']), len(c['sha256'])))
actions.append('reply to reporters %s (jlee)' % ', '.join(c['reporters']))
with open('purge-%s.csv' % cid, 'w', newline='') as f:
    w = csv.writer(f, lineterminator='\n')
    w.writerow(['message_id', 'mailbox'])
    w.writerows(sorted(purge))
record = {'case': 'PHISH-%s-%s' % (c['opened'][:10], cid), 'opened': c['opened'], 'reports': c['reports'],
          'recipients': rcpts, 'visited': sorted(visitors), 'purge_rows': len(purge),
          'indicators': {k: [v.replace('.', '[.]') for v in c[k]] for k in ('senders', 'hosts')} | {'sha256': c['sha256']},
          'actions': [{'step': a, 'status': 'open'} for a in actions]}
json.dump(record, open('response-%s.json' % cid, 'w'), indent=1)
print('purge-%s.csv: %d rows; response-%s.json: case %s, %d actions:' % (cid, len(purge), cid, record['case'], len(actions)))
for a in actions:
    print('  - ' + a)
EOF
# Scope cluster C1
python3 scope.py C1
# Print a heading
echo '--- purge-C1.csv'
# Show the purge list scope.py wrote
cat purge-C1.csv
)
```
```text
C1: 2 message-id(s) delivered to 6 mailbox(es): dana, jdoe, jlee, lab-bench, mpatel, pwalsh
reported by dana, jdoe, jlee; not reported by lab-bench, mpatel, pwalsh
jdoe visited the link host: GET 13:44:51
  14:10:05 UserLoggedIn from 10.20.30.52
mpatel visited the link host: GET 08:19:40, POST 08:20:02
  08:31:10 UserLoggedIn from 198.51.100.40  NEW ADDRESS
  08:34:22 New-InboxRule '.' from 198.51.100.40  NEW ADDRESS
  08:35:01 New-InboxRule '..' from 198.51.100.40  NEW ADDRESS
  08:41:37 Consent to application 'PDF Toolbox Pro' from 198.51.100.40  NEW ADDRESS
  09:02:15 sent <c41.fwd@mail.lab.test> "Fwd: MFA renewal form" to dana, jdoe, jlee, pwalsh
purge-C1.csv: 10 rows; response-C1.json: case PHISH-2027-01-05-C1, 8 actions:
  - confirm with jdoe by phone: visited, no form post, no new sign-in address (jlee)
  - contain mpatel: reset password, revoke sessions, review sign-ins (jdoe)
  - remove inbox rule '.' from mpatel (jdoe)
  - remove inbox rule '..' from mpatel (jdoe)
  - revoke consent grant 'PDF Toolbox Pro' by mpatel (jdoe)
  - purge 10 copies by message-id, soft delete, after jlee approves (jdoe)
  - block 2 sender(s), 1 link host(s), 1 attachment hash(es) at gateway, proxy and EDR (jdoe)
  - reply to reporters dana, jdoe, jlee (jlee)
--- purge-C1.csv
message_id,mailbox
<9104.renew@account-verify.example>,dana@lab.test
<9104.renew@account-verify.example>,jlee@lab.test
<9104.renew@account-verify.example>,lab-bench@lab.test
<9104.renew@account-verify.example>,mpatel@lab.test
<9188.reminder@account-verify.example>,jdoe@lab.test
<9188.reminder@account-verify.example>,pwalsh@lab.test
<c41.fwd@mail.lab.test>,dana@lab.test
<c41.fwd@mail.lab.test>,jdoe@lab.test
<c41.fwd@mail.lab.test>,jlee@lab.test
<c41.fwd@mail.lab.test>,pwalsh@lab.test
```

Six mailboxes got the external messages and three people reported them. Maya opened the page at 08:19:40 and posted the form 22 seconds later. Eleven minutes after that her account signed in from 198.51.100.40, an address it had never used, created the two rules found in the first section, consented to PDF Toolbox Pro and sent an internal lure to four colleagues. One click produced three ways back in: her credentials, the rules and the app grant. A password reset closes only the first, which is why the actions list each one separately.

Joe also visited the page but never posted, and his only later sign-in came from his usual address. That is not proof he is safe, so Jordan confirms with him by phone. The purge list has 10 rows because it includes the internal message from `mpatel`'s account. That is a teaching shortcut: `scope.py` adds every message a visitor's account sent in the 24 hours after the click, without checking what it is. A real responder opens each one first, or a compromised user's normal work mail gets purged too. Nobody reported the internal message from `mpatel`'s account, and nobody reported anything from the lab-bench shared mailbox, which no one owns personally.

These logs are made up and simplified. They do not show how the sign-in passed MFA, if it did; a password plus a stolen session, as in the AitM phishing in [Session theft and network interception](../12_Threats_attacks_and_threat_modeling/12-03_session-theft.md) (Lesson 12.3), would look the same here.

The picture puts the scope's audit lines in time order and pairs each path the attacker opened with the action that closes it.

![The C1 chain from the scope worked example, in time order on January 5, 2027 (UTC). Two lure messages from account-verify.example reached six mailboxes and three people reported them. Maya opened the lure page at 08:19:40 and posted the form at 08:20:02. From 198.51.100.40, an address the account had never used, the account signed in at 08:31:10, created inbox rule '.' at 08:34:22, which hides mail with invoice, phish or suspicious in RSS Feeds and marks it read, created rule '..' at 08:35:01, which redirects mail to m.patel.files@example.net, consented to PDF Toolbox Pro at 08:41:37, and at 09:02:15 sent an internal lure to dana, jdoe, jlee and pwalsh. A password reset closes only the credentials; the two rules and the consent grant each need their own action, and the purge list grows to 10 rows](assets/25-04-chain.svg)

### Check your understanding

5. r4 had a different sender and Message-ID from r1. What put it in C1, and what would clustering by sender alone have missed?
6. A colleague asks why C1's purge list has 10 rows when the external messages reached only 6 mailboxes. Explain it.

## Finding every copy with a content search

### The problem

`scope.py` built C1's purge list from the mail log: who a message was delivered to. A log of deliveries can't say what a mailbox holds now. It doesn't know about the copy of Maya's internal lure that sits in her own Sent Items, and it only finds what you already have a Message-ID for. Before anything is purged, and before anyone writes to the supplier about money, the team needs to ask the mailboxes themselves: which items match, where are they, and what else is there that nobody reported?

### Search in Microsoft Purview eDiscovery

In Microsoft 365 that question is a **content search**: a search in Microsoft Purview eDiscovery that finds content where it is stored, email, documents and chats, across Exchange Online mailboxes, SharePoint sites, OneDrive accounts, Teams and Microsoft 365 Groups. Microsoft's eDiscovery pages say searches live in cases, and that every content search sits in one case named *Content search*; the old Content Search page of the classic experience is retired. Both the admins and the users working with eDiscovery cases need a Microsoft 365 E3 or E5 license, and the searcher needs eDiscovery permissions in Purview.

A search has data sources (mailboxes, sites, or users, which bring their mailboxes and sites with them) and a query, built in the condition builder or typed in the **Keyword Query Language (KeyQL)**, as in Microsoft's example `from:"Sara Davis" subject:reorganization`. The rules that catch people out, from Microsoft's search and condition builder pages:

- Keyword searches are always case-insensitive, and the time zone for every search is UTC.
- Only prefix wildcards work: `bank*` finds bank, banks and banking. `*bank` and `*bank*` aren't supported.
- An empty keyword condition returns all content in the selected sources, not none.
- Several values in one condition are joined by OR; a condition is joined to the keywords by AND. Dates take `property>date`, `property<date` or `date..date`.
- Participants means every people field, From, To, Cc and Bcc, so `participants:` finds a domain whichever side of the message it is on.

Before acting, look: **Statistics** gives estimates by location, and **Sample** pulls a representative set of items to read. Then the results go to a review set for closer work, or are exported. Purging what a search found is a separate, permissioned action, the soft or hard delete from the third section, and a hold that keeps items from being deleted is set in the case's hold policies.

### Worked example: ask the mailboxes

`ksearch.py` models the lab's six mailboxes from the delivery log, plus a Sent Items copy for each message a `lab.test` account sent, and runs a small subset of KeyQL over them. It reads files and changes nothing. The rules above, prefix-only wildcards and an empty query returning everything, are built in.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale and UTC, as in the other blocks
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/mailbox
# Write ksearch.py: a teaching model of a content search over the lab's mailboxes, with a small subset of KeyQL
cat > ksearch.py <<'EOF'
#!/usr/bin/env python3
"""A teaching model of an eDiscovery content search over FAKE mailboxes, not Microsoft Purview.
Builds each mailbox from maillog.jsonl (Inbox for recipients, Sent Items for lab.test senders), then runs a query
in a small subset of KeyQL:
  property:value  property:"a phrase"  property:prefix*  property>=DATE  property<=DATE  property:DATE..DATE
  AND  OR  NOT  ( )      properties: participants, from, to, subject, sent, received; a bare word searches subject and body
Usage: ksearch.py 'QUERY' [--preview]. Reads files only."""
import json, re, sys
BODY = {'<9104.renew@account-verify.example>': 'Your MFA expires today. Renew at the portal.',
        '<9188.reminder@account-verify.example>': 'Last reminder: renew your MFA before 17:00.',
        '<c41.fwd@mail.lab.test>': 'Can everyone renew using this form? IT says today.',
        '<kls-2417@kestrel-lab.example>': 'Please find invoice KLS-2417 attached.',
        '<wk2-plan@mail.lab.test>': 'Draft plan for week 2 attached.',
        '<d7.bank@example.net>': 'Kestrel has moved banks. Pay all open invoices to the new account below.'}
items = []
for m in map(json.loads, open('maillog.jsonl')):
    items.append(dict(m, mailbox=m['rcpt'], folder='Inbox'))
    if m['from'].endswith('@lab.test') and not any(i['mailbox'] == m['from'] and i['msgid'] == m['msgid'] for i in items):
        items.append(dict(m, mailbox=m['from'], folder='Sent Items'))   # one Sent Items copy per message
def words(s):
    return re.findall(r'[a-z0-9]+', s.lower())
def match_text(text, v):
    if v.startswith('*'):
        sys.exit('query rejected: only prefix wildcards (word*) are supported, not *word or *word*')
    w = words(text)
    if v.endswith('*'):
        return any(x.startswith(v[:-1].lower()) for x in w)
    p = words(v)
    return any(w[i:i + len(p)] == p for i in range(len(w)))
def match_addr(addrs, v):
    v = v.lower()
    return any(a == v or a.split('@')[1] == v for a in addrs)
def test(it, tok):
    m = re.fullmatch(r'(\w+)(:|>=|<=)(.+)', tok)
    if not m:
        return match_text(it['subject'] + ' ' + BODY[it['msgid']], tok)
    prop, op, v = m.group(1).lower(), m.group(2), m.group(3).strip('"')
    if prop in ('sent', 'received'):
        d = it['time'][:10]
        if '..' in v:
            lo, hi = v.split('..')
            return lo <= d <= hi
        return d >= v if op == '>=' else d <= v if op == '<=' else d == v
    if prop == 'subject':
        return match_text(it['subject'], v)
    addrs = {'from': [it['from']], 'to': [it['rcpt']], 'participants': [it['from'], it['rcpt']]}[prop]
    return match_addr(addrs, v)
def parse(toks):
    def expr(i):
        left, i = term(i)
        while i < len(toks) and toks[i] == 'OR':
            right, i = term(i + 1)
            left = (lambda a, b: lambda it: a(it) or b(it))(left, right)
        return left, i
    def term(i):
        left, i = factor(i)
        while i < len(toks) and toks[i] == 'AND':
            right, i = factor(i + 1)
            left = (lambda a, b: lambda it: a(it) and b(it))(left, right)
        return left, i
    def factor(i):
        if toks[i] == 'NOT':
            f, i = factor(i + 1)
            return (lambda it: not f(it)), i
        if toks[i] == '(':
            f, i = expr(i + 1)
            return f, i + 1
        t = toks[i]
        return (lambda it: test(it, t)), i + 1
    f, end = expr(0)
    if end != len(toks):
        sys.exit('query rejected near %r: join terms with AND or OR' % toks[end])
    return f
q = sys.argv[1]
toks = re.findall(r'\w+(?::|>=|<=)"[^"]*"|"[^"]*"|[()]|[^\s()]+', q)
hits = [it for it in items if parse(toks)(it)] if toks else items      # an empty query returns everything
print('Query: %s' % (q or '(empty)'))
print('%d item(s) in %d mailbox(es) of %d items searched' % (len(hits), len({h['mailbox'] for h in hits}), len(items)))
for mb in sorted({h['mailbox'] for h in hits}):
    print('  %-20s %s' % (mb, ', '.join('%s %s' % (f, sum(1 for h in hits if h['mailbox'] == mb and h['folder'] == f))
                                       for f in sorted({h['folder'] for h in hits if h['mailbox'] == mb}))))
if '--preview' in sys.argv:
    for h in hits:
        print('  %s %-18s %-10s %s "%s"' % (h['time'][:16], h['mailbox'], h['folder'], h['msgid'], h['subject']))
EOF
# The lures, by the sending domain: which mailboxes hold them now
python3 ksearch.py 'participants:account-verify.example'
# The internal lure, by its subject words: the mail log knows the deliveries, the mailboxes also hold the sender's copy
python3 ksearch.py 'subject:"MFA renewal" AND from:mpatel@lab.test' --preview
# Money mail in the two days after the click, with prefix wildcards: bank, banks, invoice, invoices
python3 ksearch.py '(subject:bank* OR subject:invoice*) AND received:2027-01-05..2027-01-06' --preview
# The same words with a wildcard in front, which content search does not support
python3 ksearch.py 'subject:*bank*' 2>&1 || true
)
```

Expected result:

```text
Query: participants:account-verify.example
6 item(s) in 6 mailbox(es) of 16 items searched
  dana@lab.test        Inbox 1
  jdoe@lab.test        Inbox 1
  jlee@lab.test        Inbox 1
  lab-bench@lab.test   Inbox 1
  mpatel@lab.test      Inbox 1
  pwalsh@lab.test      Inbox 1
Query: subject:"MFA renewal" AND from:mpatel@lab.test
5 item(s) in 5 mailbox(es) of 16 items searched
  dana@lab.test        Inbox 1
  jdoe@lab.test        Inbox 1
  jlee@lab.test        Inbox 1
  mpatel@lab.test      Sent Items 1
  pwalsh@lab.test      Inbox 1
  2027-01-05T09:02 dana@lab.test      Inbox      <c41.fwd@mail.lab.test> "Fwd: MFA renewal form"
  2027-01-05T09:02 mpatel@lab.test    Sent Items <c41.fwd@mail.lab.test> "Fwd: MFA renewal form"
  2027-01-05T09:02 jdoe@lab.test      Inbox      <c41.fwd@mail.lab.test> "Fwd: MFA renewal form"
  2027-01-05T09:02 jlee@lab.test      Inbox      <c41.fwd@mail.lab.test> "Fwd: MFA renewal form"
  2027-01-05T09:02 pwalsh@lab.test    Inbox      <c41.fwd@mail.lab.test> "Fwd: MFA renewal form"
Query: (subject:bank* OR subject:invoice*) AND received:2027-01-05..2027-01-06
3 item(s) in 2 mailbox(es) of 16 items searched
  jdoe@lab.test        Inbox 1
  pwalsh@lab.test      Inbox 2
  2027-01-05T09:47 pwalsh@lab.test    Inbox      <kls-2417@kestrel-lab.example> "Invoice KLS-2417 for December calibration"
  2027-01-06T07:58 pwalsh@lab.test    Inbox      <d7.bank@example.net> "Updated bank details for Kestrel invoices"
  2027-01-06T07:58 jdoe@lab.test      Inbox      <d7.bank@example.net> "Updated bank details for Kestrel invoices"
query rejected: only prefix wildcards (word*) are supported, not *word or *word*
```

The first search agrees with the scope: six copies of the two external lures, one in each mailbox, none moved or deleted yet. The second is where the mailboxes know more than the log. Four deliveries of the internal lure, and a fifth copy in Maya's Sent Items, which `purge-C1.csv` doesn't list. Purge by the list and the lure stays in the compromised account, where the attacker can send it again.

The third search wasn't about the lures at all. A KLS-2417 invoice from Kestrel reached Pat at 09:47 on January 5, and at 07:58 the next morning "Updated bank details for Kestrel invoices" reached Pat and Joe from `example.net`, not Kestrel's own domain. It is in the search because the query asked about money, not because any log tied it to C1, and nobody reported it. That is business email compromise in the making, and a call to Kestrel on a number already on file is worth more than any purge. Searching the attacker's working day by topic, and not only by indicator, is what found it. The last query shows the limit: a leading wildcard is refused here, and in Purview it isn't supported.

### Check your understanding

7. The purge list has 10 rows and the content search for the internal lure found 5 items. Which item is in the search but not in the purge list, and why does it matter for containment?
8. A teammate's search for the lures returns every item in every mailbox. What is the likeliest mistake, and how do you check before sending anything to a review set or a purge?

## Common mistakes

**Resetting the password and calling it done.** Inbox rules, delegate grants and consent grants all survive a password reset. Check the audit log for each and remove them by name.

**Approving an exception with no end date, or never rechecking it.** Joe's forward and Jordan's Full Access were approved once and outlived the reason. An approval needs an expiry and a review that compares it with the live setting.

**Treating a DMARC pass as a safety verdict.** The C1 messages passed for the attacker's own domain. Authentication tells you who sent a message, not whether to trust it.

**Clustering reports by sender only.** Campaigns rotate senders and subjects. Link hosts and attachment hashes tie the waves together.

**Anonymous links to anything above Public.** If a recipient needs sensitive data, use a specific-people link with an expiry and an approval.

## Try it

This exercise takes about 30 minutes. Every part runs in `~/m25lab/mailbox` after all five worked examples have run in order, and needs no install, no sudo and no network. If a part stops with `No such file or directory` or `FileNotFoundError`, a file from a worked example is missing: rerun the worked examples' blocks in order (they rewrite their own files, so repeating them is safe). Parts 1, 2 and 5 write labeled copies (`export-off.json`, `sharing-fixed.json`, `export-contained.json`) and never change the originals.

**Part 1: Turn external forwarding Off on a copy**

Purpose: see what the outbound spam policy's forwarding setting changes, and what it leaves for you to clean up.

Do: Pat wants automatic external forwarding turned `Off`. Run the block, which reviews a copy of the export with that setting. Which findings change, and which approved setting would break?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/mailbox
# Write export-off.json: a copy of the export with AutoForwardingMode set to Off
python3 - <<'PY'
import json
x = json.load(open('export.json'))
x['outbound_spam_policy']['AutoForwardingMode'] = 'Off'
json.dump(x, open('export-off.json', 'w'), indent=1)
PY
# Review the copy; keep only the policy line, external forwards, hiding rules and the findings count
python3 mbxreview.py 2027-01-06 export-off.json | grep -E 'AutoForwarding|external|hides|findings'
)
```
```text
as of 2027-01-06, AutoForwardingMode=Off
HIGH  rule 'Personal copy'     jdoe@lab.test       ForwardTo jdoe.home@example.net (external), approval A-112 expired 2026-12-31; policy Off: bounces with 5.7.520
HIGH  rule '.'                 mpatel@lab.test     hides mail with ['invoice', 'phish', 'suspicious']: RSS Feeds, mark read
HIGH  rule '..'                mpatel@lab.test     RedirectTo m.patel.files@example.net (external), no approval; policy Off: bounces with 5.7.520
OK    mailbox forwarding       lab-bench@lab.test  -> bench-pager@example.net (external), approved A-118 until 2027-06-30; policy Off: bounces with 5.7.520
findings: HIGH=4, MED=1, INFO=2, OK=6
```

Expected: the first line reads `AutoForwardingMode=Off` with no warning in brackets, the three external forwards gain `policy Off: bounces with 5.7.520`, the hiding rule "." is still HIGH, and the last line still reads `findings: HIGH=4, MED=1, INFO=2, OK=6`.

If it differs: if the counts differ, `export.json` was changed; rerun the first worked example's block to rewrite it, then run this part again. If nothing prints at all, `export-off.json` was not written; check that `export.json` and `mbxreview.py` exist.

**Part 2: Review Dana's replacement link**

Purpose: judge whether a narrower link is enough, using the reviewer's rules for labels and approvals.

Do: Dana replaces the anonymous link on `research/studies/` with a view-only link for the ethics board that expires on February 5. Run the block, which reviews a changed copy of the record. Is it fixed?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/mailbox
# Write sharing-fixed.json: a copy where the research/studies/ link is view-only for the ethics board, expiring February 5
python3 - <<'PY'
import json
s = json.load(open('sharing.json'))
s[0].update(scope='users', type='view', expires='2027-02-05', recipients=['ethics-board@example.net'], created='2027-01-06')
json.dump(s, open('sharing-fixed.json', 'w'), indent=1)
PY
# Review the changed copy; keep the research/studies/ finding and the line after it (-A1)
python3 collab-review.py 2027-01-06 sharing-fixed.json | grep -A1 'research/studies/ '
)
```
```text
HIGH  link  research/studies/ [Restricted]
      specific people ethics-board@example.net, view, expires 2027-02-05, no approval
```

Expected: two lines, `HIGH  link  research/studies/ [Restricted]` and `specific people ethics-board@example.net, view, expires 2027-02-05, no approval`.

If it differs: if the second line still says `anyone with the link`, the copy was not written; check that `sharing.json` exists (the third worked example writes it). If nothing prints, the item name in `sharing.json` was changed; rerun the third worked example's block.

**Part 3: Triage and scope a new report**

Purpose: run the whole response path, from a new report to a purge list and a response record, on a message that is not a credential lure.

Do: a new report arrives on January 6: Pat forwards a message about Kestrel's bank details. Run the block, which adds it to the queue, triages it and scopes its cluster. Which kind of attack is it, and why does `nobody visited the link hosts` not settle it?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/mailbox
# Write r5.eml: a new FAKE reported message
cat > reported/r5.eml <<'EOF'
Received: from smtp.example.net (smtp.example.net [192.0.2.61])
	by mx1.lab.test; Wed, 6 Jan 2027 07:58:38 +0000
Authentication-Results: mx1.lab.test; spf=pass smtp.mailfrom=example.net;
 dkim=none; dmarc=none header.from=example.net
From: "Kestrel Lab Services" <accounts@example.net>
Reply-To: <kestrel.accounts@example.net>
To: undisclosed-recipients:;
Subject: Updated bank details for Kestrel invoices
Date: Wed, 6 Jan 2027 07:58:35 +0000
Message-ID: <d7.bank@example.net>
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

<p>Our bank details have changed. Use the new account for all Kestrel invoices:
<a href="https://pay.example.net/kestrel/update">https://billing.kestrel-lab.example/bank</a></p>
EOF
# Add pwalsh's report of r5 to the end of the queue (>> appends)
echo '{"id": "r5", "reporter": "pwalsh", "time": "2027-01-06T08:20:41Z", "file": "reported/r5.eml"}' >> queue.jsonl
# Cluster again and print from cluster C3 to the end (sed -n prints only that range)
python3 triage.py | sed -n '/^C3/,$p'
# Scope cluster C3
python3 scope.py C3
)
```
```text
C3  reports: r5 pwalsh
    message-ids: <d7.bank@example.net>
    senders:     accounts@example[.]net
    link hosts:  pay[.]example[.]net
    attachments: none
    auth:        dmarc=none
    shared keys: single report
    known IOCs:  none
5 reports, 3 clusters -> clusters.json
C3: 1 message-id(s) delivered to 2 mailbox(es): jdoe, pwalsh
reported by pwalsh; not reported by jdoe
nobody visited the link hosts
purge-C3.csv: 2 rows; response-C3.json: case PHISH-2027-01-06-C3, 3 actions:
  - purge 2 copies by message-id, soft delete, after jlee approves (jdoe)
  - block 1 sender(s), 1 link host(s), 0 attachment hash(es) at gateway, proxy and EDR (jdoe)
  - reply to reporters pwalsh (jlee)
```

Expected: a new cluster `C3` holding only r5, with `dmarc=none`, delivered to Joe and Pat, `nobody visited the link hosts`, and `purge-C3.csv: 2 rows` with 3 actions.

If it differs: the block appends r5 to `queue.jsonl` with `>>`, so running it twice adds a second r5 line; `triage.py` keeps one entry per report ID, so the output stays the same. If `scope.py` stops with `KeyError: 'C3'`, the r5 line is missing from `queue.jsonl` (rerunning the fourth worked example's block rewrites the queue without it): run this part again. To start clean, rerun the fourth and fifth worked examples' blocks.

**Part 4: Write the removal note for Research Backup Helper**

Purpose: practice the reviewer's decision and writing, not only the tool run.

Do: using only the `collab-review.py` output from the third worked example and `approvals.json`, write a note of four to six sentences to Pat saying why Research Backup Helper's current grant must be removed. Include what the app holds and what kind of permission it is, what approval A-121 covers, who granted it and when, your decision and who carries it out, and one sentence on what this teaching model's HIGH does and does not prove about a real tenant. No command is needed.

Expected: your note names the application permissions `Files.Read.All` and `Mail.Read`, says they reach every file and every mailbox with no user signed in, cites A-121 as covering only `Sites.Selected`, gives Joe's admin consent at 15:22:48 UTC on December 10, 2026, decides to remove the two permissions (keeping `Sites.Selected` for named sites only if the backup is still needed), and says the model compared a FAKE record with approvals and proves nothing about what the app actually read.

If it differs: compare your note with the sample answer under Check your answers. Remove any fact that is not in the output or in `approvals.json`, such as a claim that the app read files.

**Part 5: Preserve the rules before anyone removes them**

Purpose: treat Maya's two rules as evidence before containment changes them, and write down what the record supports and what it does not.

Do: the response record says `remove inbox rule '.' from mpatel` and `remove inbox rule '..' from mpatel`. Once a rule is removed, the mailbox no longer shows what it did, so apply "Preserve, then pull" from [Analyzing a phishing report](../14_Logging_SIEM_and_security_operations/14-05_phishing-analysis.md) (Lesson 14.5) to a setting instead of a message, and keep the record that [Handling evidence you can defend](../17_Digital_forensics/17-01_evidence-handling.md) (Lesson 17.1) calls provenance: source, collector, time and hash.

Run the block. It copies each of Maya's rules out of `export.json` with every field as found, copies the audit lines for her rule operations without altering them, writes an acquisition record and a SHA-256 list for the two sources and the three new files, prints who created each rule, when in UTC and from which address, and counts what the mail log shows the rules could have acted on. Only after the hashes verify does it log the removal as a containment action, with what to watch afterward, against a labeled copy (`export-contained.json`). The block uses the case's clock (January 6, 2027); on a real collection the time comes from `date -u +%Y-%m-%dT%H:%M:%SZ` at the moment you collect.

Then write an evidence note of five to seven sentences for the incident record in three labeled groups: Observed (only what the files show), Inferred (what you conclude and how sure you are) and Not established.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/mailbox
# Make the evidence folder for case C1
mkdir -p evidence-C1
# Collect mpatel's rules and their audit lines as found, write the acquisition record and SHA-256 list, print who made each rule and when
python3 - <<'PY'
import csv, hashlib, json
WHO, WHEN = 'jlee', '2027-01-06T09:05:00Z'   # the case's clock; on a real collection: date -u +%Y-%m-%dT%H:%M:%SZ
RULE_OPS = ('New-InboxRule', 'Set-InboxRule', 'UpdateInboxRules', 'Remove-InboxRule')
x = json.load(open('export.json'))
items = [('export.json', 'admin export of ' + x['exported'], 'whole file as collected'),
         ('audit.jsonl', 'audit log', 'whole file as collected')]
rules = [r for r in x['inbox_rules'] if r['MailboxOwnerId'] == 'mpatel@lab.test']
for n, r in enumerate(rules, 1):                       # one file per rule: every field, in the export's order
    name = 'evidence-C1/rule-mpatel-%d.json' % n
    open(name, 'w').write(json.dumps(r) + '\n')
    items.append((name, 'export.json inbox_rules', 'one record copied out, nothing dropped'))
audit = [(l, json.loads(l)) for l in open('audit.jsonl')]
changes = [(l, a) for l, a in audit if a['user'] == 'mpatel' and a['op'] in RULE_OPS]
open('evidence-C1/audit-rule-changes.jsonl', 'w').writelines(l for l, a in changes)   # the log's own lines, unaltered
items.append(('evidence-C1/audit-rule-changes.jsonl', 'audit.jsonl', 'lines for mpatel with a rule operation'))
sha = lambda name: hashlib.sha256(open(name, 'rb').read()).hexdigest()
with open('acquired-C1.csv', 'w', newline='') as f:
    w = csv.writer(f, lineterminator='\n')
    w.writerow(['item', 'file', 'source', 'collector', 'time', 'tool', 'sha256'])
    w.writerows(['C1-%d' % n, name, source, WHO, WHEN, tool, sha(name)] for n, (name, source, tool) in enumerate(items, 1))
open('evidence-C1.sha256', 'w').writelines('%s  %s\n' % (sha(name), name) for name, source, tool in items)
print('collected by %s at %s: %d files -> acquired-C1.csv, evidence-C1.sha256' % (WHO, WHEN, len(items)))
for r in rules:
    made = [a for l, a in changes if a['object'] == r['Name'] and a['op'] == 'New-InboxRule']
    later = [a for l, a in changes if a['object'] == r['Name'] and a['op'] != 'New-InboxRule']
    for a in made:
        print('rule %-4r created %s by %s from %s, client %s; later changes on record: %d'
              % (r['Name'], a['time'], a['user'], a['ip'], a.get('client', 'not recorded'), len(later)))
first = min(a['time'] for l, a in changes)
mail = [json.loads(l) for l in open('maillog.jsonl')]
mine = [m for m in mail if m['rcpt'] == 'mpatel@lab.test']
print('mail log, deliveries to mpatel: %d before %s, %d from then to the last line (%s)'
      % (sum(m['time'] < first for m in mine), first, sum(m['time'] >= first for m in mine), mail[-1]['time']))
PY
# Show the SHA-256 list
cat evidence-C1.sha256
# Recheck every file against its listed hash (-c checks)
sha256sum -c evidence-C1.sha256
# Only now: remove mpatel's rules in a labeled copy (export-contained.json) and log the containment action with what to watch
python3 - <<'PY'
import json
x = json.load(open('export.json'))
x['inbox_rules'] = [r for r in x['inbox_rules'] if r['MailboxOwnerId'] != 'mpatel@lab.test']
json.dump(x, open('export-contained.json', 'w'), indent=1)
action = {'time': '2027-01-06T09:20:00Z', 'case': 'PHISH-2027-01-05-C1', 'by': 'jdoe', 'approved_by': 'jlee',
          'action': "remove inbox rules '.' and '..' from mpatel@lab.test, in the same window as his password reset, "
                    "session revocation and the PDF Toolbox Pro consent revocation",
          'evidence': 'acquired-C1.csv items C1-1 to C1-5; evidence-C1.sha256 verified before removal',
          'watch': ['a new inbox rule or forwarding address on mpatel@lab.test', 'a new app consent by mpatel',
                    'a sign-in by mpatel from 198.51.100.40 or another new address',
                    'the same three signs on dana, jdoe, jlee and pwalsh, who got his 09:02 message'],
          'status': 'done on export-contained.json, a labeled copy; no real mailbox'}
open('actions-C1.jsonl', 'w').write(json.dumps(action) + '\n')
print('logged: %s %s by %s, approved by %s; watch %d signs' % (action['time'], action['action'].split(',')[0],
                                                               action['by'], action['approved_by'], len(action['watch'])))
PY
# Review the contained copy; keep mpatel's lines and the findings count
python3 mbxreview.py 2027-01-06 export-contained.json | grep -E 'mpatel|findings'
)
```
```text
collected by jlee at 2027-01-06T09:05:00Z: 5 files -> acquired-C1.csv, evidence-C1.sha256
rule '.'  created 2027-01-05T08:34:22Z by mpatel from 198.51.100.40, client not recorded; later changes on record: 0
rule '..' created 2027-01-05T08:35:01Z by mpatel from 198.51.100.40, client not recorded; later changes on record: 0
mail log, deliveries to mpatel: 1 before 2027-01-05T08:34:22Z, 0 from then to the last line (2027-01-06T07:58:40Z)
9ef91acd0fe02b7e00901f70d702c5051915cf39e6f5849d3278433621f00572  export.json
7d82b93e5ecd0165deda2c648997ae442f8d828b0794f2341c7dc58a6dd5df3a  audit.jsonl
2928ff5a14d599d311efea611c3ebf3b3c06264e38dc98fa1c65d4956ee2386a  evidence-C1/rule-mpatel-1.json
6bc894b83d41b1056a166aee41ef4fd245f760a4afeb2554331f8b9768c9511d  evidence-C1/rule-mpatel-2.json
786e8c006996455d36e191860e184acb306c7ce512d3cb7a9dbf01c154e8d3e3  evidence-C1/audit-rule-changes.jsonl
export.json: OK
audit.jsonl: OK
evidence-C1/rule-mpatel-1.json: OK
evidence-C1/rule-mpatel-2.json: OK
evidence-C1/audit-rule-changes.jsonl: OK
logged: 2027-01-06T09:20:00Z remove inbox rules '.' and '..' from mpatel@lab.test by jdoe, approved by jlee; watch 4 signs
HIGH  send_as                  lab-bench@lab.test  mpatel@lab.test, no approval
findings: HIGH=2, MED=1, INFO=2, OK=6
```

Expected: `5 files` collected by Jordan at `2027-01-06T09:05:00Z`; both rules created by Maya from `198.51.100.40`, at `08:34:22Z` and `08:35:01Z` on January 5, with `client not recorded` and `later changes on record: 0`; `1 before` and `0 from then` in the mail log; five hashes (the first rule's begins `2928ff5a`) and five `OK` lines; one `logged:` line; then Maya's only remaining finding, `send_as` on lab-bench, and `findings: HIGH=2, MED=1, INFO=2, OK=6`. Your note keeps the three groups apart and claims nothing the files do not show.

If it differs: if a hash differs, a source file is not the one the worked examples write; rerun the first and fourth worked examples' blocks, then this part (it rewrites its own files, so repeating it is safe). If `sha256sum` prints `FAILED`, the block stops there and logs no removal, which is the point of the order. If the last line still reads `HIGH=4`, `export-contained.json` was not written. Compare your note with the sample answer under Check your answers, and move any sentence that says who or why out of Observed.

## Summary

- Inbox rules and mailbox forwarding move mail without anyone sending it; attackers use them to copy mail out and to hide warnings in folders such as RSS.
- The outbound spam policy's automatic forwarding setting is the main switch for external automatic forwarding (remote domains and mail flow rules can also block it); set it to On or Off explicitly.
- Full Access reads, Send as sends invisibly, Send on Behalf sends visibly; every grant needs an owner, an approval with an end date and a review.
- An anonymous sharing link works for anyone who has the URL; keep it to Public items and give it an expiry.
- Delegated permissions are capped by the user's access; application permissions reach the whole tenant and need an admin.
- An illicit consent grant survives password resets and MFA; revoke the grant and remove the app.
- Cluster reports by sender, link host and attachment hash, pivot to recipients, visits and the visitor's account, then purge and record every action with an owner.
- A content search asks the mailboxes, not the log: it found the internal lure's copy in Maya's Sent Items, which the purge list missed, and the unreported bank details message. KeyQL is case-insensitive, runs in UTC and takes prefix wildcards only.

### Key terms

- **Inbox rule:** a condition and action stored in a mailbox that the mail server applies to every arriving message, such as moving, deleting, marking as read, forwarding or redirecting it.
- **Mailbox delegation:** granting another account rights over a mailbox, so it can read the mailbox or send from it without the owner's password.
- **Send as:** a mailbox permission that lets a delegate send messages that appear to come directly from the mailbox, with nothing showing who really sent them.
- **Anonymous sharing link:** a link to a file or folder that works for anyone who has it, with no sign-in, so access cannot be tied to a person.
- **OAuth consent:** the approval, by a user for their own data or by an administrator for the organization, that lets an app hold a set of permissions until someone revokes it.
- **Illicit consent grant:** an attack in which someone tricks a user or administrator into consenting to an app the attacker controls, giving it access to mail or files without the account's password.
- **Message purge:** removing every delivered copy of a message from all recipients' mailboxes, found by Message-ID or similar properties, rather than relying on each person to delete it.
- **Content search:** A search in Microsoft Purview eDiscovery that finds email, documents and chats where they are stored, across mailboxes, sites and Teams, with a keyword query in KeyQL or the condition builder.

## Check your answers

1. **Its approval expired.** A-112 ended on December 31, 2026, and the rule kept forwarding to an outside address, because nothing removes a rule when its approval ends. Close it by removing the rule (or getting a new dated approval if the need is real), and by setting automatic external forwarding to `Off` so an unapproved forward cannot work at all.
2. **Full Access reads; Send as sends.** Full Access opens the mailbox but cannot send from it. Send as sends messages that look exactly like Dana's own; Send on Behalf would show "on behalf of" to recipients.
3. **The difference is delegated versus application.** PDF Toolbox Pro's delegated `Files.Read.All` reaches only files Maya can read. Research Backup Helper's application `Files.Read.All` works with no user and reaches every file in the tenant, which is why only an admin could grant it.
4. **Yes; revoke the grant.** The app holds its own consent grant, which Microsoft's playbook says a password reset or MFA does not stop. Revoke the grant and remove the app, then check the audit log for other consents from the same address.
5. **The link host and the attachment hash.** r4 shared both with r1, so it joined C1 even though the sender address and Message-ID differed. Clustering by sender alone would have left r4 as a separate case and missed that Joe and Pat also received the second wave.
6. **The compromised account sent its own lure.** The two external messages made 6 rows; the internal "Fwd: MFA renewal form" that `mpatel`'s account sent at 09:02 added 4 more, to Dana, Joe, Jordan and Pat. A purge built only from the reported Message-IDs would have missed them.

7. **Maya's own Sent Items copy of the internal lure.** The purge list came from deliveries, and a sender's copy is never delivered. Left there, the lure is still in the account the attacker used, ready to send again, so the purge has to include it.
8. **An empty keyword condition, or a query that didn't parse as meant.** Microsoft's search page says an empty keyword condition returns everything in the selected sources. Check the statistics first: a count close to the number of items searched, spread evenly over every mailbox, is the sign. Then read a sample before anything goes to a review set or a purge.

**Try it answers.**

1. The run printed `AutoForwardingMode=Off` and added `policy Off: bounces with 5.7.520` to the three external forwards, while the hiding rule "." stayed HIGH and the counts did not change. **The policy stops external copies; it does not remove rules that hide mail, and the reviewer still lists every rule to clean up.** The approved lab-bench pager forward would bounce too, so the approval and the technical setting have to agree before the switch, or an approved path breaks.
2. The run printed `HIGH` with `specific people ethics-board@example.net, view, expires 2027-02-05, no approval`. **Better, not fixed.** The link now needs a sign-in, cannot be edited through and ends on a date, but Restricted data still goes outside with no approval; A-115 covers only `s1-summary.xlsx`. Dana should ask whether the board needs the raw folder at all, and Pat approves whatever remains.
3. The run printed a new cluster `C3` with sender `accounts@example[.]net`, link host `pay[.]example[.]net`, no attachment and `dmarc=none`, then `delivered to 2 mailbox(es): jdoe, pwalsh`, `nobody visited the link hosts` and 3 actions. **This is a BEC payment-change attempt, not a credential lure.** The link text shows Kestrel's billing site but goes to `example.net`, and the Reply-To differs from the sender. Nobody visited, but the danger here is a reply or a payment, which the proxy log cannot show: Pat calls Kestrel on a number already on file, and someone searches the mail log for messages to the Reply-To address.
4. A sample note: "Pat, Research Backup Helper must lose its `Files.Read.All` and `Mail.Read` application permissions today. Joe granted them with admin consent at 15:22:48 UTC on December 10, 2026, the day after you approved A-121, which covers only `Sites.Selected`. Application permissions work with no user signed in, so together they reach every file and every mailbox in the tenant, far beyond what you approved. Jordan will remove the two permissions; if the backup is still needed, the app keeps `Sites.Selected` with the research sites assigned one at a time, as A-121 says. This finding comes from a teaching model comparing a FAKE record with our approvals: it shows the grant was wider than approved, not that the app misused it, so the tenant's own records of the grant and of the app's activity still need checking." **The decision rests on the gap between the grant and the approval, not on proof of misuse.**
5. The run collected five files at `2027-01-06T09:05:00Z`, showed both rules created by the account `mpatel` from `198.51.100.40` at 08:34:22 and 08:35:01 UTC on January 5 with no later change on record and no client recorded, found one delivery to Maya before the first rule and none after it, verified five hashes, logged the removal for 09:20 UTC and left `HIGH=2`.

    **Preserve first, then remove, and write only what the files show as observed.**

    A sample note: "Observed: at 09:05 UTC on January 6, 2027, Jordan copied the two inbox rules owned by mpatel@lab.test out of the 07:00 UTC admin export, with the two audit lines for them; sources, collector, time and SHA-256 for all five files are in `acquired-C1.csv` (C1-3 begins `2928ff5a`, C1-4 `6bc894b8`, C1-5 `786e8c00`). The audit lines record `New-InboxRule` for '.' at 08:34:22 UTC and '..' at 08:35:01 UTC on January 5, both by the account `mpatel` from 198.51.100.40, and no later rule operation. As exported, '.' moves mail containing invoice, phish or suspicious to RSS Feeds and marks it read, and '..' redirects mail to m.patel.files@example.net. The mail log holds no delivery to Maya from 08:34:22 UTC on January 5 to its last line at 07:58:40 UTC on January 6.

    Inferred: someone other than Maya created the rules with the password posted to the lure page at 08:20:02; likely, given the new address 11 minutes later, but not shown by these files. Not established: whether either rule acted on any message, and whether the rules as exported are the rules as created, because the audit lines hold no rule settings and no client. The rules were removed at 09:20 UTC by Joe, approved by Jordan (`actions-C1.jsonl`)."

    Three limits.

    - The `OK` lines say only that the files are unchanged since they were hashed seconds earlier; their value comes later, when someone checks the same list again, which is why 16.2 keeps the list apart from the files, in the case notes.
    - The mail log is a model that holds subjects and not bodies, so zero deliveries here does not prove the rules never ran.
    - And the removal does not close the case: Maya's unapproved Send as on lab-bench is still HIGH, and the watch list in the log (a new rule or forwarding address, a new app consent, a sign-in from a new address) is what tells you whether containment held, as [Containment decisions](../16_Incident_response/16-03_containment.md) (Lesson 16.3) teaches.

    In a real tenant the audit record is the short-lived source, so collect it early. This paragraph is documentation-based, since no real tenant was used.

    As of November 19, 2026, Microsoft's list of audited activities names three operations for inbox rules: `New-InboxRule` (a rule created in Outlook on the web), `Set-InboxRule` (modified there) and `UpdateInboxRules` (created, modified or removed from the Outlook client), so search for all three. Microsoft says mailbox audit logging is on by default in all organizations and logs `UpdateInboxRules` by default for owners, delegates and admins. In a record, `CreationTime` is in UTC, `ClientIP` can be the address of a Microsoft application acting for the user and not the person's device, and mailbox activity records carry `ClientInfoString`, which describes the mail client. Records are kept for 180 days by default, or one year for Exchange records of users with E5-level licenses.

    For Google Workspace, the data retention page lists User log events and Gmail log events at 6 months; the pages read for this lesson name no event for creating a Gmail filter, so this lesson makes no claim about one.

## Sources and further reading

Sources checked as of November 19, 2026 (Module 25 review; first checked November 13 and 14, 2026). The exports, records, messages and logs are made-up teaching data, and `mbxreview.py`, `collab-review.py`, `triage.py` and `scope.py` are teaching models of a stated subset of documented settings, not Microsoft tools.

- Microsoft Threat Intelligence, [Midnight Blizzard: Guidance for responders on nation-state attack](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/) (January 25, 2024): detection on January 12, 2024, the password spray on a test tenant account without MFA, the legacy test OAuth app, new malicious apps and a new user to consent to them, the `full_access_as_app` role, and the advice to review apps holding EWS permissions.
- Microsoft Learn, [Alert classification for suspicious inbox manipulation rules](https://learn.microsoft.com/en-us/defender-xdr/alert-grading-playbook-inbox-manipulation-rules) (updated July 2, 2026): rules that delete, move to folders such as RSS, mark read or forward externally, keyword triggers, and their use in BEC.
- Microsoft Learn, [New-InboxRule](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/new-inboxrule): the rule conditions and actions used in the export model.
- Microsoft Learn, [Control automatic external email forwarding from cloud mailboxes](https://learn.microsoft.com/en-us/defender-office-365/outbound-spam-policies-external-email-forwarding) (updated August 18, 2026): the Automatic, On and Off settings, the 2021 change, inbox rules and mailbox forwarding, the 5.7.520 NDR and internal forwarding.
- Microsoft Learn, [Manage permissions for recipients in Exchange Online](https://learn.microsoft.com/en-us/exchange/recipients-in-exchange-online/manage-permissions-for-recipients) (updated March 15, 2024): Full Access, Send as and Send on Behalf, and Send as winning when both are held.
- Microsoft Learn, [Manage sharing settings for SharePoint and OneDrive in Microsoft 365](https://learn.microsoft.com/en-us/sharepoint/turn-external-sharing-on-or-off) (updated June 30, 2026): Anyone, guest and organization-only sharing levels, link types and expiration for Anyone links.
- Microsoft Learn, [Overview of Anyone, Specific people and People in your organization links](https://learn.microsoft.com/en-us/sharepoint/shareable-links-anyone-specific-people-organization) (updated November 16, 2026): Anyone links need no sign-in and can be forwarded; Specific people links work only for the people named, who must authenticate.
- Microsoft Support, [Share files, folders, and list items](https://support.microsoft.com/en-us/office/sharing-files-folders-and-list-items-74cab0bf-39c6-4112-a63f-88ee121722d0): the Anyone, People in your organization, People with existing access and People you choose options, and link expiration dates.
- Microsoft Learn, [Set-Mailbox](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/set-mailbox?view=exchange-ps): `ForwardingSmtpAddress`, `DeliverToMailboxAndForward` and `GrantSendOnBehalfTo`.
- Microsoft Learn, [Best practices for sharing files and folders with unauthenticated users](https://learn.microsoft.com/en-us/microsoft-365/solutions/best-practices-anonymous-sharing) (January 3, 2024, archived): Anyone links passed on freely, default edit and upload rights on folders, expiry and View-only advice.
- Microsoft Learn, [Overview of permissions and consent in the Microsoft identity platform](https://learn.microsoft.com/en-us/entra/identity-platform/permissions-consent-overview) (updated March 18, 2025): delegated versus application permissions with the `Files.Read.All` example, user and admin consent.
- Microsoft Learn, [Configure how users consent to applications](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/configure-user-consent) (updated June 24, 2025): the user consent settings and the recommendation to allow consent only for verified publishers. Its sentence on the default is older than the next page.
- Microsoft Learn, [Manage app consent policies](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/manage-app-consent-policies) (updated June 17, 2026): the Microsoft-managed consent setting, the default for new tenants.
- Microsoft Learn (Microsoft Graph), [Overview of Selected Permissions in OneDrive and SharePoint](https://learn.microsoft.com/graph/permissions-selected-overview) (November 7, 2024): `Sites.Selected` reaches no site until an administrator assigns specific sites.
- Microsoft Learn, [Publisher verification](https://learn.microsoft.com/en-us/entra/identity-platform/publisher-verification-overview) (updated August 13, 2024): what the verified badge means and that it is not a quality criterion.
- Microsoft Learn, [Detect and remediate illicit consent grants in Microsoft 365](https://learn.microsoft.com/en-us/defender-office-365/detect-and-remediate-illicit-consent-grants) (updated July 3, 2026): the attack, why password resets and MFA do not stop it, the Consent to application audit search, AllPrincipals grants and remediation.
- Microsoft Learn, [Remediate malicious email delivered in Office 365](https://learn.microsoft.com/en-us/defender-office-365/remediate-malicious-email-delivered-office-365) (updated September 16, 2025): Threat Explorer, Advanced hunting and automated investigation as the places to act, soft and hard delete, two-step approval, the Search and Purge role and the Action center history.
- Microsoft Learn, [Audit log activities](https://learn.microsoft.com/en-us/purview/audit-log-activities) (updated November 3, 2026): the Exchange mailbox activities `New-InboxRule`, `Set-InboxRule` and `UpdateInboxRules` and what each records. Documentation only; no real tenant was used for Part 5.
- Microsoft Learn, [Manage mailbox auditing](https://learn.microsoft.com/en-us/purview/audit-mailboxes) (updated June 19, 2026): mailbox audit logging on by default in all organizations, and `UpdateInboxRules` logged by default for admin, delegate and owner.
- Microsoft Learn, [Detailed activity properties in the audit log](https://learn.microsoft.com/en-us/purview/audit-log-detailed-properties) (updated February 18, 2026): `CreationTime` in UTC, the limits of `ClientIP`, and `ClientInfoString` for Exchange mailbox activity.
- Microsoft Learn, [Manage audit log retention policies](https://learn.microsoft.com/en-us/purview/audit-log-retention-policies) (updated June 19, 2026): 180 days by default since October 17, 2023, and one year for Exchange, SharePoint, OneDrive and Microsoft Entra records of users with E5-level licenses.
- Google Workspace Help, [Data retention and lag times](https://knowledge.workspace.google.com/admin/reports/data-retention-and-lag-times) (updated November 10, 2026): 6 months for User log events and Gmail log events. Its [User log events](https://knowledge.workspace.google.com/admin/reports/user-log-events) page (updated November 16, 2026) names no Gmail filter event.
- Microsoft Learn, [Create a search for a case in eDiscovery](https://learn.microsoft.com/en-us/purview/edisc-search-query) (updated September 19, 2026; read December 19, 2026): data sources, the condition builder and KeyQL, statistics and samples, case-insensitive keywords, UTC, prefix-only wildcards, an empty keyword condition returning all content, review sets and export.
- Microsoft Learn, [Use the condition builder to create search queries in eDiscovery](https://learn.microsoft.com/en-us/purview/edisc-condition-builder) (updated June 19, 2026; read December 19, 2026): the mail conditions (Participants, Recipients, Sender, Sent, Received, Subject), AND and OR between conditions and values, and the date operators.
- Microsoft Learn, [Learn about eDiscovery features and components](https://learn.microsoft.com/en-us/purview/edisc-features-components) (updated September 19, 2026; read December 19, 2026): the single Content search case, the retired classic Content Search, and the E3 or E5 license for admins and users.

---

Previous: [Email authentication: SPF, DKIM and DMARC](25-03_spf-dkim-dmarc.md) (Lesson 25.3)

[Module 25 overview](00_Module_overview.md)

Next: [Endpoint management and remote work](25-05_endpoint-management.md) (Lesson 25.5)

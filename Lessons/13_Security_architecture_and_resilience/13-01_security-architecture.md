# Lesson 13.1: Architecture from requirements

Module 13: Security architecture and resilience · about 115 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

In May 2021, the DarkSide ransomware group encrypted Colonial Pipeline's IT systems. Colonial, whose pipeline carries nearly half of the fuel consumed on the U.S. East Coast, shut the whole pipeline down to keep the attack from spreading to the systems that control it. On June 8, 2021, the company's CEO, Joseph Blount, told the Senate Homeland Security and Governmental Affairs Committee how the attackers got in: through "a legacy virtual private network (VPN) profile that was not intended to be in use." Under questioning he confirmed that "it did only have single-factor authentication," and said of the profile: "That we could not see and it did not show up in any pen testing, that is unfortunate." (Pen testing is penetration testing: authorized attacks that look for weaknesses.)

Nobody decided that a forgotten VPN with a single password should exist. That's the point. A system that nobody owns, that no requirement asks for and that no decision record mentions doesn't get MFA, doesn't get reviewed and doesn't get turned off.

This module is about designing systems that are secure on purpose and that keep working when things go wrong. It starts here, with two questions every design must answer before anyone picks a firewall or a cloud service: what does the business actually need, and who decided each part of the design and owns the result?

## Before you start

This lesson builds on these:

- Risk, impact and availability, from [What security protects](../01_Security_orientation/01-01_cia-and-risk.md) (Lesson 1.1).
- Defense in depth and least functionality, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3).
- Data-flow diagrams and trust boundaries, from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6).
- The portal's threat model, from [Threat modeling](../12_Threats_attacks_and_threat_modeling/12-08_threat-modeling.md) (Lesson 12.8), and residual risk and risk appetite, from [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9).
- JSON and `jq`, from [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3), and commits and diffs, from [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7).
- A terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. You need `python3`, `git` and `jq`. Apart from installing `jq`, nothing in this lesson needs `sudo`. A fresh WSL2 Ubuntu may not have `jq` yet: if `jq --version` says the command isn't found, install it once with the commands below. (Once installed, `jq --version` prints `jq-1.7` even though the package is 1.7.1; that's how Ubuntu packages it.) If you can't install software, read the captured outputs and the answers instead. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3, jq 1.7.1, git 2.43.0) in November 2026.

This changes the system: run it only in WSL2 or the lab guest.

**Linux**
```
# Get the newest package lists
sudo apt update
# Install jq
sudo apt install jq
```

## What you'll be able to do

- Explain how business requirements lead to security requirements and where the SABSA and TOGAF frameworks fit, and write a security requirement with a measurable acceptance criterion.
- Use a traceability check to find business needs with no security requirement, and requirements nobody owns or can test.
- Write an architecture decision record and keep decision records in version control, including superseded ones.
- Explain the difference between a system owner and a data owner, and what risk acceptance means and who may give it.
- Find assets with no owner in an inventory.

## Business requirements

### The problem

Security teams often start from tools: "we need a firewall, an EDR product, a SIEM." (EDR, endpoint detection and response, watches activity on each computer; a SIEM collects and searches logs from across the organization. Module 14 covers both.) Then the business asks why the research portal can't be used from field sites, or why an audit failed even though every tool was installed. The tools weren't wrong; they just weren't tied to anything the organization needed. Architecture starts from the other end.

### From business needs to security requirements

A **business requirement** is something the organization needs a system to do, written in the business's own words and owned by someone in the business: "researchers can use the portal from home and from field sites." It says nothing about technology. Northstar's research lead, Dana, owns most of the portal's business requirements because she's accountable for the research it supports.

A **security requirement** is a statement of what a system must do, or must never allow, to protect a business requirement: "sign-ins from outside the office use phishing-resistant MFA." Security requirements come *from* business requirements. Remote access is a business need; phishing-resistant MFA for remote sign-ins is the security requirement that makes that need safe to meet. The threat model from Module 12 is how you find which security requirements a need creates: each risk above appetite on a boundary-crossing flow becomes one or more requirements.

Notice that a requirement says *what*, not *how*. "Use a passkey" is close to a how; "phishing-resistant MFA" leaves the team free to choose passkeys or smart cards. Requirements that name a product age badly.

### Acceptance criteria and traceability

A requirement nobody can check is a wish. An **acceptance criterion** is a specific, testable condition that shows a requirement is met: "100% of external portal sign-ins in the monthly report used a passkey." (The criterion names passkeys because that's what Northstar has deployed; if it adds smart cards, the criterion changes and the requirement doesn't.) A good criterion names a measurement, a threshold and where the evidence comes from. Pair every criterion with a verification method (a monthly report, a quarterly scan, an automated test on every change), so you know who checks it and how often.

**Requirements traceability** is being able to follow each business requirement to the security requirements that protect it, and each of those to its design decision, its control and its test, in both directions. Traceability answers two auditor questions. Going forward: "this business need exists; what protects it?" Going backward: "this firewall rule exists; which need is it for?" A control that traces to nothing may be unneeded; a need that traces to nothing is unprotected.

NIST SP 800-160 Volume 1, *Engineering Trustworthy Secure Systems*, treats this as engineering work done through the whole life of a system: protection needs come from stakeholders, get turned into requirements, and are checked against evidence, not assumed.

### Worked example: tracing the portal's requirements

Northstar has written five business requirements for the portal and the security requirements its engineers derived from them. The list is made up for this lesson, but it's in the shape many teams use: JSON or a spreadsheet, one row per requirement, with an owner, an acceptance criterion and a verification method. A short checker walks the list and reports gaps.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m13lab/security-architecture && cd ~/m13lab/security-architecture
# Write requirements.json: five business needs and the security requirements derived from them (sample data)
cat > requirements.json <<'EOF'
{
  "business": [
    {"id": "B1", "need": "Researchers can use the portal from home and from field sites", "owner": "dana"},
    {"id": "B2", "need": "Only project members can export project data", "owner": "dana"},
    {"id": "B3", "need": "Kestrel Lab Services can support the lab instruments remotely", "owner": "jdoe"},
    {"id": "B4", "need": "If the portal is lost, it is back within 4 business hours and loses at most 1 hour of uploads", "owner": "dana"},
    {"id": "B5", "need": "Auditors can show who exported what over the past year", "owner": "pwalsh"}
  ],
  "security": [
    {"id": "S1", "from": "B1", "requirement": "Sign-ins from outside the office use phishing-resistant MFA",
     "acceptance": "100% of external portal sign-ins in the monthly report used a passkey", "verify": "monthly sign-in report", "owner": "jdoe"},
    {"id": "S2", "from": "B1", "requirement": "The portal is reachable from the internet only through the reverse proxy on port 443",
     "acceptance": "an external scan shows only TCP 443 open on 198.51.100.20", "verify": "quarterly external scan", "owner": "jdoe"},
    {"id": "S3", "from": "B2", "requirement": "The export check uses project membership and fails safe",
     "acceptance": "tests show 403 for a non-member and 403 when the policy service times out", "verify": "automated test on every change", "owner": ""},
    {"id": "S4", "from": "B3", "requirement": "Vendor access is named, uses MFA, is time-limited and goes through the jump host",
     "acceptance": "", "verify": "", "owner": "jdoe"},
    {"id": "S5", "from": "B4", "requirement": "The portal database is backed up every hour, with one copy offline",
     "acceptance": "a restore test finishes in under 4 hours and loses under 1 hour of data", "verify": "quarterly restore test", "owner": "jdoe"}
  ]
}
EOF
# Write trace.py: for each business need, check its security requirements have an owner, a measurable acceptance criterion and a verification method
cat > trace.py <<'EOF'
#!/usr/bin/env python3
"""Check that business needs trace to testable, owned security requirements."""
import json, re, sys

data = json.load(open(sys.argv[1]))
gaps = 0
for b in data["business"]:
    derived = [s for s in data["security"] if s["from"] == b["id"]]
    print(f'{b["id"]} ({b["owner"]}): {b["need"]}')
    if not derived:
        print("    GAP: no security requirement traces to this need")
        gaps += 1
    for s in derived:
        problems = []
        if not s["owner"]:
            problems.append("no owner")
        if not re.search(r"\d", s["acceptance"]):
            problems.append("no measurable acceptance criterion")
        if not s["verify"]:
            problems.append("no verification method")
        status = "ok" if not problems else "GAP: " + ", ".join(problems)
        print(f'    {s["id"]} {status}')
        gaps += bool(problems)
print(f"gaps: {gaps}")
EOF
# Run the checker on the requirements and count the gaps
python3 trace.py requirements.json
```

```text
B1 (dana): Researchers can use the portal from home and from field sites
    S1 ok
    S2 ok
B2 (dana): Only project members can export project data
    S3 GAP: no owner
B3 (jdoe): Kestrel Lab Services can support the lab instruments remotely
    S4 GAP: no measurable acceptance criterion, no verification method
B4 (dana): If the portal is lost, it is back within 4 business hours and loses at most 1 hour of uploads
    S5 ok
B5 (pwalsh): Auditors can show who exported what over the past year
    GAP: no security requirement traces to this need
gaps: 3
```

The picture draws the checker's output as a trace from each business need to the requirements that protect it.

![Tracing Northstar's five business needs to their security requirements. B1 remote use traces to S1 and S2, both ok. B2 traces to S3, which has no owner. B3 traces to S4, which has no acceptance criterion and no verification method. B4 traces to S5, ok. B5, auditing exports, has no security requirement at all. Three gaps in five needs.](assets/13-01-trace-gaps.svg)

Read it one business need at a time:

- **B1** (remote access) is covered twice: phishing-resistant MFA (S1) and a single published port (S2). Both have an owner, a number in the acceptance criterion and a way to verify.
- **B2** (only members export) has a good requirement, S3, which is the fail-safe check from [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9), but nobody owns it. When the test breaks after a portal upgrade, whose job is it to notice?
- **B3** (vendor support) has a requirement with no acceptance criterion and no verification method. "Vendor access is named and time-limited" sounds right and could quietly stop being true.
- **B4** (recovery) is covered by S5, with numbers you'll meet again in [Backups, RTO and RPO](13-05_backups.md) (Lesson 13.5).
- **B5** (audit) has no security requirement at all. Nobody asked for export logging, so nobody will build it, and the auditor's question will have no answer.

Here's how the checker gets there. `json.load` reads the file into Python dictionaries and lists. For each business need, `[s for s in data["security"] if s["from"] == b["id"]]` is a list comprehension: a one-line loop that builds a list of the security requirements whose `from` matches this need. Each requirement starts with an empty `problems` list and gets one entry per missing piece, and `", ".join(problems)` joins them with commas for printing. `re.search(r"\d", ...)` looks for a digit (`\d` in a regular expression). `gaps += bool(problems)` adds 1 if the list has anything in it and 0 if it's empty, because Python counts `True` as 1. So `gaps` counts requirements with problems, not problems: S4 has two problems but adds one gap.

The checker is deliberately simple. Its "measurable" test only asks whether the acceptance text contains a digit, which is crude: "a test export appears in the log" has no digit but can be checked, and "99 good things happen" has one but means nothing. Real teams review criteria by hand; the script just makes sure nothing is blank or forgotten. That's still worth a lot: three gaps found in five needs, before any of them became an incident. The checker also works in one direction only. It starts from each business need, so a security requirement whose `from` points at no business need is never printed at all. Backward traceability needs a second check, which you'll write in Try it.

### Check your understanding

1. Classify each as a business requirement or a security requirement: (a) "Field researchers can upload samples from a tablet." (b) "Uploads from tablets are accepted only over TLS 1.2 or later from enrolled devices."
2. Rewrite "the portal must be secure against vendor misuse" as a security requirement with a measurable acceptance criterion and a verification method.
3. An auditor finds a firewall rule that allows TCP 8443 from the internet to the portal server, and nobody can say why it's there. Which direction of traceability failed, and what should happen next?

## Architecture decisions and ownership

### The problem

Requirements say what's needed. Somebody then decides how: put a reverse proxy in front of the portal, give the vendor VPN access, back up to a second site. Those decisions are made in meetings and chat threads, and a year later the people who made them have moved on. The configuration remains, the reasons don't, and nobody knows whether it's safe to change. Colonial's legacy VPN profile is what an orphaned decision looks like.

### Architecture decision records

An **architecture decision record (ADR)** is a short document that records one significant design decision: its context (the forces and requirements behind it), the decision itself, its status, and its consequences, good and bad. Michael Nygard proposed the format in a 2011 blog post, and many teams now use it. Every record has a status: in Nygard's post a decision is "proposed" until the people affected agree, then "accepted," and it's marked "deprecated" or "superseded" when a later record changes or reverses it. His key rules are the ones that matter for security:

- One decision per record, numbered, kept short enough that people actually read it.
- Records live in the project's repository, beside the code and configuration they explain, so they're versioned and reviewed like everything else.
- Records are never deleted. When a decision is reversed, the old record stays and is marked superseded, pointing to the new one. Nygard's reason is that the motivation behind earlier decisions stays visible for everyone, present and future.

For security, an ADR does three jobs. It records the trade-off honestly (the Consequences section is where "the proxy is now a single point of failure" gets written down). It names an owner and a review date, so the decision gets revisited (Nygard's format has neither field; Northstar adds `Owner:` and `Review by:` lines to every ADR, and a script below reads them). And it lets you answer "why is this here?" years later, which is exactly the question a forgotten VPN profile like Colonial's raises.

### Owners and risk acceptance

Every system and every important set of data needs a named person who is accountable for it. Two roles matter most:

- A **system owner** is the person accountable for a system's operation, maintenance and security across its whole life: making sure its controls are in place, its decisions are recorded and reviewed, and it's retired when no longer needed. At Northstar, Joe Doe (`jdoe`) (IT) owns the portal servers.
- A **data owner** is the person accountable for a set of data: who may access it, how it's classified, how long it's kept. The data owner is usually a business leader, not IT. Dana owns the research data in the portal database, even though Joe runs the database.

The split is deliberate. The system owner knows how the system works; the data owner knows what the data is worth and who should see it. NIST SP 800-37 Rev. 2, the Risk Management Framework, describes both roles (it calls the data owner the *information owner or steward*) and says the framework "establishes responsibility and accountability for the controls."

Owners also make risk decisions. **Risk acceptance** is a documented decision, by someone with the authority to make it, to live with a specific risk above the organization's appetite instead of reducing it further, usually with a time limit and a review date. In [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9) the budget of 5 left two portal risks above appetite; the honest next step was to put them in front of the portal's owner. Risk acceptance is a real, legitimate outcome. What's not legitimate is risk that nobody accepted, because nobody knew about it, or because nobody owned the system it lives in.

### Worked example: decision records in git

Create a repository for the portal's architecture, write the first two ADRs, and commit them. The second one, the shared vendor VPN account, is the decision Module 12's threat model found too risky. Every commit records an author name and email, and a fresh system may not have them set, so the block sets them for this repository only.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/security-architecture
# Make a new Git repository for the decision records and move into it (-q = quiet)
git init -q portal-arch && cd portal-arch
# Set the name and email Git records on these commits (this repository only)
git config user.name "Analyst" && git config user.email "analyst@example.org"
# Make the folder the ADRs live in (-p = also make docs, no error if it exists)
mkdir -p docs/adr
# Write ADR 0001: the decision to put a reverse proxy in front of the portal
cat > docs/adr/0001-reverse-proxy-in-front-of-portal.md <<'EOF'
# ADR 0001: Reverse proxy in front of the portal

Status: Accepted
Date: 2026-03-02
Owner: jdoe
Review by: 2027-03-01

## Context
Researchers need the portal from home and field sites (B1). The portal application
server also runs admin pages and a database client that must never face the internet.

## Decision
Publish only the reverse proxy on TCP 443. The application server listens on the
server network only and accepts connections from the proxy.

## Consequences
One public entry point to patch, log and rate-limit. The proxy is now a single point
of failure for remote users. Admin pages are reachable only internally.
EOF
# Write ADR 0002: the decision to give the vendor a shared account on the staff VPN
cat > docs/adr/0002-vendor-access-through-vpn.md <<'EOF'
# ADR 0002: Vendor access through the staff VPN

Status: Accepted
Date: 2026-03-09
Owner: jdoe
Review by: 2026-09-09

## Context
Kestrel Lab Services must support the instruments remotely (B3).

## Decision
Give Kestrel one shared account on the staff remote-access VPN.

## Consequences
Quick to set up. The shared account can reach every server the staff VPN reaches,
and nobody can tell which Kestrel engineer used it.
EOF
# Stage the docs folder and commit both ADRs (-q = quiet, -m = commit message)
git add docs && git commit -q -m "ADR 0001 and 0002: proxy and vendor VPN"
```

This prints nothing; `-q` keeps `git init` and `git commit` quiet, and `git config` prints nothing when it works. Notice that ADR 0002 is honest: its Consequences section admits the shared account reaches every server and can't be traced to a person. Writing that down didn't make the decision safe, but it made the risk visible to whoever read it.

Now Northstar replaces that decision. Mark 0002 superseded (don't delete it), add ADR 0003, and commit both together:

**Linux**

```bash
# Work inside the decision record repository
cd ~/m13lab/security-architecture/portal-arch
# Change ADR 0002's Status line to "Superseded by ADR 0003", editing the file in place (-i)
sed -i 's/^Status: Accepted$/Status: Superseded by ADR 0003/' docs/adr/0002-vendor-access-through-vpn.md
# Write ADR 0003: the new decision, vendor access through the jump host
cat > docs/adr/0003-vendor-access-through-jump-host.md <<'EOF'
# ADR 0003: Vendor access through the jump host

Status: Accepted (supersedes ADR 0002)
Date: 2026-11-05
Owner: jdoe
Review by: 2027-05-05

## Context
The Module 12 threat model scored the shared Kestrel VPN account above risk appetite:
no MFA, no expiry, and it reaches every server.

## Decision
Each Kestrel engineer gets a named account with MFA, approved for 8 hours at a time,
that reaches the instrument network only through the jump host, with sessions recorded.

## Consequences
Support requests take about 15 minutes longer to start. The shared VPN account is
deleted. Kestrel engineers can't reach the portal or file servers at all.
EOF
# Commit the new ADR together with the change to 0002
git add docs && git commit -q -m "ADR 0003: move vendor access to the jump host"
# List the commits, one short line each
git log --oneline
# Show the latest commit's change to ADR 0002 (-1 = one commit, -p = the diff) and keep only the Status lines
git log -1 -p --format='%h %s' -- docs/adr/0002-vendor-access-through-vpn.md | grep '^[-+]Status'
```

```text
26e2070 ADR 0003: move vendor access to the jump host
f087865 ADR 0001 and 0002: proxy and vendor VPN
-Status: Accepted
+Status: Superseded by ADR 0003
```

The short hash at the start of each `git log` line is an abbreviated commit ID, from [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7). These are from one run; yours will be different, because a commit's ID depends on its content, its time and its author. The last command reads like this: `git log -1` shows only the newest commit, `-- docs/adr/0002-vendor-access-through-vpn.md` limits it to commits that changed that file, `-p` adds the diff, and `--format='%h %s'` prints the short hash and the commit message instead of the full header. `grep '^[-+]Status'` then keeps only diff lines that start with `-` (removed) or `+` (added) followed by `Status`. The history shows both decisions in order, and the diff shows the one line that changed in ADR 0002: its status. The old reasoning is still in the repository, and anyone reading it learns why the shared account was a bad idea and what replaced it. The new ADR also records its cost honestly: support starts about 15 minutes later.

### Worked example: finding missing owners

Records only help if someone reads them. This short script lists every ADR with its status, owner and review date, and flags two problems: no owner, and an accepted decision whose review date has passed. It takes today's date as an argument so the output is repeatable.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/security-architecture
# Write adrs.sh: lists every ADR with its status, owner and review date, and flags NO-OWNER and REVIEW-OVERDUE
cat > adrs.sh <<'EOF'
#!/bin/bash
# List decision records and flag missing owners and overdue reviews.
# Usage: ./adrs.sh DIR [TODAY as YYYY-MM-DD]
dir=$1; today=${2:-$(date +%F)}
for f in "$dir"/[0-9][0-9][0-9][0-9]-*.md; do
  num=$(basename "$f" | cut -c1-4)
  status=$(sed -n 's/^Status: //p' "$f")
  owner=$(sed -n 's/^Owner: //p' "$f")
  review=$(sed -n 's/^Review by: //p' "$f")
  flag=""
  [ -z "$owner" ] && flag="$flag NO-OWNER"
  case $status in
    Accepted*) [[ "$review" < "$today" ]] && flag="$flag REVIEW-OVERDUE" ;;
  esac
  printf '%s  %-30s owner=%-6s review=%s%s\n' "$num" "$status" "${owner:--}" "$review" "$flag"
done
EOF
# Make it executable
chmod +x adrs.sh
# List the ADRs as if today were 2026-11-05
./adrs.sh portal-arch/docs/adr 2026-11-05
```

```text
0001  Accepted                       owner=jdoe   review=2027-03-01
0002  Superseded by ADR 0003         owner=jdoe   review=2026-09-09
0003  Accepted (supersedes ADR 0002) owner=jdoe   review=2027-05-05
```

No flags today. ADR 0002's review date, September 9, 2026, has passed, but this script only checks records whose status starts with `Accepted`. That's a choice made for this lesson, not a rule. A superseded record is history, so its own review date no longer matters, but "superseded" only says what was decided: it doesn't prove the old setup is gone. You'll see below that the shared Kestrel account that ADR 0003 replaced is still in use, so a real review also checks that every superseding decision was carried out. This script doesn't check Proposed or Deprecated records either. (Notice that ADR 0002 was never reviewed before it was replaced. If the threat model hadn't caught it, that missed review date would have been the warning.) Dates in `YYYY-MM-DD` form sort as text in date order, which is why `[[ "$review" < "$today" ]]` works.

A few pieces of Bash in the script are new. `${2:-$(date +%F)}` means "the second argument, or today's date if there isn't one" (`date +%F` prints the date as YYYY-MM-DD); in the same way, `${owner:--}` prints `-` when the owner is empty. The pattern `[0-9][0-9][0-9][0-9]-*.md` matches only files whose names start with four digits, and `cut -c1-4` keeps those four characters. `sed -n 's/^Status: //p'` prints only the line that started with `Status: `, with that label removed: `-n` stops `sed` from printing every line, and the `p` at the end prints the lines it changed. `case $status in Accepted*)` runs the date check only when the status starts with `Accepted`, which is why ADR 0003's longer status still counts. In `printf`, `%-30s` pads a value with spaces to 30 characters, which lines up the columns.

Decision records cover decisions. Ownership also has to cover *things*. CIS Control 1 (Inventory and Control of Enterprise Assets, in CIS Controls v8.1) asks for an inventory that records the "enterprise asset owner, department for each asset" and is reviewed and updated "bi-annually, or more frequently." Northstar keeps a small inventory of remote-access assets and the systems around the portal; it's made up for this lesson. Find what nobody owns, and show where system and data owners differ:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/security-architecture
# Write assets.json: the asset inventory, each asset with its type, zone, owner and last use (sample data)
cat > assets.json <<'EOF'
[
  {"asset": "portal-proxy", "type": "server", "zone": "dmz", "owner": "jdoe", "last_used": "2026-11-05"},
  {"asset": "portal-app", "type": "server", "zone": "servers", "owner": "jdoe", "last_used": "2026-11-05"},
  {"asset": "portal-db", "type": "database", "zone": "servers", "owner": "jdoe", "data_owner": "dana", "last_used": "2026-11-05"},
  {"asset": "staff-vpn", "type": "remote access", "zone": "edge", "owner": "jdoe", "last_used": "2026-11-05"},
  {"asset": "vpn-profile-legacy", "type": "remote access", "zone": "edge", "owner": "", "last_used": "2025-02-11"},
  {"asset": "kestrel-shared", "type": "account", "zone": "edge", "owner": "", "last_used": "2026-10-28"},
  {"asset": "instrument-gw", "type": "server", "zone": "instruments", "owner": "dana", "last_used": "2026-11-04"}
]
EOF
# Print every asset whose owner is empty, with its type and last use (-r = plain text, not JSON strings)
jq -r '.[] | select(.owner == "") | "\(.asset)  \(.type)  last used \(.last_used)"' assets.json
# Print every asset that has a data owner, next to its system owner
jq -r '.[] | select(.data_owner) | "\(.asset): system owner \(.owner), data owner \(.data_owner)"' assets.json
```

```text
vpn-profile-legacy  remote access  last used 2025-02-11
kestrel-shared  account  last used 2026-10-28
portal-db: system owner jdoe, data owner dana
```

Two remote-access assets have no owner. `vpn-profile-legacy` hasn't been used since February 2025: it's Northstar's version of Colonial's forgotten VPN profile, and the right fix is to find out why it exists, then disable it. `kestrel-shared` is the shared vendor account that ADR 0003 says should be deleted; it was still used on October 28, so the decision hasn't been carried out yet. A decision record without an owner who checks it is just a document. The last line shows the split from earlier: Joe runs the database, and Dana decides who may see the data in it.

Two details in those `jq` filters matter if you reuse them. `select(.owner == "")` finds owners that are empty strings, but an asset with no `owner` field at all gives `null`, which isn't equal to `""`, so the filter misses it. A real inventory check must treat a missing owner and an empty one the same way; you'll fix the filter in Try it. And `select(.data_owner)` works because `jq` treats only `null` and `false` as false: assets without a `data_owner` field drop out. An asset with `"data_owner": ""` would be kept, though, because an empty string counts as true in `jq` (in Python it counts as false).

### Architecture frameworks: SABSA and TOGAF

Requirements, traceability, decision records and owners are the pieces. Large organizations often arrange them with a published framework, so every team produces the same kinds of documents in the same order. Two come up often in security architecture.

**SABSA** (Sherwood Applied Business Security Architecture) is a method for building security architecture from business requirements, the starting point of this lesson. Its executive summary describes "business-driven, risk and opportunity focused" security architectures that traceably support business objectives. It's laid out as a matrix, in the style of the Zachman framework for enterprise architecture: six layers, from the business view down to day-to-day running (Contextual, Conceptual, Logical, Physical, Component and Operational), crossed with six questions (what: assets; why: motivation; how: process; who: people; where: location; and when: time). Its business requirements engineering framework, known as attributes profiling, records the business needs as a profile of business attributes in the Conceptual layer. Traceability runs both ways through the layers: every control traces up to the business need it serves, and every need traces down to the controls that meet it, the same two directions as the traceability check above. SABSA has been developed since 1995, is open to use rather than a commercial product, and its summary says it can be integrated with TOGAF.

**TOGAF** is The Open Group's standard for enterprise architecture, now in its 10th edition, launched in April 2022. It covers all of an organization's architecture, not only security, in four domains: business, data, application and technology. Its core is the **Architecture Development Method (ADM)**, a cycle of phases:

- A Preliminary phase that sets up the architecture work itself.
- Phase A, Architecture Vision; phase B, Business Architecture; phase C, Information Systems Architectures (data and applications); and phase D, Technology Architecture.
- Phase E, Opportunities and Solutions; phase F, Migration Planning; phase G, Implementation Governance; and phase H, Architecture Change Management.
- Requirements Management at the center, feeding every phase.

You don't need either framework to do what this lesson teaches: a business need, a derived requirement with a test, a decision record and a named owner work on their own. The frameworks matter when you join an organization that uses one. There, the portal's business requirements would belong in phases A and B, its ADRs would record choices made in B to D, and a later change such as ADR 0003 would pass through phase H.

### Check your understanding

4. Why does Nygard say to mark a reversed decision as superseded instead of deleting its record? Give a security reason.
5. Joe wants to give a new postdoc read access to every project in the portal database. Who should approve it, the system owner or the data owner, and why?
6. The portal's owner reads that two risks remain above appetite and replies "fine, whatever." Is that risk acceptance? What should a proper acceptance record contain?

## Common mistakes

**Starting from products instead of needs.** "We need a WAF" (a web application firewall, which filters web requests; Module 21 covers it) isn't a requirement. Start from the business need, derive the security requirement, then choose the control, and you'll know what the WAF is for and how to test it.

**Writing requirements nobody can test.** "The portal shall be secure" can never pass or fail. Give every security requirement an acceptance criterion with a number or a clear pass/fail condition, and say who checks it and how often.

**Deleting old decisions.** A deleted ADR erases the reasoning, so the next team repeats the mistake. Mark it superseded and link the replacement.

**Treating IT as the owner of everything.** IT can own the system, but the business owns the data and the risk. When Joe decides who can read Dana's research data, the wrong person is deciding.

**Letting "nobody objected" stand in for risk acceptance.** Acceptance is a written decision by someone with authority, for a named risk, with an end date. Silence isn't acceptance; it's a risk nobody owns.

## Try it

This exercise takes about 45 minutes. Work in `~/m13lab/security-architecture`, the folder from the worked examples, in WSL2 or the lab guest; nothing here needs `sudo`. You need `requirements.json`, `trace.py`, `adrs.sh`, `assets.json` and the `portal-arch` repository with ADRs 0001 to 0003. If a file is missing, run the worked-example block that creates it again. If the repository is in a mess, remove it with `rm -rf ~/m13lab/security-architecture/portal-arch` and run both git blocks again in order. Without `jq` you can't run Parts 1, 4, 5 and 6: read them, then use the answers.

**Part 1: Close the B5 gap.**

Purpose: turn an unprotected business need into a testable, owned security requirement, and confirm it with the checker.

Do: add a security requirement with `jq` (it writes a new file, `requirements-v2.json`, and leaves the original alone) and re-run the checker:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/security-architecture
# Append requirement S6 (traces to B5) to the security list and save the result as requirements-v2.json
jq '.security += [{"id": "S6", "from": "B5", "requirement": "Every export is logged with user, project and time in the central log store", "acceptance": "365 days of export logs are searchable and a test export appears within 5 minutes", "verify": "quarterly audit sample", "owner": "pwalsh"}]' requirements.json > requirements-v2.json
# Run the checker on the new version
python3 trace.py requirements-v2.json
```

Expected: B5 now has a line for S6, and the last line reports fewer gaps. How many gaps remain, and which two are they?

If it differs: `No such file or directory` means you're in the wrong folder or `requirements.json` is missing. If B5 still shows a GAP, check that the new entry says `"from": "B5"`.

**Part 2: Find an overdue review.**

Purpose: see how a review date turns into a reminder.

Do: pretend it's April 1, 2027:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/security-architecture
# List the ADRs as if today were 2027-04-01
./adrs.sh portal-arch/docs/adr 2027-04-01
```

Expected: one line ends with a flag. Which ADR is flagged, and what should its owner do?

If it differs: `Permission denied` means the script isn't executable: run `chmod +x adrs.sh`. Errors that mention a file named `[0-9][0-9][0-9][0-9]-*.md` mean the folder path is wrong or `portal-arch/docs/adr` doesn't exist.

**Part 3: Break an ADR on purpose.**

Purpose: see that version control makes a damaging edit to a decision record visible and reversible.

Do: delete ADR 0003's owner line, look at the damage, then undo it. `git checkout -- .` throws away every uncommitted change in the repository and restores the committed files, so use it only in this lab repository.

**Linux**

```bash
# Work inside the decision record repository
cd ~/m13lab/security-architecture/portal-arch
# Damage ADR 0003 on purpose: delete its Owner line in place
sed -i '/^Owner:/d' docs/adr/0003-vendor-access-through-jump-host.md
# List the ADRs again (the script is one folder up)
../adrs.sh docs/adr 2026-11-05
# Show which files differ from the last commit and how many lines changed
git diff --stat
# Throw away the uncommitted change: restore every file from the last commit
git checkout -- .
# List the ADRs again to confirm the flag is gone
../adrs.sh docs/adr 2026-11-05
```

Expected: the first `adrs.sh` run flags ADR 0003, `git diff --stat` names one changed file, and the second run shows the owner back. What does each command show?

If it differs: `not a git repository` means you aren't inside `portal-arch`. If `git diff --stat` prints nothing, the `sed` command didn't match: check the file name.

**Part 4: Find stale remote access.**

Purpose: use the inventory to find remote-access assets that haven't been used in about six months.

Do: `and` inside `select` keeps an asset only when both conditions are true, and the dates compare as text, as in `adrs.sh`:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/security-architecture
# Print remote-access assets last used before 2026-05-09 (dates compare as text because they are YYYY-MM-DD)
jq -r '.[] | select(.type == "remote access" and .last_used < "2026-05-09") | .asset' assets.json
```

Expected: one asset name. What does it return, and what would you do about it?

If it differs: if nothing prints, check that the date in the filter is written YYYY-MM-DD, with leading zeros.

**Part 5: Check traceability backward.**

Purpose: find a security requirement that traces to no business need. That's the firewall rule from question 3, and `trace.py` can't see it.

Do: add a requirement S7 that points at a business need B9 that doesn't exist, run the checker, then run a backward check. In the `jq` filter, `[.business[].id] as $ids` saves the list of business IDs in a variable called `$ids`, `.from as $f` saves each requirement's `from` value, `any($ids[]; . == $f)` is true if any business ID equals it, and `not` flips that, so `select` keeps only requirements that trace to nothing.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/security-architecture
# Append a requirement S7 that traces to B9, a business need that doesn't exist, and save as requirements-v3.json
jq '.security += [{"id": "S7", "from": "B9", "requirement": "TCP 8443 from the internet reaches the portal server", "acceptance": "", "verify": "", "owner": ""}]' requirements.json > requirements-v3.json
# Run the checker and show only its last line, the gap count
python3 trace.py requirements-v3.json | tail -n 1
# Check traceability backward: print each security requirement whose "from" matches no business need ID
jq -r '[.business[].id] as $ids | .security[] | .from as $f | select(any($ids[]; . == $f) | not) | "\(.id) traces to \($f), which is not a business requirement"' requirements-v3.json
```

```text
gaps: 3
S7 traces to B9, which is not a business requirement
```

Expected: the checker's last line and one line from the backward check. Did the checker's gap count change? Which requirement does the backward check print, and what should happen to it?

If it differs: a `jq` syntax error usually means part of the line was lost when copying: copy the whole line again. If the backward check prints nothing, confirm S7 is in the new file with `jq '.security[-1].id' requirements-v3.json`.

**Part 6: Find assets with no owner field.**

Purpose: fix the gap in the worked example's filter, so an asset with no `owner` field at all is also caught.

Do: add an asset with no `owner` field to a copy of the inventory, then compare the old filter with a new one. In `.owner // ""`, the `//` operator gives the owner, or `""` when the field is missing (`null`) or `false`.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/security-architecture
# Add an asset with no owner field at all and save the result as assets-v2.json
jq '. += [{"asset": "fileshare-old", "type": "server", "zone": "servers", "last_used": "2026-01-15"}]' assets.json > assets-v2.json
# Print assets whose owner is the empty string (misses a missing field)
jq -r '.[] | select(.owner == "") | .asset' assets-v2.json
# Print a separator between the two results
echo ---
# Print assets whose owner is empty or missing (// "" turns a missing owner into "")
jq -r '.[] | select((.owner // "") == "") | .asset' assets-v2.json
```

```text
vpn-profile-legacy
kestrel-shared
---
vpn-profile-legacy
kestrel-shared
fileshare-old
```

Expected: two lists of asset names, separated by `---`. Which filter finds `fileshare-old`, and why?

If it differs: if both lists are the same, check that the new asset has no `owner` key at all in `assets-v2.json`.

**Part 7: Make the architect's call.**

Purpose: practice the decision itself: what to change first, why, what risk remains and who accepts it, and then record it.

Do: first write short answers in your notes. The inventory shows two unowned remote-access items: `vpn-profile-legacy` (last used 2025-02-11, purpose unknown) and `kestrel-shared` (last used 2026-10-28; the shared vendor account ADR 0003 said would be deleted). (a) Which do you deal with first, and why? (b) What risk remains until the other one is gone, and what would you do to reduce it meanwhile? (c) Who must accept that remaining risk, and what goes in the record? Then compare your answer with the sample ADR 0004 below, and commit it:

**Linux**

```bash
# Work inside the decision record repository
cd ~/m13lab/security-architecture/portal-arch
# Write ADR 0004: disable the unowned legacy VPN profile
cat > docs/adr/0004-disable-legacy-vpn-profile.md <<'EOF'
# ADR 0004: Disable the legacy VPN profile

Status: Accepted
Date: 2026-11-06
Owner: jdoe
Review by: 2027-05-06

## Context
The asset inventory lists vpn-profile-legacy with no owner. It was last used on
2025-02-11, and no business requirement or ADR explains why it exists.

## Decision
Disable the profile now and delete it after 30 days if nobody shows a business need.
Remove the shared Kestrel account next, once the named jump host accounts from
ADR 0003 are confirmed working.

## Consequences
One unowned entry point is gone. Anyone who still relied on it must request staff
VPN access. Until the shared Kestrel account is removed it remains a known risk,
accepted in writing by jdoe and Dana until 2026-11-20, with every use reviewed.
EOF
# Commit the new ADR
git add docs && git commit -q -m "ADR 0004: disable the legacy VPN profile"
# List the ADRs as if today were 2026-11-06
../adrs.sh docs/adr 2026-11-06
```

```text
0001  Accepted                       owner=jdoe   review=2027-03-01
0002  Superseded by ADR 0003         owner=jdoe   review=2026-09-09
0003  Accepted (supersedes ADR 0002) owner=jdoe   review=2027-05-05
0004  Accepted                       owner=jdoe   review=2027-05-06
```

Expected: four ADR lines, ADR 0004 among them with `owner=jdoe` and no flag.

If it differs: if `git commit` asks who you are, run the two `git config` commands from the worked example inside `portal-arch`, then commit again. If ADR 0003 shows `NO-OWNER`, Part 3's restore step didn't run: run `git checkout -- .` before you create ADR 0004.

## Summary

- A business requirement states what the organization needs, in business terms, with a business owner; security requirements are derived from it, often through the threat model.
- A security requirement says what must be true, not which product to buy, and needs an acceptance criterion and a verification method so it can be checked.
- Requirements traceability links needs to requirements, decisions, controls and tests, in both directions, and exposes unprotected needs and unexplained controls.
- An architecture decision record captures one decision with its context, status and consequences; it lives in the repository, and reversed decisions are marked superseded, never deleted.
- SABSA builds security architecture from business requirements with two-way traceability through six layers; TOGAF's Architecture Development Method cycles from vision through business, information systems and technology architecture to governance and change management.
- A system owner is accountable for a system; a data owner is accountable for the data in it. Both need to be named.
- Risk acceptance is a written, time-limited decision by someone with authority to live with a named risk; unowned risk is not accepted risk.
- Colonial Pipeline's breach came through a legacy VPN profile that wasn't meant to be in use, had only single-factor authentication and didn't show up in pen testing; inventories with owners, and decision records with review dates, are how you find yours.

### Key terms

- **Business requirement:** Something the organization needs a system to do, in business terms, owned by a business stakeholder.
- **Security requirement:** A statement of what a system must do, or must never allow, to protect a business requirement.
- **Acceptance criterion:** A specific, testable condition that shows a requirement has been met.
- **Requirements traceability:** The ability to follow each requirement to the needs, decisions, controls and tests linked to it, in both directions.
- **Architecture decision record (ADR):** A short, numbered record of one design decision with its context, status and consequences, kept in version control.
- **SABSA:** Sherwood Applied Business Security Architecture, a method that derives security architecture from business requirements through six layers, with two-way traceability.
- **TOGAF:** The Open Group's standard for enterprise architecture, covering the business, data, application and technology domains.
- **Architecture Development Method (ADM):** TOGAF's cycle of architecture phases, from the Preliminary phase and Architecture Vision to Architecture Change Management, with Requirements Management at the center.
- **System owner:** The person accountable for a system's operation, maintenance and security across its life.
- **Data owner:** The person accountable for a set of data: who may access it, how it is classified and how long it is kept.
- **Risk acceptance:** A documented, usually time-limited decision by someone with authority to live with a specific risk instead of reducing it further.

## Check your answers

1. **(a) is a business requirement** (what researchers need, no technology). **(b) is a security requirement** derived from it: it says what must be true to make tablet uploads safe.
2. A good answer: "Vendor access uses named accounts with MFA, is approved for at most 8 hours at a time and reaches only the instrument network." Acceptance criterion: "the monthly access review finds 0 shared vendor accounts and 0 vendor sessions longer than 8 hours." Verification: "monthly access review by Joe." Any version with a number or clear pass/fail condition, an owner and a check frequency is fine.
3. **Backward traceability failed**: a control exists that traces to no requirement. Find out who created the rule and why. If no business need justifies it, remove it (least functionality); if one does, document the requirement and record the decision in an ADR with an owner.
4. **So the reasoning survives.** A deleted record lets the next team repeat the mistake (for example, bring back a shared vendor account) without knowing it was rejected and why. A superseded record also shows auditors when a risky decision was replaced.
5. **The data owner, Dana.** She's accountable for who may see the research data. Joe, the system owner, carries out the change once she approves it.
6. **No.** That's not a usable record. A proper acceptance names the specific risks and their scores, who accepted them and their authority to do so, the reason, the date, an expiry or review date, and any conditions (for example, "until the next budget cycle, with monthly monitoring").

**Try it answers.**

1. The real run printed `S6 ok` under B5 and `gaps: 2`. The two remaining gaps are **S3** (no owner) and **S4** (no acceptance criterion or verification method). Note that S6's criterion contains digits (365, 5); it passes the crude check and is also genuinely testable.
2. **ADR 0001** is flagged: its line ends `review=2027-03-01 REVIEW-OVERDUE`. ADR 0003's review date (2027-05-05) hasn't passed yet, and ADR 0002 is superseded, so it isn't checked. ADR 0001's owner, Joe, should review whether a single reverse proxy is still the right decision (for example, given the single-point-of-failure consequence), then either update the review date or write a new ADR that supersedes it.
3. `adrs.sh` printed the ADR 0003 line with `owner=-` and the flag `NO-OWNER` at the end, and `git diff --stat` showed `docs/adr/0003-vendor-access-through-jump-host.md | 1 -` and `1 file changed, 1 deletion(-)`. Because the ADRs are in git, the change is visible and reversible: after `git checkout -- .` the last line was back to `owner=jdoe` with no flag.
4. It returns **`vpn-profile-legacy`** only. Find who created it and why, check its logs for any recent sign-ins, disable it, and either delete it or give it an owner and a recorded decision. That's the Colonial lesson applied.
5. The checker still prints `gaps: 3`, the worked example's count, so it doesn't include S7: `trace.py` loops over business needs, and there's no B9, so S7 is never printed. That's the forward-only blind spot. The backward check prints one line, for **S7**, the 8443 rule from question 3. Find who asked for it and why. If no business need justifies it, remove the rule (least functionality); if one does, write the business requirement, give S7 an owner, an acceptance criterion and a verification method, and record the decision in an ADR.
6. Only the **second** filter finds `fileshare-old`. The asset has no `owner` field, so `.owner` is `null`, and `null == ""` is false: the first filter skips it. `.owner // ""` turns the `null` into `""`, so the second filter treats a missing owner like an empty one and lists `vpn-profile-legacy`, `kestrel-shared` and `fileshare-old`.
7. Either order can be right if you can defend it. The sample deals with `vpn-profile-legacy` first: disabling an unused, unowned entry point is quick, cheap and reversible, and it's exactly Colonial's mistake. `kestrel-shared` is in active use, so removing it before the named jump host accounts work would stop instrument support (B3); it gets a firm date instead. Choosing `kestrel-shared` first is also defensible, because a shared account that reaches every server and was used nine days before the decision is a live exposure. Either way, the remaining risk must be named and reduced meanwhile (for example, change its password, limit it to the instrument network and review every use), and accepted in writing by people with the authority: Joe as owner of the remote-access systems, together with Dana, because the account can reach the server that holds her data and, as Common mistakes says, the business owns the data and the risk. The record names the risk, who accepted it, the reason, the conditions and an end date, as in question 6.

## Sources and further reading

Sources and facts checked as of November 5, 2026.

- U.S. Senate Committee on Homeland Security and Governmental Affairs, [Threats to Critical Infrastructure: Examining the Colonial Pipeline Cyber Attack](https://www.hsgac.senate.gov/hearings/threats-to-critical-infrastructure-examining-the-colonial-pipeline-cyber-attack/) (hearing, June 8, 2021): Joseph Blount's written testimony, linked from that page, says the attacker "exploited a legacy virtual private network (VPN) profile that was not intended to be in use," that the attack "encrypted our IT systems," and that the product Colonial transports "accounts for nearly half of the fuel consumed on the East Coast."
- U.S. Senate, [S. Hrg. 117-429, Threats to Critical Infrastructure: Examining the Colonial Pipeline Cyber Attack](https://www.govinfo.gov/content/pkg/CHRG-117shrg46569/html/CHRG-117shrg46569.htm) (GovInfo, official transcript of the June 8, 2021 hearing): Blount: "in the case of this particular legacy VPN, it did only have single-factor authentication" and "That we could not see and it did not show up in any pen testing, that is unfortunate."
- Michael Nygard, [Documenting Architecture Decisions](https://www.cognitect.com/blog/2011/11/15/documenting-architecture-decisions) (Cognitect, November 15, 2011): title, context, decision, status and consequences; superseded records are kept; records live in the project repository.
- NIST, [SP 800-160 Vol. 1 Rev. 1, Engineering Trustworthy Secure Systems](https://csrc.nist.gov/pubs/sp/800/160/v1/r1/final) (November 16, 2022).
- NIST, [SP 800-37 Rev. 2, Risk Management Framework for Information Systems and Organizations](https://csrc.nist.gov/pubs/sp/800/37/r2/final) (December 20, 2018): the RMF "establishes responsibility and accountability for the controls"; its Appendix D describes the system owner role.
- NIST CSRC Glossary, [information owner](https://csrc.nist.gov/glossary/term/information_owner): "Official with statutory or operational authority for specified information and responsibility for establishing the controls for its generation, collection, processing, dissemination, and disposal" (source: SP 800-37 Rev. 2 and others).
- Center for Internet Security, [CIS Controls Assessment Specification for Controls v8.1, Control 1: Inventory and Control of Enterprise Assets](https://cas.docs.cisecurity.org/en/latest/source/Controls1/): Safeguard 1.1 asks the inventory to record the "enterprise asset owner, department for each asset" and to "Review and update the inventory of all enterprise assets bi-annually, or more frequently."
- Further reading: the [adr.github.io](https://adr.github.io/) community site collects ADR templates and tools.
- SABSA Institute, [SABSA Executive Summary](https://sabsa.org/sabsa-executive-summary/) (read December 10, 2026): "business-driven, risk and opportunity focused" security architectures that traceably support business objectives, the business requirements engineering framework known as Attributes Profiling, open use, development since 1995, and integration with TOGAF.
- Wikipedia, [Sherwood Applied Business Security Architecture](https://en.wikipedia.org/wiki/Sherwood_Applied_Business_Security_Architecture) (read December 10, 2026): the matrix of six layers and six questions, its Zachman-like structure, and the business attributes profile in the Conceptual layer. A secondary source.
- The Open Group, [The TOGAF Standard](https://www.opengroup.org/togaf) (read December 10, 2026): the 10th edition. Wikipedia, [The Open Group Architecture Framework](https://en.wikipedia.org/wiki/The_Open_Group_Architecture_Framework) (read December 10, 2026): the four domains, the ADM as its core, and the 10th edition's launch in April 2022. The Open Group's own online documentation needed a sign-in and wasn't used.
- Sparx Systems, [Enterprise Architect User Guide: ADM documentation](https://sparxsystems.com/enterprise_architect_user_guide/17.2/adm_documentation.html) (read December 10, 2026): the ADM's Preliminary phase, phases A to H and Requirements Management.

---

[Module 13 overview](00_Module_overview.md)

Next: [Trust zones and management paths](13-02_trust-zones.md) (Lesson 13.2)

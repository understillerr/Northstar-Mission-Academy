# Lesson 20.7: Releasing safely

Module 20: Secure development and supply chain · about 130 minutes · status: reviewed · facts checked 2026-11-06

## Why this matters

On August 1, 2012, Knight Capital's automated order router sent orders into the market that nobody intended. In about 45 minutes it obtained over 4 million executions in 154 stocks, more than 397 million shares, and Knight lost more than $460 million. The SEC's order, published October 16, 2013, explains how. Knight had stopped using an old function called Power Peg in 2003 but left its code on the production servers. New code for a New York Stock Exchange program repurposed a flag that had once switched Power Peg on. A technician copied the new code to seven of eight servers and missed the eighth; nobody else reviewed the deployment, and Knight had no written procedures that required such a review. When the orders started, Knight removed the new code from the seven correct servers, and the SEC found that this made things worse. Knight paid a $12 million penalty.

None of that needed an attacker. It took an environment nobody checked, a deployment without a record or a second pair of eyes, a rollback that assumed going back was safe, and dead code that nobody owned. Northstar is about to release `portal-export 1.4.0`, the export fix from earlier lessons. This lesson takes that release from staging to production and checks each of those failure points.

## Before you start

- Recall change control and emergency changes from [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6), and rollback from [Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6).
- Recall changelogs from [Documentation and reproducibility](../08_Scripting_automation_and_version_control/08-08_documentation.md) (Lesson 8.8), canary deployments from [Prioritizing and patching](../18_Vulnerability_management/18-04_patching.md) (Lesson 18.4), and system owners from [Architecture from requirements](../13_Security_architecture_and_resilience/13-01_security-architecture.md) (Lesson 13.1).
- Recall configuration drift from [Baselines, updates and server roles](../07_Windows/07-07_windows-baselines.md) (Lesson 7.7), detection-as-code from [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4), build artifacts from [Build and release integrity](20-06_build-integrity.md) (Lesson 20.6), and digests from [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Git and Python 3. Nothing needs root or the network. Tested on Kali 2026.2 with Git 2.53.0 and SQLite 3.46.1 through Python 3.13.12, and re-run on Ubuntu 24.04 under WSL2 with Git 2.43.0 and SQLite 3.45.1 through Python 3.12.3, with the same output apart from the SQLite version line.

The environments, change record format, inventory, detection rule and checker scripts are made-up teaching models, not a real change management tool, SIEM or rule format. Every hostname ends in `.example`, every person and ticket is invented, and the log events are made-up samples that reuse the attacker address from Northstar's portal incident. Git and SQLite are real. Work in `~/m20lab/release`; commit dates are fixed so your commit IDs match these.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Check that non-production environments don't reach production systems, secrets or data, and that the artifact tested is the one released.
- Turn a commit list into release notes, check a change record for the fields an approver needs, and write a small gate that refuses a record that breaks the policy.
- Explain why rolling back code can fail after a schema change, and plan a change that can be rolled back.
- Find items without owners and items left running after a system is retired.
- Version detection rules with the application, and catch a detection broken by a log change.

## Environment separation

### The problem

Northstar tests releases in staging before production. When staging was set up, it was quicker to point it at the production database "just for now", with the production export token and a copy of production data so tests looked realistic.

### Keeping environments apart

Most teams run at least three environments: development, where code is written; staging or test, where releases are checked under production-like conditions; and production, which serves real users and data. NIST's Secure Software Development Framework (SSDF, SP 800-218) says to separate and protect each environment involved in development, and gives, as an example, network segmentation and access controls that separate those environments from each other and from production.

Separation means no shared databases, no shared secrets and no real personal data outside production unless it's protected as well as production is. A test that deletes rows in staging must not be able to delete production rows. Staging admins shouldn't be production admins by default.

Separation has a counterpart: **Promotion** is moving the same built artifact, identified by its digest, from one environment to the next, rather than rebuilding it for each. What staging tested is then exactly what production runs.

### Worked example: check the environments

The block describes Northstar's three environments as data and checks whether development or staging shares production's database or secret, or holds production data, and whether production runs the artifact staging tested.

**Linux**

```bash
# Make the lab folder and move into it (-p: no error if it already exists)
mkdir -p ~/m20lab/release && cd ~/m20lab/release
# Write envs.json: each made-up environment's database, secret, data, admins and artifact
cat > envs.json <<'EOF'
{"dev":     {"database": "db.dev.northstar.example/portal",  "secret": "export-token/dev",  "data": "synthetic",
             "admins": ["jlee", "mkhan", "rsato"], "artifact": "built locally"},
 "staging": {"database": "db.prod.northstar.example/portal", "secret": "export-token/prod", "data": "copy of production",
             "admins": ["jlee", "mkhan", "rsato"], "artifact": "sha256:5c253e13e83d404a"},
 "prod":    {"database": "db.prod.northstar.example/portal", "secret": "export-token/prod", "data": "production",
             "admins": ["mkhan"], "artifact": "sha256:5c253e13e83d404a"}}
EOF
# Write envcheck.py: reports any non-production environment that reaches production
cat > envcheck.py <<'PY'
"""Teaching check: does any non-production environment reach production? Made-up environments."""
import json, sys
envs = json.load(open(sys.argv[1] if len(sys.argv) > 1 else 'envs.json'))
prod = envs['prod']
for name in ('dev', 'staging'):
    e, problems = envs[name], []
    for key in ('database', 'secret'):
        if e[key] == prod[key]:
            problems.append('uses the production ' + key)
    if 'production' in e['data']:
        problems.append('holds production data')
    print('%-8s %s' % (name, '; '.join(problems) or 'separate from production'))
same = envs['staging']['artifact'] == prod['artifact']
print('prod artifact %s staging' % ('matches' if same else 'DIFFERS FROM'))
PY
# Check the environments
python3 envcheck.py
```
```text
dev      separate from production
staging  uses the production database; uses the production secret; holds production data
prod artifact matches staging
```

Development is separate. Staging fails all three checks: it writes to the production database with the production token and holds a copy of production data. A staging test run is a production change. The promotion check passes: staging and production name the same digest, the archive from [Build and release integrity](20-06_build-integrity.md) (Lesson 20.6), so what was tested is what ships. The digests here are cut to 16 hex characters to fit the page; a real promotion compares the full 64-character SHA-256 digest, because a shortened one identifies the artifact far less strongly.

The checker is narrower than the rules above. It ignores the `admins` lists, so it never notices that mkhan administers development, staging and production. It decides "production data" only by looking for the word `production` in the `data` field, so it can't tell whether masked data is really masked. A real review checks access and data handling directly.

### Check your understanding

1. A colleague says staging is safe because it runs the same artifact as production. Explain why that isn't enough.
2. A colleague wants to rebuild the release for production rather than promote it. Explain why promoting by digest is better.

## Release notes and change records

### The problem

Jordan Lee (`jlee`) needs approval to put 1.4.0 into production on November 17. Approvers will see two documents: what changed, and the plan for changing production.

### Two records for two readers

**Release notes** are a description of a release written for the people who use or run it: what changed, what they must do, and what might break. They differ from a commit log, which is written for developers, and from a changelog, which lists notable changes per version. Google's SRE book describes its release system producing a report of every change in a release, archived with the build artifacts, so problems can be traced to changes. The raw list is the input; release notes add the meaning.

A **Change record** is the entry in a change control process that describes one planned change to production: what will change, which artifact, where it was tested, the risk, the rollback plan, the approval and the time window. It's what change control reviews and keeps. NIST's SSDF also says to archive each release with the files and data needed to analyze it later, such as integrity verification and provenance information.

### Worked example: from commits to a change record

The block builds a small repository with fixed dates, tags v1.3.0 and v1.4.0, and lists the commits between the tags. Then it checks Jordan's change record for required fields.

**Linux**

```bash
# Delete any old copy, create a fresh repository, portal-export, with branch main, and move into it
cd ~/m20lab/release && rm -rf portal-export && git init -q -b main portal-export && cd portal-export
# Set jlee as author and committer for every commit in this shell
export GIT_AUTHOR_NAME=jlee GIT_AUTHOR_EMAIL=jlee@northstar.example GIT_COMMITTER_NAME=jlee GIT_COMMITTER_EMAIL=jlee@northstar.example
# Define c DATE MESSAGE: stage everything (-A) and commit with that date fixed, so the commit IDs match the lesson's
c() { git add -A; GIT_AUTHOR_DATE="$1 10:00:00 +0000" GIT_COMMITTER_DATE="$1 10:00:00 +0000" git commit -q -m "$2"; }
# Write config/logging.json, which names the export log field export_count
mkdir -p config && printf '{"export_log_field": "export_count"}\n' > config/logging.json
# Write export.py, commit it on October 20 and tag that commit v1.3.0
printf 'MAX_ROWS = None\n' > export.py && c 2026-10-20 'Add CSV export endpoint' && git tag v1.3.0
# Clamp the row count and commit on November 11
printf 'MAX_ROWS = 100\n' > export.py && c 2026-11-11 'Clamp export row count to 1-100 (NS-412)'
# Rename the logged field to rows_requested and commit on November 12
printf '{"export_log_field": "rows_requested"}\n' > config/logging.json && c 2026-11-12 'Log rows_requested instead of export_count'
# Add the schema migration and commit on November 12
printf 'ALTER TABLE exports RENAME COLUMN count TO max_rows;\n' > migrate.sql && c 2026-11-12 'Rename exports.count to max_rows'
# Change only a comment in export.py and commit on November 13
printf 'MAX_ROWS = 100  # rows per export\n' > export.py && c 2026-11-13 'Fix comment'
# Tag this commit v1.4.0
git tag v1.4.0
# List the commits between the tags, oldest first (--reverse), each as subject, short ID and short date
git log --reverse --format='- %s (%h, %ad)' --date=short v1.3.0..v1.4.0
```
```text
- Clamp export row count to 1-100 (NS-412) (495eb6b, 2026-11-11)
- Log rows_requested instead of export_count (259023c, 2026-11-12)
- Rename exports.count to max_rows (4d5d5e7, 2026-11-12)
- Fix comment (f5a0751, 2026-11-13)
```

How the block works.

- It starts with `rm -rf portal-export`, which deletes the practice repository it made last time, so a rerun starts clean and prints the same commit IDs; don't keep your own work in that folder.
- `git init -q -b main` creates the repository quietly with a branch called main.
- The `export` line sets environment variables that Git reads for the author and committer names, and they stay set in this terminal until you close it, so open a new terminal before you use Git for your own work.
- `c` is a shell function: it stages everything with `git add -A` and commits with the message in `$2`, setting the author and committer dates to the day in `$1`. Fixed names, dates and contents are why your commit IDs match these.
- A tag is a fixed name pinned to one commit; `git tag v1.3.0` names the current commit. `v1.3.0..v1.4.0` means the commits reachable from v1.4.0 but not from v1.3.0: the four made after the first tag.
- In the format, `%s` is the commit subject, `%h` the short commit ID and `%ad` the author date (`--date=short` prints just the day), and `--reverse` lists the oldest first.

If your IDs differ, check that you ran the whole block in one go and that `git config --global commit.gpgsign` prints nothing or `false`, because a signed commit gets a different ID.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/release
# Write change.json: jlee's change record for the release
cat > change.json <<'EOF'
{"id": "CHG-1042", "summary": "Release portal-export 1.4.0 to production",
 "artifact": "sha256:5c253e13e83d404a", "tested_in": "staging", "author": "jlee", "approver": "jlee",
 "risk": "Schema change to exports table; log field renamed", "window": "2026-11-17 18:00-19:00 UTC"}
EOF
# Write changecheck.py: checks the change record's required fields and that the approver isn't the author
cat > changecheck.py <<'PY'
"""Teaching check of a change record's required fields. Made-up record format."""
import json, sys
r = json.load(open(sys.argv[1] if len(sys.argv) > 1 else 'change.json'))
REQUIRED = ['summary', 'artifact', 'tested_in', 'risk', 'rollback_plan', 'approver', 'window']
problems = ['missing ' + f for f in REQUIRED if not r.get(f)]
if r.get('approver') and r['approver'] == r.get('author'):
    problems.append('approver is the author')
if not r.get('artifact', '').startswith('sha256:'):
    problems.append('artifact is not a digest')
print('%s: %s' % (r['id'], '; '.join(problems) or 'ready for approval'))
PY
# Check the change record
python3 changecheck.py
```
```text
CHG-1042: missing rollback_plan; approver is the author
```

The commit list is accurate and not enough. Release notes for operators must say what these lines mean: export requests are now capped at 100 rows (NS-412); the log field `export_count` is renamed `rows_requested`, so anything that reads it must change; the exports table column `count` is renamed `max_rows`. "Fix comment" doesn't need to be in them at all.

The change record check found two problems. There is no rollback plan, and Jordan is named as the approver of Jordan's own change. The checker only tests that each required field is present and not empty, and it compares names exactly: a rollback plan that says "TBD" would pass, and so would `JLee` as the approver. Judging whether the plan would work is the approver's job. The record also mentions a schema change in its risk field, which is exactly the case where a rollback plan matters most.

### Check your understanding

3. Which two lines in the commit list would an operator most need explained, and why?
4. A developer asks why the change record check rejected the change they approved themselves. Explain the reason.

## Rollback and state

### The problem

The obvious rollback plan for 1.4.0 is "redeploy 1.3.0". That works for code. It doesn't undo changes to data, and 1.4.0 renames a database column.

### Code rolls back, state doesn't

A deployment changes two kinds of things. Code and configuration can be swapped back to a previous version. State, such as database schemas, stored data, queued messages and issued credentials, keeps whatever the new version did to it. If the old code can't work with the new state, the rollback fails exactly when it's needed, as Knight's did.

The usual fix for schemas is **Expand and contract**: change a schema or interface in three steps. Expand adds the new form alongside the old one, migrate moves every reader and writer to the new form, and contract removes the old form once nothing uses it. Martin Fowler's site describes the same pattern as parallel change, with a database refactoring example in which the migrate phase is the transition between the original and the new schema. During the expand and migrate steps, both the old and new code work, so rolling back is safe. Only the contract step is one-way, and it happens after the new release has proven itself. A canary deployment, from [Prioritizing and patching](../18_Vulnerability_management/18-04_patching.md) (Lesson 18.4), limits how many users meet a bad release first, but it doesn't make a schema change reversible: the canary and the rest of production usually share one database.

### Worked example: two migration plans

The script uses real SQLite to try both plans on a one-row exports table. Plan A renames the column in one step, as 1.4.0's `migrate.sql` does. Plan B adds the new column, copies the values, and leaves the old one.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/release
# Write state.py: in a real SQLite database, compares a destructive column rename with expand and contract
cat > state.py <<'PY'
"""Real SQLite: a destructive rename versus expand and contract. Made-up exports table."""
import sqlite3
APP_130 = 'SELECT user, count FROM exports'
APP_140 = 'SELECT user, max_rows FROM exports'
def fresh():
    db = sqlite3.connect(':memory:')
    db.execute('CREATE TABLE exports (user TEXT, count INTEGER)')
    db.execute("INSERT INTO exports VALUES ('researcher7', 50)")
    return db
def run(db, label, sql):
    try:
        print('  %-30s %s' % (label, db.execute(sql).fetchall()))
    except sqlite3.Error as e:
        print('  %-30s ERROR: %s' % (label, e))
print('SQLite', sqlite3.sqlite_version)
print('Plan A: rename the column in one step')
db = fresh()
db.execute('ALTER TABLE exports RENAME COLUMN count TO max_rows')
run(db, 'app 1.4.0 after migration', APP_140)
run(db, 'rolled back to app 1.3.0', APP_130)
print('Plan B: expand now, contract later')
db = fresh()
db.execute('ALTER TABLE exports ADD COLUMN max_rows INTEGER')
db.execute('UPDATE exports SET max_rows = count')
run(db, 'app 1.4.0 after expand', APP_140)
run(db, 'rolled back to app 1.3.0', APP_130)
PY
# Run both schema changes against both app versions
python3 state.py
```
```text
SQLite 3.45.1
Plan A: rename the column in one step
  app 1.4.0 after migration      [('researcher7', 50)]
  rolled back to app 1.3.0       ERROR: no such column: count
Plan B: expand now, contract later
  app 1.4.0 after expand         [('researcher7', 50)]
  rolled back to app 1.3.0       [('researcher7', 50)]
```

After plan A, 1.4.0 works and a rollback to 1.3.0 fails with `no such column: count`. After plan B, both versions read the table. In a real migration, 1.4.0 would also write both columns until the contract step, so rows it creates are visible to 1.3.0 after a rollback. The rollback plan for CHG-1042 now has two parts: redeploy 1.3.0 by digest, and use expand and contract so the schema doesn't block it. Plan B changes 1.4.0 itself: `migrate.sql` must add and copy the column instead of renaming it. That's a new commit and a new build with a new digest, so the new build must pass staging again, and the record's `artifact` field must name that digest, not `sha256:5c253e13e83d404a`. The demo also only reads. Rows that 1.3.0 writes after a rollback fill only `count`, so the next attempt at 1.4.0 must copy them again.

The picture sets the two plans side by side and shows where a rollback stays safe.

![The lesson's two migration plans on the exports table, run in SQLite 3.45.1. Plan A renames count to max_rows in one step: app 1.4.0 reads researcher7, 50, but a rollback to app 1.3.0 fails with no such column: count. Plan B expands first, adding max_rows and copying count into it: both app 1.4.0 and a rolled-back app 1.3.0 read researcher7, 50. In expand and contract, rollback stays safe through expand and migrate; only the later contract step, removing count once nothing uses it, is one-way](assets/20-07-migration.svg)

### Check your understanding

5. A colleague is puzzled that plan A's rollback failed when the 1.3.0 code hadn't changed. Explain what went wrong.
6. When is the contract step safe to run, and why is it the only step that can't be rolled back?

## Ownership and decommissioning

### The problem

Release 1.4.0 completes a migration Northstar started in October: the old export service, export-v1, was retired on October 1 in this made-up history. Its endpoint was disabled. Nobody checked what else belonged to it.

### Everything needs an owner and an end

Every item in an asset inventory needs an owner: a person or team accountable for keeping it secure and for retiring it. Items without owners don't get patched, rotated or removed. **Decommissioning** is retiring a system completely: disabling it, then removing or revoking everything that belongs to it, such as DNS records, credentials, scheduled jobs, firewall rules and data, and keeping only what a retention requirement says to keep. Knight's Power Peg code is an example of decommissioning left half done. The function was out of use for nine years, but the code stayed where a single flag could wake it.

### Worked example: what export-v1 left behind

The block checks a slice of Northstar's inventory for items with no owner and items still active for a retired system.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/release
# Write inventory.json: each item's system, owner and state
cat > inventory.json <<'EOF'
[{"item": "PortalWeb (service)",            "system": "portal",    "owner": "jdoe",         "state": "active"},
 {"item": "PortalWorker (service)",         "system": "portal",    "owner": "jdoe",         "state": "active"},
 {"item": "/api/v1/export endpoint",        "system": "export-v1", "owner": "research-eng", "state": "disabled"},
 {"item": "export-v1.northstar.example DNS", "system": "export-v1", "owner": "",             "state": "active"},
 {"item": "export-v1 API token",            "system": "export-v1", "owner": "research-eng", "state": "active"},
 {"item": "nightly-export-v1 job",          "system": "export-v1", "owner": "",             "state": "active"},
 {"item": "export-v1 logs",                 "system": "export-v1", "owner": "security",     "state": "archived"}]
EOF
# Write decom.py: flags items without an owner, and items still active for a retired system
cat > decom.py <<'PY'
"""Teaching decommissioning check: anything without an owner, and anything still active for a retired system."""
import json, sys
RETIRED = {'export-v1'}
for i in json.load(open(sys.argv[1] if len(sys.argv) > 1 else 'inventory.json')):
    problems = []
    if not i['owner']:
        problems.append('no owner')
    if i['system'] in RETIRED and i['state'] == 'active':
        problems.append('still active after retirement')
    print('%-32s %s' % (i['item'], '; '.join(problems) or 'ok'))
PY
# Check the inventory
python3 decom.py
```
```text
PortalWeb (service)              ok
PortalWorker (service)           ok
/api/v1/export endpoint          ok
export-v1.northstar.example DNS  no owner; still active after retirement
export-v1 API token              still active after retirement
nightly-export-v1 job            no owner; still active after retirement
export-v1 logs                   ok
```

The live portal items, the services PortalWeb and PortalWorker, have owners and pass. Passing says only that a record has an owner and doesn't belong to a retired system. It doesn't say the item belongs on the server: an intruder's service entered here with an owner would print `ok` too, so compare the inventory with the known-good baseline from [Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5) as well. The disabled endpoint and the archived logs pass too, because the checker only flags items marked `active`. That's a teaching shortcut: a disabled endpoint whose code is still deployed is what Power Peg was, so its code should be removed in a later release, and the logs should be kept only as long as retention requires. Three export-v1 items are still active: a DNS name with no owner, an API token that still works, and a nightly job with no owner that still runs. The DNS name risks what's called subdomain takeover: if the record is an alias (a CNAME record) pointing at a cloud or third-party service that has been deleted, someone else can claim that service and serve content under Northstar's name. Module 21 covers it. The two ownerless items need an owner now (the token already has one, research-eng), and all three need removal or revocation, each recorded in a change record of its own.

### Check your understanding

7. A colleague says the endpoint was disabled on October 1, so its API token doesn't matter. Explain why the active token is still a risk.
8. A colleague thinks an item due for removal doesn't need an owner. Explain why "no owner" still matters.

## Configuration and detection versioning

### The problem

Release 1.4.0 renames the export log field. The SOC's detection for large exports reads that field. Nobody on the release team owns the detection, and nobody in the SOC reads application commits.

### Version everything that changes behavior

Configuration changes behavior as much as code does. Google's SRE book notes that configuration changes are a potential source of instability, which is why configuration belongs in version control, reviewed and released like code, with drift checked against the versioned copy.

Detections depend on configuration they don't control: log formats, field names and event sources. With detection-as-code, rules live in version control with tests. Rule formats help track versions. The Sigma specification, version 2.1.0, gives each rule an `id`, a creation `date`, a `modified` date, a `status` such as `stable`, `test` or `deprecated`, and `related` links for rules that were derived, renamed or made obsolete. Sigma has no rule version number: a changed rule keeps its `id` and gets a new `modified` date. The `version` field in this lesson's rule belongs to the made-up format. The missing piece is connecting the two: an application release that changes a log field should run the detection tests that read it.

### Worked example: a field rename breaks a detection

The block shows the logging change between the two tags with real `git diff`, then tests the SOC's rule against one made-up event from each release.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/release
# Show how the logging config changed between the tags (-C runs Git in that folder)
git -C portal-export diff v1.3.0 v1.4.0 -- config/logging.json
# Write rule-v1.json: the detection rule, which reads the field export_count
cat > rule-v1.json <<'EOF'
{"title": "Large export requested", "version": 1, "modified": "2026-10-20",
 "field": ["export_count"], "threshold": 100}
EOF
# Write events.json: one made-up large export event per release
cat > events.json <<'EOF'
[{"release": "1.3.0", "src_ip": "203.0.113.77", "export_count": 500},
 {"release": "1.4.0", "src_ip": "203.0.113.77", "rows_requested": 500}]
EOF
# Write dettest.py: runs a rule against each release's event
cat > dettest.py <<'PY'
"""Teaching detection test: run a rule against one made-up event per release."""
import json, sys
rule = json.load(open(sys.argv[1]))
for ev in json.load(open('events.json')):
    value = next((ev[f] for f in rule['field'] if f in ev), None)
    hit = value is not None and value > rule['threshold']
    print('rule v%d on %s event: %s' % (rule['version'], ev['release'], 'ALERT' if hit else 'MISSED (no matching field)' if value is None else 'no alert'))
PY
# Test version 1 of the rule
python3 dettest.py rule-v1.json
```
```text
diff --git a/config/logging.json b/config/logging.json
index 858ff95..28a05a4 100644
--- a/config/logging.json
+++ b/config/logging.json
@@ -1 +1 @@
-{"export_log_field": "export_count"}
+{"export_log_field": "rows_requested"}
rule v1 on 1.3.0 event: ALERT
rule v1 on 1.4.0 event: MISSED (no matching field)
```

`git -C portal-export` runs Git as if you were inside that folder. In the diff, the `-` line is the file at v1.3.0 and the `+` line is the file at v1.4.0, `@@ -1 +1 @@` says line 1 changed, and the `index` line gives short IDs of the two file versions. So the diff shows a one-line configuration change.

In `dettest.py`, `next(...)` takes the value of the first field in the rule's list that the event has, or `None` if it has none, and the last line picks `ALERT`, `no alert` or `MISSED` from that value. The rule still alerts on 1.3.0 events and misses the same request from 1.4.0 entirely: no error, no alert, just silence.

A release that ran the detection tests would have failed here, before production, and the release notes would have told the SOC. This script only prints its verdict and always exits with status 0; a test in a real pipeline must exit with a nonzero status on a miss, or the pipeline won't stop. Release safety includes the security monitoring around the release, which is part of what Mission 20 checks.

### Check your understanding

9. Explain to a release manager why a detection that stops firing after a release is harder to notice than a failed deployment.
10. What should the 1.4.0 release process have done so this rename couldn't ship silently?

## Common mistakes

**Letting staging touch production.** Shared databases, secrets or data make every test a production change. Separate them.

**Rebuilding for each environment.** Promote the tested artifact by digest.

**Treating a commit log as release notes.** Explain what operators and users must know, especially renamed fields and schema changes.

**Planning rollback for code only.** Schema and data changes can block it. Use expand and contract and keep the one-way step for later.

**Disabling a system and calling it retired.** Revoke credentials, remove DNS records and jobs, and give every leftover item an owner.

## Try it

This exercise takes about 80 minutes, and Part 7 is half of it. Work in `~/m20lab/release` for Parts 1 to 6; Part 7 makes a folder of its own. Parts 1 to 4 reuse files the worked examples made: `envs.json` and `envcheck.py`, `change.json` and `changecheck.py`, `rule-v1.json`, `events.json` and `dettest.py`, and `inventory.json` and `decom.py`. If one is missing (check with `ls`), rerun that worked example's **Linux** blocks from the top; they recreate the files and print the same output. Each command writes a new file with `-fixed`, `-v2` or `-after` in its name and leaves the originals alone, so you can rerun any part; to start a part again, just run it again, because it overwrites only its own new file. Nothing here needs sudo, an install or the network.

Each `python3 -c "..."` command runs the quoted Python: it loads a JSON file, `.update(...)` sets or replaces the named keys, and `json.dump` writes the result to a new file.

**Part 1: Separate staging from production**

Purpose: practice the environment check after a fix, and notice what it doesn't cover.

Do: give staging its own database, its own token and masked data in a copy, then rerun the check on the copy.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/release
# Copy the environments with staging given its own database, secret and masked data, as envs-fixed.json
python3 -c "import json; e = json.load(open('envs.json')); e['staging'].update(database='db.staging.northstar.example/portal', secret='export-token/staging', data='masked copy'); json.dump(e, open('envs-fixed.json', 'w'))"
# Check the fixed environments
python3 envcheck.py envs-fixed.json
```
```text
dev      separate from production
staging  separate from production
prod artifact matches staging
```

Expected: `dev` and `staging` both print `separate from production`, and the last line still says `matches`. Then look at the `admins` lists in `envs.json`: write one line on whether mkhan administering staging and production is acceptable, and what you'd ask for.

If it differs: `No such file or directory` means `envs.json` or `envcheck.py` is missing, so rerun the first worked example's block. If staging still reports production data, check the `data='masked copy'` part of the command: the checker flags any value containing the word `production`.

**Part 2: Complete the change record**

Purpose: practice fixing a change record so a second person can review it.

Do: add a different approver and a rollback plan in a copy of the record, then rerun the check.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/release
# Copy the change record with mkhan as approver and a rollback plan, as change-fixed.json
python3 -c "import json; r = json.load(open('change.json')); r.update(approver='mkhan', rollback_plan='Redeploy 1.3.0 by digest; schema uses expand and contract'); json.dump(r, open('change-fixed.json', 'w'))"
# Check the fixed record
python3 changecheck.py change-fixed.json
```
```text
CHG-1042: ready for approval
```

Expected: `CHG-1042: ready for approval`. Then answer one question in a line: if Northstar adopts plan B, which field of the record is now wrong, and why?

If it differs: if a file is missing, rerun the second block of the change record worked example (the one that writes `change.json`). If it still says `approver is the author`, check the spelling of `approver='mkhan'`.

**Part 3: Version the detection rule**

Purpose: practice the detection side of a log field rename.

Do: write version 2 of the rule that reads both field names, and rerun the test.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/release
# Write rule-v2.json: version 2, modified November 13, reading both rows_requested and export_count
python3 -c "import json; r = json.load(open('rule-v1.json')); r.update(version=2, modified='2026-11-13', field=['rows_requested', 'export_count']); json.dump(r, open('rule-v2.json', 'w'))"
# Test version 2 of the rule
python3 dettest.py rule-v2.json
```
```text
rule v2 on 1.3.0 event: ALERT
rule v2 on 1.4.0 event: ALERT
```

Expected: both events now print `ALERT`.

If it differs: `MISSED (no matching field)` on the 1.4.0 event means the field list lacks `rows_requested`. `FileNotFoundError` for `events.json` means you're in the wrong folder or the file is missing: `dettest.py` reads `events.json` from the folder you stand in, so `cd ~/m20lab/release` or rerun the detection worked example's block.

**Part 4: Finish decommissioning export-v1**

Purpose: practice closing out what a retired system left behind, and see what a clean report does and doesn't prove.

Do: in a copy of the inventory, give the ownerless export-v1 items an owner and mark every active export-v1 item removed, then rerun the check. `i['owner'] or 'research-eng'` keeps an existing owner and fills in research-eng only where the owner is empty.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/release
# Write inventory-after.json: every active export-v1 item given an owner and marked removed
python3 -c "
import json
inv = json.load(open('inventory.json'))
for i in inv:
    if i['system'] == 'export-v1' and i['state'] == 'active':
        i['owner'] = i['owner'] or 'research-eng'
        i['state'] = 'removed'
json.dump(inv, open('inventory-after.json', 'w'), indent=1)
"
# Check the inventory after decommissioning
python3 decom.py inventory-after.json
```
```text
PortalWeb (service)              ok
PortalWorker (service)           ok
/api/v1/export endpoint          ok
export-v1.northstar.example DNS  ok
export-v1 API token              ok
nightly-export-v1 job            ok
export-v1 logs                   ok
```

Expected: every line ends in `ok`. Then write one line each: what real work has to happen before those three records may say `removed`, in what order for the DNS name, and who owns removing the disabled endpoint's code.

If it differs: a line that still says `still active after retirement` or `no owner` means the command didn't write `inventory-after.json`, or you ran `decom.py` on `inventory.json`; rerun both lines. If `inventory.json` is missing, rerun the decommissioning worked example's block.

**Part 5: Write the 1.4.0 release notes**

Purpose: practice turning a commit list into notes for the people who run the release and the people who watch it.

Do: in a text editor, write `release-notes-1.4.0.txt` in at most ten lines, using only the commit list and the outputs in this lesson. Give operators and the SOC each a short section. Say what changed, what each reader must do and by when, and what might break. Leave out anything a reader doesn't need.

Expected: your notes cover the 100-row cap, the log field rename and what the SOC must change before the release, the column change and how it's migrated, and the rollback plan. Compare with the model under Try it answers.

If it differs: if a line just repeats a commit subject, rewrite it as what changed, what the reader must do, and what breaks if they don't.

**Part 6: Decide on CHG-1042**

Purpose: practice the approver's decision, including the rollback plan.

Do: as mkhan, the approver, write four to six lines on CHG-1042 as it stands after Part 2 (`change-fixed.json`): approve it, or send it back with what must change. Include a two-part rollback plan and what would trigger it.

Expected: a clear decision with reasons tied to this lesson's findings. Compare with the model under Try it answers.

If it differs: if your decision rests only on `ready for approval`, reread Part 2's question and the rollback worked example: the checker confirms the fields exist, not that the release is safe.

**Part 7: Write it from blank: a release gate**

Purpose: write the program that stands between a change record and production. A pipeline runs such a gate before each release and stops when its exit status isn't 0.

Do: start from an empty file and type the code yourself. You may look at this lesson's examples, at Module 8 and at Python's own documentation. Don't paste from them, and don't ask an AI assistant to write it, because the point is to find out what you can produce alone. This is a first step to Mission 20, which starts from the same two kinds of file, a change record and a policy. The rules there are different.

The first block makes the folder `~/m20lab/gate` with a made-up record and policy. The second saves the checker.

**Linux**

```bash
# Make the folder for this part and move into it
mkdir -p ~/m20lab/gate && cd ~/m20lab/gate
# Write record.json: the made-up change record for release 1.4.1
cat > record.json <<'EOF'
{"id": "CHG-1050", "summary": "Release portal-export 1.4.1", "author": "jlee", "day": "2026-12-28",
 "artifact": "sha256:af40b8d5a3544511a5aed865146fdb4161f9d6dbd13151a4b28730e507efbc17",
 "approvals": [
  {"by": "jlee",   "digest": "sha256:af40b8d5a3544511a5aed865146fdb4161f9d6dbd13151a4b28730e507efbc17"},
  {"by": "mkhan",  "digest": "sha256:af40b8d5a3544511a5aed865146fdb4161f9d6dbd13151a4b28730e507efbc17"},
  {"by": "pwalsh", "digest": "sha256:ee768a146e371b5752d4d13f42089dad7fa2969ff977a32373574dbede117a2a"}],
 "tests": {
  "unit":      {"result": "pass", "digest": "sha256:af40b8d5a3544511a5aed865146fdb4161f9d6dbd13151a4b28730e507efbc17"},
  "migration": {"result": "pass", "digest": "sha256:ee768a146e371b5752d4d13f42089dad7fa2969ff977a32373574dbede117a2a"}}}
EOF
# Write policy.json: what a record must have before it may go to production
cat > policy.json <<'EOF'
{"min_approvals": 2,
 "approvers": ["mkhan", "pwalsh", "jlee"],
 "required_tests": ["unit", "migration", "detections"],
 "freezes": [{"first": "2026-12-24", "last": "2027-01-03", "why": "year-end count"}]}
EOF
```

**Linux**

```bash
# Work in the folder for this part
cd ~/m20lab/gate
# Save the checker as check_gate.py
cat > check_gate.py <<'PY'
"""Judges gate.py (Lesson 20.7, Try it, Part 7). Start it from the folder that holds gate.py."""
import json, os, random, subprocess, sys, tempfile

GATE = os.path.abspath('gate.py')
rnd = random.Random()
failed = total = 0


def digest():
    return 'sha256:' + ''.join(rnd.choice('0123456789abcdef') for _ in range(64))


def run(*args):
    """Run gate.py with these arguments. Returns (status, output lines, error text)."""
    try:
        r = subprocess.run([sys.executable, GATE, *args], capture_output=True, text=True, timeout=5)
    except subprocess.TimeoutExpired:
        sys.exit('FAIL  gate.py was still running after 5 seconds: does it wait for input, or does a loop never end?')
    return r.returncode, r.stdout.splitlines(), r.stderr


def report(name, problem):
    global failed, total
    total += 1
    failed += bool(problem)
    print('%s  %s%s' % ('FAIL' if problem else 'PASS', name, ': ' + problem if problem else ''))


def judge(name, status, lines, *args):
    """Compare one run with the wanted status and lines. lines=None: a refusal on standard error."""
    got, out, err = run(*args)
    if 'Traceback' in err:
        problem = 'it crashed: ' + err.strip().splitlines()[-1]
    elif got != status:
        problem = 'exit status %s, wanted %s' % (got, status)
    elif lines is None:
        problem = 'standard output must stay empty' if out else '' if len(err.strip().splitlines()) == 1 else 'standard error must hold one line'
    else:
        problem = '' if out == lines else 'these are not the lines the specification asks for: %s' % out
    report(name, problem)


def made_up():
    """A new record and policy that hold every rule, with names, digests and days that change on each run."""
    a, b, c, author = rnd.sample(['mkhan', 'pwalsh', 'rsato', 'tgray', 'bcole', 'dana', 'jlee'], 4)
    tests = rnd.sample(['unit', 'migration', 'detections', 'restore', 'load'], 3)
    d, month = digest(), rnd.randint(1, 9)
    policy = {'min_approvals': 2, 'approvers': [a, b, c, author], 'required_tests': tests,
              'freezes': [{'first': '2027-%02d-10' % month, 'last': '2027-%02d-12' % (month + 1), 'why': 'stock count'}]}
    record = {'id': 'CHG-%d' % rnd.randint(2000, 9999), 'author': author, 'artifact': d, 'day': '2027-%02d-09' % month,
              'approvals': [{'by': a, 'digest': d}, {'by': b, 'digest': d}],
              'tests': {t: {'result': 'pass', 'digest': d} for t in tests}}
    return record, policy


def case(name, change, lines):
    """Change one thing in a good record, and judge. {id} is the record's id; {a}, {t} and {c} are its tests."""
    record, policy = made_up()
    first, second, third = policy['required_tests']
    change(record, policy, second)
    with tempfile.TemporaryDirectory() as tmp:
        paths = [os.path.join(tmp, n) for n in ('record.json', 'policy.json')]
        for path, data in zip(paths, (record, policy)):
            with open(path, 'w', encoding='utf-8') as f:
                json.dump(data, f)
        wanted = None if lines is None else [x.format(id=record['id'], a=first, t=second, c=third) for x in lines]
        judge(name, 2 if lines is None else 0 if lines[0].startswith('GO') else 1, wanted, *paths)


def rename(r, name):
    """Give the artifact this name everywhere in the record."""
    for x in [r, *r['approvals'], *r['tests'].values()]:
        x['artifact' if x is r else 'digest'] = name


if not os.path.isfile(GATE):
    sys.exit('FAIL  there is no gate.py in this folder yet')
source = open(GATE, encoding='utf-8', errors='replace').read()
if not source.strip():
    sys.exit('FAIL  gate.py is empty')
try:
    compile(source, 'gate.py', 'exec')
except (SyntaxError, ValueError) as e:
    sys.exit('FAIL  gate.py is not valid Python: %s' % e)

judge('the sample record and policy', 1, ['STOP approvals: 1 of 2', 'STOP test migration: other build',
      'STOP test detections: missing', 'STOP freeze: year-end count'], 'record.json', 'policy.json')
case('a record that holds every rule', lambda r, p, t: None, ['GO {id}'])
case('the artifact is a tag', lambda r, p, t: rename(r, 'portal-export:1.4.1'), ['STOP artifact: not a full digest'])
case('the digest is cut short', lambda r, p, t: rename(r, r['artifact'][:23]), ['STOP artifact: not a full digest'])
case('the digest has one character too many', lambda r, p, t: rename(r, r['artifact'] + '0'), ['STOP artifact: not a full digest'])
case('the digest holds a letter that is not hexadecimal', lambda r, p, t: rename(r, r['artifact'][:-1] + 'g'),
     ['STOP artifact: not a full digest'])
case('the digest is in capitals', lambda r, p, t: rename(r, 'sha256:' + 'AB' * 32), ['STOP artifact: not a full digest'])
case('one person approved twice', lambda r, p, t: r['approvals'].__setitem__(1, r['approvals'][0]), ['STOP approvals: 1 of 2'])
case('the author is one of the two', lambda r, p, t: r['approvals'][0].update(by=r['author']), ['STOP approvals: 1 of 2'])
case('an approver who is not on the list', lambda r, p, t: r['approvals'][0].update(by='visitor'), ['STOP approvals: 1 of 2'])
case('one approval was for another build', lambda r, p, t: r['approvals'][0].update(digest=digest()), ['STOP approvals: 1 of 2'])
case('an approval that names no build', lambda r, p, t: r['approvals'][0].pop('digest'), ['STOP approvals: 1 of 2'])
case('an approval that names no person', lambda r, p, t: r['approvals'][0].pop('by'), ['STOP approvals: 1 of 2'])
case('a policy that wants three people', lambda r, p, t: p.update(min_approvals=3), ['STOP approvals: 2 of 3'])
case('more people than the policy wants', lambda r, p, t: p.update(min_approvals=1), ['GO {id}'])
case('a test that failed', lambda r, p, t: r['tests'][t].update(result='fail'), ['STOP test {t}: failed'])
case('a test that was skipped', lambda r, p, t: r['tests'][t].update(result='skipped'), ['STOP test {t}: failed'])
case('a test without a result field', lambda r, p, t: r['tests'][t].pop('result'), ['STOP test {t}: failed'])
case('a test that names no build', lambda r, p, t: r['tests'][t].pop('digest'), ['STOP test {t}: other build'])
case('a test that failed, on another build', lambda r, p, t: r['tests'][t].update(result='fail', digest=digest()),
     ['STOP test {t}: other build'])
case('a required test without a result', lambda r, p, t: r['tests'].pop(t), ['STOP test {t}: missing'])
case('no test results at all', lambda r, p, t: r.pop('tests'),
     ['STOP test {a}: missing', 'STOP test {t}: missing', 'STOP test {c}: missing'])
case('a failed test the policy does not ask for', lambda r, p, t: r['tests'].update(extra={'result': 'fail', 'digest': digest()}),
     ['GO {id}'])
case('the first day of a freeze', lambda r, p, t: r.update(day=p['freezes'][0]['first']), ['STOP freeze: stock count'])
case('the last day of a freeze', lambda r, p, t: r.update(day=p['freezes'][0]['last']), ['STOP freeze: stock count'])
case('a day after the freeze', lambda r, p, t: r.update(day='2027-12-01'), ['GO {id}'])
case('a policy with no freeze planned', lambda r, p, t: p.update(freezes=[]), ['GO {id}'])
case('two freezes on one day', lambda r, p, t: p['freezes'].append({'first': r['day'], 'last': r['day'], 'why': 'audit'})
     or p['freezes'].append({'first': r['day'], 'last': r['day'], 'why': 'move'}), ['STOP freeze: audit', 'STOP freeze: move'])
case('a rebuild after approval and tests', lambda r, p, t: r.update(artifact=digest()) or p.update(required_tests=[t]),
     ['STOP approvals: 0 of 2', 'STOP test {t}: other build'])
case('a record with only an id and a day', lambda r, p, t: [r.pop(k) for k in ('author', 'artifact', 'approvals', 'tests')]
     and p.update(required_tests=[t]), ['STOP artifact: not a full digest', 'STOP approvals: 0 of 2', 'STOP test {t}: missing'])
case('a record without a day', lambda r, p, t: r.pop('day'), ['STOP freeze: no day'])
for key in ('min_approvals', 'approvers', 'required_tests', 'freezes'):
    case('a policy without ' + key, lambda r, p, t: p.pop(key), None)
judge('only one argument', 2, None, 'record.json')
judge('three arguments', 2, None, 'record.json', 'policy.json', 'policy.json')
judge('a file that does not exist', 2, None, 'record.json', 'no-such-file.json')
judge('a file that is not JSON', 2, None, 'check_gate.py', 'policy.json')
with tempfile.TemporaryDirectory() as tmp:
    path = os.path.join(tmp, 'list.json')
    with open(path, 'w') as f:
        f.write('[]')
    judge('a record that is a list', 2, None, path, 'policy.json')
    judge('a policy that is a list', 2, None, 'record.json', path)
print('%d of %d cases hold' % (total - failed, total))
sys.exit(1 if failed else 0)
PY
```

Write `gate.py`. It is called as `python3 gate.py RECORD POLICY`, with the names of two JSON files. It looks at four rules in this order and prints one line for each reason to stop:

| Rule | When it stops the release | Line |
| --- | --- | --- |
| Artifact | `artifact` isn't `sha256:` followed by exactly 64 characters from `0-9a-f` | `STOP artifact: not a full digest` |
| Approvals | Fewer different people than `min_approvals` count. A person counts who is in `approvers`, isn't the record's `author`, and approved the digest in `artifact` | `STOP approvals: 1 of 2` (those who count, then `min_approvals`) |
| Tests | For each name in `required_tests`, in that order: the record has no such test; or it tested another digest; or its `result` isn't `pass`. Print only the first of the three that applies | `STOP test NAME: missing`, `STOP test NAME: other build` or `STOP test NAME: failed` |
| Freeze | `day` is in a period of `freezes`, first and last day included. One line for each such period, in the order of the policy | `STOP freeze: ` and the period's `why` |

- **No reason to stop:** print `GO ` and the record's `id`, and exit with status 0.
- **One reason or more:** print only the `STOP` lines, and exit with status 1.
- **A field missing from the record** is a reason to stop, never a crash. Without `approvals`, nobody approved; without `tests`, every required test is missing; without `day`, print `STOP freeze: no day`. Every record has an `id`.
- **No answer possible:** not exactly two file names, a file that can't be read or isn't JSON, a file that doesn't hold one JSON object, or a policy that lacks one of its four fields. Print one line on standard error and nothing on standard output, and exit with status 2. A gate that can't read its rules must not say `GO`.

Days are written `YYYY-MM-DD`, so Python compares them correctly as text. Run the checker once before you write a line, then again after each rule you add:

**Linux**

```bash
# Work in the folder for this part
cd ~/m20lab/gate
# Judge gate.py
python3 check_gate.py
```

The first case uses your two sample files. The other records are made new on each run, with other names, digests and days, so a program that only fits the sample fails.

Expected: the first run prints `FAIL  there is no gate.py in this folder yet`. When your code is right, the last line is `41 of 41 cases hold`. Note which case held out longest.

If it differs:

- "one person approved twice" fails: you count approvals, not people.
- "a rebuild after approval and tests" or "one approval was for another build" fails: you look at who approved, not at what they approved.
- "a policy without" one of its fields fails: your program goes on with an empty list, or it crashes.
- The sample prints the right lines and still fails: look at the exit status with `python3 gate.py record.json policy.json; echo $?`.
- "these are not the lines" on one case only: compare the order and the wording with the table, character by character.

## Summary

- Keep development, staging and production apart: no shared databases, secrets or unprotected production data.
- Promote the same artifact by digest so production runs what staging tested.
- Release notes explain a release to the people who run and use it. A change record is the reviewed, approved plan for changing production, including rollback.
- Code rolls back; state doesn't. Expand and contract keeps schema changes reversible until the final step.
- Every item needs an owner. Decommissioning means removing or revoking everything a retired system left behind.
- Configuration and detections need versions and tests. A release that changes a log field must run the detection tests that read it.

### Key terms

- **Promotion:** Moving the same built artifact, identified by its digest, from one environment to the next instead of rebuilding it.
- **Release notes:** A description of a release for the people who use or run it: what changed, what they must do and what might break.
- **Change record:** The change control entry describing one planned production change: what, which artifact, where tested, risk, rollback plan, approval and window.
- **Expand and contract:** Changing a schema or interface in three steps: add the new form beside the old, move every user to it, then remove the old form.
- **Decommissioning:** Retiring a system completely by disabling it and removing or revoking everything that belongs to it, keeping only what retention requires.

## Check your answers

1. **Safety depends on what it can reach.** Staging uses the production database, token and data, so its tests change production and its weaker access controls expose production data.
2. **A rebuild is a different artifact.** Even from the same source it may not be byte-identical, and it hasn't been tested. Promotion by digest guarantees production runs what staging tested.
3. **The log field rename and the column rename.** The first breaks anything that reads `export_count`; the second changes the database and affects rollback. Neither is obvious from a one-line commit subject.
4. **Approval is a second check.** The author can't independently review their own change, and a missing second review was part of what went wrong at Knight.
5. **The state changed, not the code.** The column `count` no longer existed, and 1.3.0's query needs it.
6. **When nothing uses the old form any more.** That means after 1.4.0 has proven itself and rollback to 1.3.0 is no longer planned. It removes data or structure the old version needs, so it can't be undone by redeploying code.
7. **It still works.** Anyone holding the token can call whatever still accepts it, and it's an unused credential nobody is watching. Revoke it.
8. **Someone must do the removal.** An item with no owner has nobody accountable for removing it, so it stays, unpatched and unwatched.
9. **Nothing visibly fails.** The detection runs and finds no matches, which looks exactly like a quiet day.
10. **Run the detection tests with the release.** The release should have run the tests for rules that read the export log field, and its release notes should have told the SOC about the rename.

**Try it answers.**

1. The real run printed `staging  separate from production` and `prod artifact matches staging`. **Separation and promotion together, as far as the checker looks.** Staging no longer shares a database, secret or production data, and production still runs what it tested. The `admins` lists didn't change: mkhan still administers staging and production, and the checker never reads them. Ask for separate staging and production admin accounts, or record why sharing is accepted.
2. The real run printed `CHG-1042: ready for approval`. **The record is complete, not approved.** The checker only confirms an approver can now review it. Under plan B the `artifact` field is wrong: it still names the build whose `migrate.sql` renames the column, and the rebuilt release has a new digest that must pass staging first.
3. The real run printed `rule v2 on 1.3.0 event: ALERT` and `rule v2 on 1.4.0 event: ALERT`. **Reading both fields covers the transition.** That's expand and contract for detections: once no 1.3.0 events remain, version 3 can drop `export_count`.
4. Every line should end in `ok`: the command gives the DNS name and the job the owner research-eng and marks the three active export-v1 items `removed`, so neither check fires. **A clean report reflects the records, not the systems.** Editing the inventory doesn't delete a DNS record, revoke a token or stop a job; each needs its own change, done first and then checked. For the DNS name, remove the record before deleting whatever it points at, as OWASP's cheat sheet advises, so there's no window for a takeover. The disabled endpoint still passes; research-eng owns removing its code in a later release.
5. **Notes say what to do, not only what changed.** A good answer covers these points. Operators: export requests are capped at 100 rows (NS-412), so larger requests return at most 100. The exports table gets a new `max_rows` column beside `count`; `count` stays until a later contract release. Rollback is redeploying 1.3.0 by digest, with no schema step. SOC: the export log field `export_count` becomes `rows_requested` from 1.4.0; update every rule and dashboard that reads it before the release window, and keep reading both until no 1.3.0 events remain (version 2 of the large-export rule does). "Fix comment" is left out.
6. **Send it back, then approve the corrected record.** The approver is now separate from the author, but the record still names the build that renames the column. It must name the rebuilt plan B build, tested in the separated staging, and version 2 of the detection rule must be live before the window. Rollback plan: if exports fail or the large-export rule stops matching during the window, redeploy 1.3.0 by digest; no schema rollback is needed because `count` is kept. The contract step gets its own change record later.
7. This is one solution, and the checker printed `41 of 41 cases hold` for it with Python 3.12.3 and 3.13.18:

```python
import json, re, sys

def load(path):
    with open(path, encoding='utf-8') as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError('%s does not hold one JSON object' % path)
    return data

def reasons(record, policy):
    found = []
    digest = record.get('artifact')
    if not re.fullmatch('sha256:[0-9a-f]{64}', str(digest)):
        found.append('artifact: not a full digest')
    people = {a.get('by') for a in record.get('approvals', []) if a.get('digest') == digest}
    valid = (people & set(policy['approvers'])) - {record.get('author')}
    if len(valid) < policy['min_approvals']:
        found.append('approvals: %d of %d' % (len(valid), policy['min_approvals']))
    for name in policy['required_tests']:
        test = record.get('tests', {}).get(name)
        if test is None:
            found.append('test %s: missing' % name)
        elif test.get('digest') != digest:
            found.append('test %s: other build' % name)
        elif test.get('result') != 'pass':
            found.append('test %s: failed' % name)
    day = record.get('day')
    if not day:
        found.append('freeze: no day')
    for f in policy['freezes']:
        if day and f['first'] <= day <= f['last']:
            found.append('freeze: ' + f['why'])
    return found

def main():
    try:
        if len(sys.argv) != 3:
            raise ValueError('usage: python3 gate.py RECORD POLICY')
        record, policy = load(sys.argv[1]), load(sys.argv[2])
        found = reasons(record, policy)
    except KeyError as e:
        print('gate: the policy lacks %s' % e, file=sys.stderr)
        return 2
    except (OSError, ValueError) as e:
        print('gate: %s' % e, file=sys.stderr)
        return 2
    for reason in found:
        print('STOP ' + reason)
    if not found:
        print('GO ' + record['id'])
    return 1 if found else 0

sys.exit(main())
```

**An approval belongs to a build, not to a release.** Plan B in this lesson gives 1.4.0 a new digest, and everyone who approved or tested the old one has said nothing about the new one. That's why `people` keeps only approvals for the digest in the record. It's a set, so a second approval by the same person adds nothing. The policy is read with square brackets: a missing field raises `KeyError`, and the gate refuses with status 2. The record is read with `.get`, because a gap in a record is an ordinary reason to stop. Another good solution is one function for each rule, each returning a list of reasons. The common wrong one reads the policy with `.get(..., [])` as well: it passes every ordinary case, and prints `GO` when the list of required tests is missing. This gate trusts what the record says: it doesn't hash the artifact or ask who wrote the approvals into the file.

## Sources and further reading

Sources and facts checked as of November 6, 2026 (the OWASP pages on November 8, 2026; the cheat sheet's decommissioning order on November 13, 2026; the SSDF draft status and the SEC order's wording on November 19, 2026).

- U.S. Securities and Exchange Commission, [In the Matter of Knight Capital Americas LLC](https://www.sec.gov/files/litigation/admin/2013/34-70694.pdf) (Release No. 70694, October 16, 2013) and [press release 2013-222](https://www.sec.gov/newsroom/press-releases/2013-222): Power Peg unused since 2003, the repurposed flag, the eighth server, no second review and no written procedure requiring one, the worsening rollback, executions and duration, the loss and the penalty.
- NIST, [SP 800-218, Secure Software Development Framework (SSDF) Version 1.1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-218.pdf) (February 2022): PO.5.1 on separating and protecting environments, and PS.3.1 on archiving each release with integrity and provenance data. SP 800-218 Rev. 1 (SSDF version 1.2) was still an [initial public draft](https://csrc.nist.gov/pubs/sp/800/218/r1/ipd) on November 19, 2026 (published December 17, 2025; comments closed January 30, 2026); recheck practice IDs when it is final.
- OWASP, [Subdomain Takeover Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html) and [WSTG-CONF-10, Test for Subdomain Takeover](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover) (checked November 8, 2026): a DNS record, usually a CNAME, that still points to a deprovisioned cloud resource or third-party service lets someone else claim the name, the risk behind the ownerless export-v1 DNS name.
- Google, [Site Reliability Engineering, Chapter 8: Release Engineering](https://sre.google/sre-book/release-engineering/): the per-release change report and configuration changes as a source of instability.
- Danilo Sato, [ParallelChange](https://martinfowler.com/bliki/ParallelChange.html) (May 13, 2014): expand, migrate and contract, including the database schema example.
- SigmaHQ, [Sigma rules specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md) (version 2.1.0): `id`, `date`, `modified`, `status` and `related`.

---

Previous: [Build and release integrity](20-06_build-integrity.md) (Lesson 20.6)

[Module 20 overview](00_Module_overview.md)

Next: [Fuzzing and symbolic execution](20-08_fuzzing-and-symbolic-execution.md) (Lesson 20.8)

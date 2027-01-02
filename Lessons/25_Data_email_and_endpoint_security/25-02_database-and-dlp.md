# Lesson 25.2: Database access and data loss prevention

Module 25: Data, email and endpoint security · about 130 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

In June 2024, Mandiant (part of Google Cloud) reported on UNC5537, a financially motivated group that stole large amounts of data from customer databases hosted on Snowflake. Mandiant found no evidence that Snowflake's own environment was breached. Every incident it investigated traced back to customer credentials stolen by infostealer malware, some as early as 2020, and about 165 organizations were notified as potentially exposed. Three things made it work: the accounts had no multi-factor authentication, some passwords had not been changed in up to four years, and the databases accepted logins from anywhere. Once inside, the group listed tables, ran `SELECT` queries, copied tables into temporary staging areas as compressed CSV files and downloaded them.

None of those steps needed an exploit. A valid login with broad read access, no limit on what one account could export, and nobody watching the queries was enough. That is what this lesson is about: what a database account can reach, how exports leave, and how to notice data moving where it should not.

On January 5, 2027, portal-export runs its nightly export from the research database. Dana (`dana`) wants to know which accounts can read her study data, what the export may contain, and whether anything would stop a copy from leaving by email.

## Before you start

- Complete [The data lifecycle](25-01_data-lifecycle.md) (Lesson 25.1); its inventory, labels and owner decisions are the starting point here.
- Recall SQL from [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3), Least privilege from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3), Tenant isolation from [Broken access control](../21_Web_and_API_security/21-03_broken-access-control.md) (Lesson 21.3) and Data exfiltration from [From foothold to impact](../12_Threats_attacks_and_threat_modeling/12-06_attack-progression.md) (Lesson 12.6).
- Work in WSL2 Ubuntu 24.04 (or another Ubuntu 24.04 system) as an ordinary user, with the PostgreSQL 16 server and client and the pgAudit extension, installed with the command after this list. The labs create a throwaway server in your lab folder that listens only on a private Unix socket and is stopped at the end of every block; no system database is used. Tested on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1) on November 13, 2026, where every output in this lesson was confirmed, with postgresql-16 and postgresql-client-16 16.15-0ubuntu0.24.04.1, postgresql-16-pgaudit 16.0-1 and Python 3.12.3. Ubuntu's 16.15 trails the newest 16.x minor release on PostgreSQL's versioning page, 16.16; PostgreSQL 16 gets fixes until November 9, 2028. Part 5 of Try it was run on January 1, 2027 on Ubuntu 24.04 with 16.16-0ubuntu0.24.04.1 and Python 3.12.3.

This command changes the system, needs internet and your sudo password, and is for WSL2 or the lab guest only (on the test system every package was already installed):

**Linux**
```
# Install the PostgreSQL 16 server, its client and the pgAudit extension
sudo apt install postgresql-16 postgresql-client-16 postgresql-16-pgaudit
```

Installing postgresql-16 on Ubuntu also sets up a system PostgreSQL service with its own default cluster, configured under /etc/postgresql/16/main and accepting only local connections. The labs never use it. On the test system it was inactive; if yours is running, nothing clashes: the lab server opens no TCP port and keeps its socket in ~/m25lab/db/sock. Without PostgreSQL, the first block stops at its first PostgreSQL program with a "No such file or directory" error naming /usr/lib/postgresql/16/bin/initdb, the other database blocks stop the same way at initdb or pg_ctl, and the DLP block stops because the export file is missing. Read the captured outputs instead and answer the questions from them.

The people, participants, emails and scores are made up and labeled FAKE. The DLP engine is a teaching model of a stated subset of documented features, not a product.

## What you'll be able to do

- Grant database access through roles, down to single columns, and read who did what from the server's statement log.
- Use row-level security to keep one study's rows away from another study's accounts, and explain where it can be bypassed.
- Produce an export with a manifest that shows who exported what, and verify it later.
- Explain how fingerprints, exact data match and patterns catch data leaving, and what each misses.

## Database roles and auditing

### The problem

Four accounts touch the research database: Dana, who owns the data; Jordan Lee (`jlee`) and a second study's analyst, who read it; and portal-export, the service that writes the nightly export. If they all share one login with full rights, the database cannot tell them apart, cannot limit any of them, and cannot say afterward who read what.

### Roles, grants and columns

A **database role** is an identity inside a database server that can own objects and hold privileges; a role that can log in is a user, and a role that cannot is a group that other roles inherit from. PostgreSQL uses roles for both. You `GRANT` privileges such as `SELECT` on a table to a role, and `GRANT` a group role to user roles. A role's effective rights are the sum of its own grants, its groups' grants and anything granted to `PUBLIC` (an implicit group that always includes every role), so least privilege means checking all three. A group's grants count automatically only when the membership inherits, which is the default unless the member was created `NOINHERIT`; otherwise the member has to `SET ROLE` to the group first.

Privileges can be narrower than a table. PostgreSQL can grant `SELECT` on individual columns, which suits a service that needs scores but never email addresses. One trap is spelled out in the GRANT documentation: granting at the table level and then revoking one column "will not do what one might wish: the table-level grant is unaffected by a column-level operation." If a role already holds `SELECT` on the whole table, revoking one column changes nothing.

### Worked example: roles for the research database

The block first writes `pg.sh`, a small helper that later blocks load with `. ./pg.sh` (the dot runs it in the current shell, so its functions stay available). `pgstart` runs `initdb` once to create the server's data folder `pg`, then starts the server with `pg_ctl`. The server listens on no network address (`listen_addresses` empty), only on a Unix socket in the 0700 folder `sock` (`-k`); a Unix socket is a file-system entry that only programs on the same machine can open. It logs connections and statements to `pg.log`, and `trap pgstop EXIT` stops the server when the block ends, even if a command fails. `as ROLE` runs psql as that role over the socket and prints errors instead of stopping the block.

pg.sh uses trust authentication, a teaching shortcut. The PostgreSQL documentation says that with trust the server assumes anyone who can connect may use whatever database user name they specify, even a superuser name. Here only your own account can reach the socket folder. On a shared machine the same setting would let any local user act as any role, so real servers use scram-sha-256 passwords or peer authentication.

The SQL creates a group `research_read` (`NOLOGIN`), puts Jordan and the S2 analyst in it (`IN ROLE`), gives portal_export three columns only, and makes Dana the owner of the `study` schema and the table. A schema here is a named namespace inside one database, so `study.responses` is the table `responses` in schema `study` (not the Active Directory schema from Module 11). `USAGE` on a schema lets a role look up objects in it; the table grants decide what it may read. A superuser, like root, skips every permission check. This block runs once: a second run stops with an error that the database research already exists. To start over, use the last block under **Only if something went wrong**, after Part 4.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m25lab/db if it is not there yet and work in it
mkdir -p ~/m25lab/db && cd ~/m25lab/db
# Write pg.sh: helpers for a throwaway PostgreSQL 16 on a private Unix socket (pgstart, pgstop, and as ROLE to run psql as a role)
cat > pg.sh <<'EOF'
# Throwaway PostgreSQL 16 for Lesson 25.2. It listens on a Unix socket in a private folder only (no TCP).
# Teaching shortcut: trust authentication, so any local role name works; the 0700 socket folder keeps
# other OS users out. Real servers use scram-sha-256 or peer authentication.
PGBIN=/usr/lib/postgresql/16/bin; D=$HOME/m25lab/db
pgstart() {
  [ -d "$D/pg" ] || "$PGBIN/initdb" -D "$D/pg" -U labadmin --auth=trust -E UTF8 --locale=C > /dev/null
  mkdir -p -m 0700 "$D/sock"
  "$PGBIN/pg_ctl" -D "$D/pg" -w -l "$D/pg.log" -o "-c listen_addresses='' -k $D/sock -c log_statement=all -c log_connections=on -c log_line_prefix='%u@%d '" start > /dev/null
  trap pgstop EXIT
}
pgstop() { "$PGBIN/pg_ctl" -D "$D/pg" status > /dev/null 2>&1 && "$PGBIN/pg_ctl" -D "$D/pg" -w -m fast stop > /dev/null || true; }
as() { u=$1; shift; psql -X -q -h "$D/sock" -d research -U "$u" "$@" 2>&1 || true; }
EOF
# Load the helpers into this shell and start the server (pgstart also stops it when the block ends)
. ./pg.sh && pgstart
# Connect as labadmin through the socket folder (-h) and create the research database (-X skips ~/.psqlrc, -q quiet)
psql -X -q -h "$D/sock" -d postgres -U labadmin -c 'CREATE DATABASE research'
# As labadmin, create the roles and the study schema and grant what each role may read (the SQL below)
as labadmin <<'SQL'
CREATE ROLE research_read NOLOGIN;
CREATE ROLE jlee LOGIN IN ROLE research_read;
CREATE ROLE portal_export LOGIN;
CREATE ROLE s2_analyst LOGIN IN ROLE research_read;
CREATE ROLE dana LOGIN;
CREATE SCHEMA study AUTHORIZATION dana;
GRANT USAGE ON SCHEMA study TO research_read, portal_export;
SQL
# As dana, create study.responses and fill it with FAKE rows
as dana <<'SQL'
CREATE TABLE study.responses (study text, participant text, email text, score int);
INSERT INTO study.responses VALUES
  ('S1', 'FAKE-P-0001', 'p0001@example.net', 6), ('S1', 'FAKE-P-0002', 'p0002@example.net', 8),
  ('S1', 'FAKE-P-0003', 'p0003@example.net', 4), ('S2', 'FAKE-P-0101', 'p0101@example.net', 7),
  ('S2', 'FAKE-P-0102', 'p0102@example.net', 5);
GRANT SELECT ON study.responses TO research_read;
GRANT SELECT (study, participant, score) ON study.responses TO portal_export;
SQL
# List the lab's roles with whether each can log in, is a superuser or bypasses row security
as labadmin -c "SELECT rolname, rolcanlogin AS login, rolsuper AS super, rolbypassrls AS bypassrls FROM pg_roles WHERE rolname !~ '^pg_' ORDER BY 1"
# Count the rows jlee can read through the research_read group (-At prints just the value)
echo "--- jlee, through research_read:"; as jlee -At -c 'SELECT count(*) FROM study.responses'
# Read the two columns portal_export was granted (first 2 rows)
echo "--- portal_export, approved columns:"; as portal_export -At -c 'SELECT participant, score FROM study.responses LIMIT 2'
# Try a column portal_export was not granted: expect permission denied
echo "--- portal_export, email:"; as portal_export -c 'SELECT email FROM study.responses LIMIT 1'
# Try to delete as jlee, who may only read: expect permission denied
echo "--- jlee, delete:"; as jlee -c 'DELETE FROM study.responses'
# Stop the server
pgstop
)
```
```text
    rolname    | login | super | bypassrls 
---------------+-------+-------+-----------
 dana          | t     | f     | f
 jlee          | t     | f     | f
 labadmin      | t     | t     | t
 portal_export | t     | f     | f
 research_read | f     | f     | f
 s2_analyst    | t     | f     | f
(6 rows)

--- jlee, through research_read:
5
--- portal_export, approved columns:
FAKE-P-0001|6
FAKE-P-0002|8
--- portal_export, email:
ERROR:  permission denied for table responses
--- jlee, delete:
ERROR:  permission denied for table responses
```

Only `labadmin`, the setup account, is a superuser and bypasses row security; nobody uses it day to day. Jordan reads all five rows through their group. portal_export reads the approved columns, but asking for `email` is refused with "permission denied for table responses": the error names the table even though only one column was denied. Jordan cannot delete anything, because nobody granted `DELETE`.

### Auditing who did what

**Database auditing** is recording who connected to a database and which statements they ran, in enough detail to reconstruct access later. PostgreSQL's built-in options are `log_connections` and `log_statement`, which can log DDL, data changes or every statement. The pgAudit extension's documentation says this basic logging is acceptable for monitoring but does not give the detail an audit usually needs: it shows the statement as sent, not the objects it touched. pgAudit adds per-class and per-object audit records. It ships as its own package; the second worked example below loads it.

### Worked example: read the statement log

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so sed reads \S byte by byte and any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder, load the helpers, empty the server log (: > pg.log) and start the server
cd ~/m25lab/db && . ./pg.sh && : > pg.log && pgstart
# As portal_export, ask for every column (output thrown away; only the log matters here)
as portal_export -At -c 'SELECT * FROM study.responses' > /dev/null
# As portal_export, ask for only the approved columns
as portal_export -At -c 'SELECT study, participant, score FROM study.responses' > /dev/null
# As jlee, count the S1 rows
as jlee -At -c "SELECT count(*) FROM study.responses WHERE study = 'S1'" > /dev/null
# As labadmin, set a password for jlee (watch what the statement log records)
as labadmin -c "ALTER ROLE jlee PASSWORD 'FAKE-Passw0rd-m25'"
# Stop the server so the log is complete
pgstop
# From the log keep connections, statements and errors; sed drops "application_name=psql" and the "LOG:" label, cut trims to 120 characters
grep -E 'connection authorized|statement:|ERROR' pg.log | sed -E 's/ application_name=psql//; s/^(\S+) LOG:  /\1 /' | cut -c1-120
)
```
```text
portal_export@research connection authorized: user=portal_export database=research
portal_export@research statement: SELECT * FROM study.responses
portal_export@research ERROR:  permission denied for table responses
portal_export@research connection authorized: user=portal_export database=research
portal_export@research statement: SELECT study, participant, score FROM study.responses
jlee@research connection authorized: user=jlee database=research
jlee@research statement: SELECT count(*) FROM study.responses WHERE study = 'S1'
labadmin@research connection authorized: user=labadmin database=research
labadmin@research statement: ALTER ROLE jlee PASSWORD 'FAKE-Passw0rd-m25'
```

The log line prefix `%u@%d` puts the role and database in front of every entry. Each connection shows the role name the client logged in with (under this lab's trust authentication nobody proved that name; on a real server the line means the password or peer check passed), and each statement shows what they asked for, including portal_export's refused `SELECT *`. A refused query is worth an alert on its own: a service whose code never asks for `email` should not suddenly try. The last line shows the warning in PostgreSQL's documentation in action: logged statements can contain plaintext passwords, here Jordan's new FAKE one. A statement log is sensitive data; protect and retain it like the database.

### Worked example: what pgAudit adds

The statement log records what a client sent. pgAudit records what the server actually read or changed. It is a separate Ubuntu package built for PostgreSQL 16, `postgresql-16-pgaudit`, which the install command in Before you start already includes, and it has to be loaded when the server starts. Without that package this block stops: pg_ctl prints `pg_ctl: could not start server` and `Examine the log output.`, and the last lines of `pg.log` include a FATAL line saying it could not access file "pgaudit". Read the captured output instead.

This block starts the same throwaway server with pgAudit loaded (`shared_preload_libraries=pgaudit`), logging every read (`pgaudit.log=read`) with one line per table touched (`pgaudit.log_relation=on`). Jordan then runs a statement that builds the table name from two strings at run time. `DO` runs a small anonymous PL/pgSQL program on the server, `EXECUTE` runs a string as SQL, and `||` joins two strings; the `\$\$` quotes are escaped so bash passes them on unchanged:

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so sed reads \S byte by byte and any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder, load the helpers and empty the server log
cd ~/m25lab/db && . ./pg.sh && : > pg.log
# Start the server as pgstart does (socket only, every statement logged) plus pgAudit: every read, one line per table touched
"$PGBIN/pg_ctl" -D "$D/pg" -w -l "$D/pg.log" -o "-c listen_addresses='' -k $D/sock -c log_statement=all -c log_line_prefix='%u@%d ' -c shared_preload_libraries=pgaudit -c pgaudit.log=read -c pgaudit.log_relation=on" start > /dev/null
# Stop the server when the block ends, even after an error
trap pgstop EXIT
# As jlee, run a small server-side program that builds the table name from two strings and executes it
as jlee -At -c "DO \$\$ BEGIN EXECUTE 'SELECT count(*) FROM study.' || 'responses'; END \$\$" > /dev/null
# Stop the server so the log is complete
pgstop
# From the log keep the statement lines and the pgAudit AUDIT lines, without the "LOG:" label, cut to 150 characters
grep -E 'statement:|AUDIT:' pg.log | sed -E 's/^(\S+) LOG:  /\1 /' | cut -c1-150
)
```
```text
jlee@research statement: DO $$ BEGIN EXECUTE 'SELECT count(*) FROM study.' || 'responses'; END $$
jlee@research AUDIT: SESSION,1,1,READ,SELECT,TABLE,study.responses,SELECT count(*) FROM study.responses,<not logged>
```

The statement log holds only the `DO` text Jordan sent, so a search of it for `study.responses` finds nothing: the table name exists only once the block runs. pgAudit's line is a comma-separated record: `SESSION` (session audit logging, which records statements by class for every user; the other type, object audit logging, records only statements that touch tables you choose), the statement and substatement numbers, the class `READ`, the command `SELECT`, the object type and full name (`TABLE`, `study.responses`) and the statement the server actually ran; `<not logged>` means parameter logging is off. That per-object record is the detail an audit needs. Only this block started the server with pgAudit; the other blocks run without it. The lab also skips `CREATE EXTENSION pgaudit`, which the pgAudit README says must run before `pgaudit.log` is set for full functionality (without it, DDL records lack object names). That is enough for this read-only test, not for a real deployment. pgAudit writes into the same server log, so the log needs the same protection as before. Output from pgAudit 16.0 on PostgreSQL 16.15.

### Check your understanding

1. portal_export's `SELECT *` was refused, but `SELECT study, participant, score` worked. Which grant explains both, and why does revoking `email` from a role with a table-wide `SELECT` not have the same effect?
2. Name two things the statement log told you that a single shared login could never have shown.

## Exports and tenant isolation

### The problem

Two studies share one table. Jordan should see only S1, the S2 analyst only S2, and portal-export only what Dana approved for the nightly export. Column grants cannot express "only these rows".

### Row-level security

**Row-level security** is a database feature that filters which rows each role can read or change, using policies attached to a table. In PostgreSQL, a table owner enables it and writes policies; a policy's `USING` expression decides which existing rows a role sees. The documented rules shape every design:

- With row security on and no policy for a role, that role sees no rows at all (default deny).
- Superusers and roles with `BYPASSRLS` always bypass it. The table's owner also bypasses it, unless the table is set to `FORCE ROW LEVEL SECURITY`.
- Permissive policies for the same role combine with OR, so one broad policy undoes a narrow one. Restrictive policies (`AS RESTRICTIVE`) combine with AND and can only narrow what the permissive ones allow.

This is one way to enforce tenant isolation inside a shared database. It only holds if the role in the policy is the real identity of the caller.

### Worked example: one study per role

The `count` helper in the block prints, for one role, how many rows of each study it can see (`coalesce` turns an empty result into `no rows`). The block switches row security on, adds one policy per role, forces it on the owner and finally tries a policy keyed to a session setting.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder, load the helpers and start the server
cd ~/m25lab/db && . ./pg.sh && pgstart
# Define count ROLE: print, for that role, how many rows of each study it can see (or "no rows")
count() { printf '%-14s ' "$1:"; as "$1" -At -c "SELECT coalesce(string_agg(study || '=' || n, ' '), 'no rows') FROM (SELECT study, count(*) n FROM study.responses GROUP BY study ORDER BY study) x"; }
# As the owner dana, switch on row security for the table
as dana -c 'ALTER TABLE study.responses ENABLE ROW LEVEL SECURITY'
# Print a heading, then the counts for three roles
echo "--- RLS on, no policies yet"; for r in jlee portal_export dana; do count $r; done
# As dana, add one SELECT policy per role: which study's rows each may see
as dana <<'SQL'
CREATE POLICY s1_export ON study.responses FOR SELECT TO portal_export USING (study = 'S1');
CREATE POLICY s1_analyst ON study.responses FOR SELECT TO jlee USING (study = 'S1');
CREATE POLICY s2_analyst ON study.responses FOR SELECT TO s2_analyst USING (study = 'S2');
SQL
# Print a heading, then the counts for five roles
echo "--- one policy per role"; for r in jlee s2_analyst portal_export dana labadmin; do count $r; done
# Force row security on the owner too
as dana -c 'ALTER TABLE study.responses FORCE ROW LEVEL SECURITY'
# Print a heading, then dana's counts
echo "--- FORCE: the owner is filtered too"; count dana
# As labadmin, create the portal_app role and let it read the table
as labadmin <<'SQL'
CREATE ROLE portal_app LOGIN;
GRANT USAGE ON SCHEMA study TO portal_app;
GRANT SELECT ON study.responses TO portal_app;
SQL
# Add a policy that lets portal_app see the study named in its own session setting app.study
as dana -c "CREATE POLICY by_setting ON study.responses FOR SELECT TO portal_app USING (study = current_setting('app.study', true))"
# Print a heading
echo "--- a policy that trusts a session setting"
# As portal_app, set app.study to S1 and count the rows it sees
as portal_app -At -c "SET app.study = 'S1'; SELECT 'app.study=S1 sees ' || count(*) FROM study.responses"
# Same, but the app sets S2 for itself
as portal_app -At -c "SET app.study = 'S2'; SELECT 'app.study=S2 sees ' || count(*) FROM study.responses"
# Stop the server
pgstop
)
```
```text
--- RLS on, no policies yet
jlee:          no rows
portal_export: no rows
dana:          S1=3 S2=2
--- one policy per role
jlee:          S1=3
s2_analyst:    S2=2
portal_export: S1=3
dana:          S1=3 S2=2
labadmin:      S1=3 S2=2
--- FORCE: the owner is filtered too
dana:          no rows
--- a policy that trusts a session setting
app.study=S1 sees 3
app.study=S2 sees 2
```

Turning row security on without policies emptied the table for Jordan and portal_export, while Dana, the owner, still saw everything. With one policy each, Jordan and portal_export see S1 and the S2 analyst sees S2. `labadmin` sees both, being a superuser. After `FORCE`, the owner is filtered too, and Dana has no policy, so she sees nothing; real owners would get their own policy.

The last two lines show a common shortcut that fails. `portal_app`'s policy trusts a session setting, `app.study`, and the client sets it. `current_setting('app.study', true)` returns NULL if the client never set it, so such a session sees no rows, but nothing stops the client from setting any value. Change one word and the same account reads the other study. A policy keyed to a setting is only as trustworthy as the code that sets it.

### Exports with a record

An export is the point where data leaves the database's controls: from then on nothing filters it. So record it: the exact query, the role, the time, the row count and a SHA-256 of the file. That manifest lets Dana answer later what left, and lets anyone check that a copy is unchanged. The hash proves that only if the manifest is kept where whoever holds the file cannot rewrite it, or is signed ([Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3)). In the lab, `manifest.py` simply writes down the role and time it is given; a real pipeline takes them from the database session and the clock, and the server log confirms them. pg_dump has its own safety rule worth seeing: by default it turns row security off so a backup never silently skips rows, and if the role cannot bypass row security it stops with an error instead.

### Worked example: export with a manifest

The export uses psql's `\copy`: the server runs the query with portal_export's privileges and row security, and psql writes the file on your side with your own file permissions. A server-side `COPY ... TO '/path'` writes as the server's operating-system account instead, which the COPY documentation allows only for superusers and roles granted `pg_write_server_files`; don't hand that out for exports. `manifest.py write` saves the file name, SHA-256, row count (CSV records minus the header), role, query and time as JSON beside the file; `manifest.py verify` recomputes the hash and prints OK or CHANGED.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder, load the helpers and start the server
cd ~/m25lab/db && . ./pg.sh && pgstart
# Export the approved columns as portal_export to s1-export.csv with a header (\copy: psql writes the file on your side)
as portal_export -c "\copy (SELECT study, participant, score FROM study.responses ORDER BY participant) TO 's1-export.csv' CSV HEADER"
# Write manifest.py: write saves a JSON manifest (file, SHA-256, rows, role, query, time); verify rechecks the hash
cat > manifest.py <<'EOF'
"""Write or verify an export manifest: file, SHA-256, row count, who exported it, the query and when."""
import csv, hashlib, json, sys
if sys.argv[1] == 'write':
    _, _, path, role, query, when = sys.argv
    rows = sum(1 for _ in csv.reader(open(path))) - 1
    m = {'file': path, 'sha256': hashlib.sha256(open(path, 'rb').read()).hexdigest(), 'rows': rows,
         'exported_by': role, 'query': query, 'exported_at': when}
    json.dump(m, open(path + '.manifest.json', 'w'), indent=1); print(json.dumps(m, indent=1))
else:
    m = json.load(open(sys.argv[2] + '.manifest.json'))
    now = hashlib.sha256(open(sys.argv[2], 'rb').read()).hexdigest()
    print('%s: %s (manifest %s..., file %s...)' % (sys.argv[2], 'OK' if now == m['sha256'] else 'CHANGED', m['sha256'][:12], now[:12]))
EOF
# Write the export's manifest: file, role, the query used and the export time
python3 manifest.py write s1-export.csv portal_export \
  "SELECT study, participant, score FROM study.responses ORDER BY participant" 2027-01-05T14:00:00Z
# For each of these two roles:
for r in portal_export dana; do
  # Print a heading
  echo "--- pg_dump as $r"
  # Try to dump the table's rows with pg_dump as that role; show only error lines, cut to 120 characters
  pg_dump -h "$D/sock" -U $r -d research -t study.responses --data-only 2>&1 | grep -E 'error|ERROR' | cut -c1-120 || true
done
# Stop the server
pgstop
)
```
```text
{
 "file": "s1-export.csv",
 "sha256": "ed6e29ff14833455cbc59013d652cbf2d6d55087e9d3186c41b9a8a93cd81b3f",
 "rows": 3,
 "exported_by": "portal_export",
 "query": "SELECT study, participant, score FROM study.responses ORDER BY participant",
 "exported_at": "2027-01-05T14:00:00Z"
}
--- pg_dump as portal_export
pg_dump: error: query failed: ERROR:  permission denied for table responses
--- pg_dump as dana
pg_dump: error: query failed: ERROR:  query would be affected by row-level security policy for table "responses"
```

The `\copy` ran as portal_export, so row security limited it to the three S1 rows; the manifest records that and the file's hash. pg_dump refused both accounts for different reasons. portal_export lacks the `email` column, and a dump copies whole tables. Dana now faces the forced policy, and pg_dump refused to write a partial table rather than silently drop rows. Exports should go through the controlled query, not a dump.

### Check your understanding

3. After `ENABLE ROW LEVEL SECURITY` with no policies, Jordan saw no rows but Dana saw five. Explain to a colleague the documented rule behind each result.
4. Explain to a developer why a policy comparing `study` with `current_setting('app.study')` is weaker than one written `TO portal_export`.

## DLP and movement

### The problem

The manifest records what left the database. The next copy might leave by email, a shared link or a USB drive. Someone has to look at data as it moves.

### Data at rest, in motion and in use

[Encryption at rest and in transit](../09_Cryptography_and_PKI/09-07_data-encryption.md) (Lesson 9.7) protects stored data and data moving over a network. A third state matters here: **data in use** is data being processed in memory, shown on a screen, or handled by a person or program, where it is necessarily readable. **Data loss prevention (DLP)** is a set of tools and policies that inspect data at rest, in motion or in use and block, warn or log when sensitive data goes where policy does not allow. Mail and web gateways inspect data in motion, file scanners like 25.1's inspect data at rest, and endpoint agents watch data in use (copy, print, upload).

### How DLP recognizes data

DLP products combine detectors with different strengths:

- Patterns match the shape of a value, such as an ID format near a keyword. They are cheap and broad, and they flag anything that looks right.
- **Exact data match** compares values found in content against a hashed list of the real sensitive values, so it flags only data that actually exists in your records. Microsoft's documentation for Purview describes hashing the source table with a salt before upload, so the raw values are never handed over.
- Fingerprints recognize a known document. Microsoft Purview's document fingerprinting turns the word pattern of a form or template into a fingerprint and can match a set share of its text (30 to 90 percent) or, when set to exact, only identical text. This model instead uses a SHA-256 of the whole file, which breaks with a one-byte change.

All of them read text. Encrypted, encoded or photographed data passes unless something decodes it first, and products differ in what they decode. Microsoft Purview can run optical character recognition on images, Palo Alto Networks lists base64 among the encodings its Enterprise DLP decodes during inspection, and Broadcom says Symantec DLP cannot inspect base64 or ROT13 encoded files. Data encrypted with a key the inspector doesn't hold passes them all. Most products also let a user override a block by typing a business justification. The override is logged and should be reviewed, because an override is a person's decision, not a detection.

### Worked example: an outbound queue

`edm.py` hashes the real participant IDs with a salt: the three S1 IDs from the export plus the two S2 IDs given on its command line, five in all. `dlp.py` checks six outbound messages.

One limit to keep in mind: a salted hash hides a value only if it can't be guessed. A participant number has four digits, so anyone holding the salt and `edm.txt` could hash all 10,000 candidates and recover every ID. Here the salt sits in both scripts, a teaching shortcut; treat the hash list and its salt as sensitive as the IDs.

Its rule, a stated subset: block an external message that carries a registered file or two or more known IDs; notify an external message with one known ID or a pattern hit; allow the rest, including every message to a `@lab.test` address, whatever it carries. The docstring says the pattern needs the ID shape near a keyword, but the code accepts `participant` or `subject` anywhere in the message or its attachments, even inside another word such as `subjects`. Microsoft Purview, by contrast, counts a keyword only within a set number of characters of the match (250 in its examples).

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/db
# Write edm.py: saves salted SHA-256 hashes of the real participant IDs to edm.txt (the exact-data-match list)
cat > edm.py <<'EOF'
"""Build the exact-data-match list: salted SHA-256 hashes of the real participant IDs. The DLP engine gets
the hashes and the salt, never the ID list itself."""
import csv, hashlib, sys
salt = b'FAKE-edm-salt-m25'
ids = [r['participant'] for r in csv.DictReader(open(sys.argv[1]))] + sys.argv[2].split(',')
open('edm.txt', 'w').write(''.join(hashlib.sha256(salt + i.encode()).hexdigest() + '\n' for i in ids))
print('edm.txt: %d hashed IDs' % len(ids))
EOF
# Hash the three S1 IDs from the export plus the two S2 IDs given here
python3 edm.py s1-export.csv FAKE-P-0101,FAKE-P-0102
# Write dlp.py: the teaching DLP engine (fingerprint, EDM and pattern detectors; block, notify or allow)
cat > dlp.py <<'EOF'
"""Teaching DLP engine (stated subset): three detectors over outbound messages and attachments.
fingerprint: SHA-256 of a whole registered file; edm: salted hashes of known participant IDs found after
normalizing 'FAKE P 0001' style variants; pattern: the ID shape near the words participant or subject.
Actions: block external EDM >= 2 or fingerprint; notify external EDM == 1 or pattern; otherwise allow."""
import hashlib, json, re, sys
salt = b'FAKE-edm-salt-m25'
edm = set(open('edm.txt').read().split())
fingerprints = {hashlib.sha256(open(p, 'rb').read()).hexdigest(): p for p in sys.argv[2:]}
for m in json.load(open(sys.argv[1])):
    text = m['body'] + ' ' + ' '.join(a['content'] for a in m.get('attachments', []))
    hits = []
    for a in m.get('attachments', []):
        if hashlib.sha256(a['content'].encode()).hexdigest() in fingerprints:
            hits.append('fingerprint=' + fingerprints[hashlib.sha256(a['content'].encode()).hexdigest()])
    ids = {'FAKE-P-' + d for d in re.findall(r'FAKE[\s_-]*P[\s_-]*(\d{4})', text, re.I)}
    known = sorted(i for i in ids if hashlib.sha256(salt + i.encode()).hexdigest() in edm)
    if known: hits.append('edm=%d' % len(known))
    if ids and re.search(r'participant|subject', text, re.I): hits.append('pattern')
    external = not m['to'].endswith('@lab.test')
    if external and (any(h.startswith('fingerprint') for h in hits) or len(known) >= 2):
        action = 'BLOCK'
    elif external and (known or 'pattern' in hits):
        action = 'NOTIFY'
    else:
        action = 'ALLOW'
    print('%-6s %s %s -> %s  %s' % (action, m['id'], m['from'], m['to'], ' '.join(hits) or '-'))
EOF
# Write the six FAKE outbound messages to outbound.json (the Python below)
python3 - <<'EOF'
import base64, json
exp = open('s1-export.csv').read()
less = ''.join(l for l in exp.splitlines(True) if 'FAKE-P-0003' not in l)
q = [
 {'id': 'm1', 'from': 'jlee', 'to': 'stats@lab.test', 'body': 'Pseudonymized S1 answers attached.',
  'attachments': [{'name': 's1-for-jlee.csv', 'content': 'participant_id,q1,q2\nPSN-fb6859a9ef97,4,2\n'}]},
 {'id': 'm2', 'from': 'portal_export', 'to': 'partner@example.net', 'body': 'Nightly export.',
  'attachments': [{'name': 's1-export.csv', 'content': exp}]},
 {'id': 'm3', 'from': 'jdoe', 'to': 'partner@example.net', 'body': 'Trimmed version.',
  'attachments': [{'name': 'trimmed.csv', 'content': less}]},
 {'id': 'm4', 'from': 'dana', 'to': 'irb@example.net', 'body': 'Participant FAKE-P-0002 withdrew consent today.'},
 {'id': 'm5', 'from': 'jdoe', 'to': 'partner@example.net', 'body': 'Encoded copy.',
  'attachments': [{'name': 'data.txt', 'content': base64.b64encode(exp.encode()).decode()}]},
 {'id': 'm6', 'from': 'jlee', 'to': 'vendor@example.net', 'body': 'Test subjects FAKE-P-9998 and FAKE-P-9999 are dummy rows.'}]
json.dump(q, open('outbound.json', 'w'), indent=1)
EOF
# Check every message: ALLOW, NOTIFY or BLOCK with what it found
python3 dlp.py outbound.json s1-export.csv
)
```
```text
edm.txt: 5 hashed IDs
ALLOW  m1 jlee -> stats@lab.test  -
BLOCK  m2 portal_export -> partner@example.net  fingerprint=s1-export.csv edm=3 pattern
BLOCK  m3 jdoe -> partner@example.net  edm=2 pattern
NOTIFY m4 dana -> irb@example.net  edm=1 pattern
ALLOW  m5 jdoe -> partner@example.net  -
NOTIFY m6 jlee -> vendor@example.net  pattern
```

- m1, Jordan's pseudonymized file to an internal address, passes: it holds no real IDs, and the model allows every internal message anyway.
- m2, the nightly export to a partner, trips all three detectors and is blocked.
- m3 changes the file, so the fingerprint misses, but exact data match still finds two real IDs.
- m4 is Dana writing to the ethics board about one participant: a notification, which is the right call for a legitimate message someone should review.
- m5 is the same export in base64, and this model catches nothing because it decodes nothing. Some real products would decode it and some would not, so whether it passes depends on the product; strong encryption would get past all of them.
- m6 is a false positive: dummy IDs match the pattern and the keyword "subjects" but are not in the hashed list, so the stronger detector stays silent.

The picture lines up the controls from this lesson's worked examples, from the database roles to the outbound queue.

![The path the research data took in the worked examples and what each control did. Roles: jlee reads through the research_read group, portal_export holds SELECT on study, participant and score only, so its SELECT star and its email query were refused. Row security: with one policy per role, jlee and portal_export see S1=3, the S2 analyst S2=2, and labadmin, a superuser, sees both; a policy keyed to the session setting app.study let the client choose either study. Export: portal_export's copy of the three S1 rows was recorded in a manifest with its SHA-256, and pg_dump refused both accounts. DLP on the outbound queue: m2 blocked by all three detectors, m3 blocked by exact data match after the fingerprint missed, m4 a notification, m5 in base64 allowed because the model decodes nothing, m6 a false positive notification, m1 internal and allowed](assets/25-02-path.svg)

### Check your understanding

5. m3 removed one row from the export. Explain to a colleague which detector missed it, which caught it, and why.
6. m5 passed as ALLOW. Name one control in this lesson or [The data lifecycle](25-01_data-lifecycle.md) (Lesson 25.1) that would still have limited the damage.

## Common mistakes

**One shared login for every service.** You lose least privilege and auditing at once. Give each person and service its own role.

**Granting a table and revoking a column.** A column revoke does not narrow a table-wide `SELECT`. Grant only the columns needed.

**Row security that trusts the client.** A policy keyed to a session setting the client controls is advice, not enforcement. Key policies to the role.

**Exports with no record.** Without the query, role, time, row count and hash, nobody can say later what left.

**Trusting DLP to catch everything.** Encryption defeats content inspection, and encodings or screenshots get past any product that doesn't decode them. DLP reduces accidents; it does not stop a determined insider.

## Try it

This exercise takes about an hour: about 15 minutes for Parts 1 to 3, 5 for the written Part 4 and 30 to 45 for Part 5, which has a folder of its own. For Parts 1 to 4, work in `~/m25lab/db`, the folder the worked examples used, after running all of their blocks in order. Parts 1 to 3 reuse what those blocks left there: the server data folder `pg` and `pg.sh` (first block), the row security policies (row security block), `s1-export.csv`, its manifest and `manifest.py` (export block), and `edm.txt` and `dlp.py` (DLP block). If a file or role is missing, rerun the worked examples' blocks in order from the first. Without PostgreSQL, read the captured outputs, answer Parts 1 to 3 from them, do Part 4 and write Part 5 without the checker.

**Part 1: See what row security hides**

Purpose: confirm that each analyst role reads only its own study, and see what a hidden row looks like to the person asking for it.

Do: run the block. It starts the server, lists the participants each role can read (`string_agg` joins them into one line), then asks for S1 rows as the S2 analyst. Is the attempt an error or something else?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder, load the helpers and start the server
cd ~/m25lab/db && . ./pg.sh && pgstart
# For each of these three roles:
for r in s2_analyst jlee portal_export; do
  # Print the role name, then the participants it can read joined on one line
  printf '%-14s ' "$r:"; as $r -At -c "SELECT string_agg(participant, ' ' ORDER BY participant) FROM study.responses"
done
# Ask for S1 rows as the S2 analyst
as s2_analyst -c "SELECT participant FROM study.responses WHERE study = 'S1'"
# Stop the server
pgstop
)
```
```text
s2_analyst:    FAKE-P-0101 FAKE-P-0102
jlee:          FAKE-P-0001 FAKE-P-0002 FAKE-P-0003
portal_export: FAKE-P-0001 FAKE-P-0002 FAKE-P-0003
 participant 
-------------
(0 rows)

```

Expected: the `s2_analyst` line lists FAKE-P-0101 and FAKE-P-0102, the `jlee` and `portal_export` lines list the three S1 IDs, and the S1 query as the S2 analyst prints an empty table with `(0 rows)`, not an error.

If it differs: an error that a role does not exist means the first worked example did not run in this folder; a role that lists both studies, or none, means the row security block did not run or ran twice. In either case start over with the last block under **Only if something went wrong**, after Part 4. A "No such file or directory" error naming initdb or pg_ctl means PostgreSQL is not installed: read the captured output.

**Part 2: Verify an export against its manifest**

Purpose: see what the manifest's hash proves about a copy, and what it cannot tell you.

Do: someone edits one score in a copy of the export. The block copies the export and its manifest to a labeled copy, `s1-export-copy.csv`, changes FAKE-P-0001's score from 6 to 9 in the copy only with `sed -i`, and verifies both files. It is safe to repeat, because `cp` starts the copy fresh each time; to undo it, delete the two `-copy` files.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/db
# Copy the export and its manifest to fresh -copy files
cp s1-export.csv s1-export-copy.csv && cp s1-export.csv.manifest.json s1-export-copy.csv.manifest.json
# In the copy only, change FAKE-P-0001's score from 6 to 9 (-i edits the file in place)
sed -i 's/FAKE-P-0001,6/FAKE-P-0001,9/' s1-export-copy.csv
# Check the original against its manifest
python3 manifest.py verify s1-export.csv
# Check the edited copy against its manifest
python3 manifest.py verify s1-export-copy.csv
)
```
```text
s1-export.csv: OK (manifest ed6e29ff1483..., file ed6e29ff1483...)
s1-export-copy.csv: CHANGED (manifest ed6e29ff1483..., file 83587fe8f7b8...)
```

Expected: `OK` for `s1-export.csv`, with the same 12-character hash prefix on both sides, and `CHANGED` for the copy, whose file hash no longer matches the manifest.

If it differs: a Python traceback ending in FileNotFoundError means `s1-export.csv` or its manifest is missing; rerun the export worked example, which rewrites both. If both lines say `OK`, the `sed` found nothing to change: check that `s1-export.csv` still holds FAKE-P-0001 with score 6 (`grep FAKE-P-0001 s1-export.csv`). If the first line says `CHANGED`, the original was edited after the export; rerun the export worked example.

**Part 3: Test exact data match against odd formats**

Purpose: see how normalization lets exact data match recognize IDs typed in unusual formats, and that the pattern detector needs a keyword.

Do: Joe Doe (`jdoe`) types participant IDs in odd formats into an email to a partner. The block writes that one message, m7, to `outbound2.json` (it overwrites the file, so it is safe to repeat) and runs the DLP engine on it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/db
# Write outbound2.json: one message, m7, with IDs typed in odd formats
cat > outbound2.json <<'EOF'
[{"id": "m7", "from": "jdoe", "to": "partner@example.net",
  "body": "IDs for the call: fake p 0001, Fake_P_0002 and FAKE P 0101."}]
EOF
# Run the DLP engine on it
python3 dlp.py outbound2.json s1-export.csv
)
```
```text
BLOCK  m7 jdoe -> partner@example.net  edm=3
```

Expected: one line, `BLOCK` for m7 with `edm=3` and no `pattern`.

If it differs: a traceback ending in FileNotFoundError for `edm.txt` means the DLP worked example did not run in this folder; rerun the blocks in order. A lower `edm` count means `edm.txt` was built from a different export; rerun the export and DLP worked examples.

**Part 4: Decide on a requested grant**

Purpose: practice the reviewer's decision and the note that explains it, not only running tools.

Do: the portal team writes to Dana: "pg_dump failed for portal_export last night. Please run GRANT SELECT ON study.responses TO portal_export so the nightly job can dump the table." Write Dana's reply in three to five sentences: yes or no, the reason, using what this lesson's outputs showed, and a narrower way to get the nightly export done. No command is needed; do not run the grant.

Expected: a decision, at least two reasons tied to outputs you saw (the column grant, the pg_dump errors, row security), and an alternative the team can act on tonight.

If it differs: if your reply says yes, re-read the pg_dump output and the GRANT trap under Roles, grants and columns, then compare with the answer under Check your answers.

**Only if something went wrong: stop a leftover server or start over**

Run these two blocks only when you need them, not as part of the parts above: the second one deletes your lab folder.

If a block was killed before its trap ran (for example, you closed the terminal mid-block), the throwaway server can still be running. The next block then stops at `pgstart`, with `pg_ctl: another server might be running; trying to start server anyway` followed by `pg_ctl: could not start server`. Stop the leftover server with this block; its last line is pg_ctl's status report:

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder and load the helpers
cd ~/m25lab/db && . ./pg.sh
# Stop the server if one is running
pgstop
# Ask pg_ctl whether a server is still running (|| true: "no server running" exits non-zero)
"$PGBIN/pg_ctl" -D "$D/pg" status || true
)
```
```text
pg_ctl: no server running
```

The block stops any server first, so the status line always reads `no server running`; after it, the next block can start the server again.

If you ran a worked example twice, the first block stops with an error that the database research already exists, and the row security block prints "already exists" errors and counts that differ from its captured output, because the policies and FORCE from the first run are still there. To start over, this block stops the server and deletes `~/m25lab/db` with everything in it, including the exports; then rerun every worked example block in order:

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Load the helpers and stop the server if it runs
cd ~/m25lab/db && . ./pg.sh && pgstop
# Delete the whole ~/m25lab/db folder (server data, log and files)
cd ~/m25lab && rm -rf db
# Confirm the folder is gone
test ! -e db && echo 'removed ~/m25lab/db'
)
```
```text
removed ~/m25lab/db
```

**Part 5: Write it from blank: grants and policies for a visit list**

Purpose: write the access rules for a table from a request, and let real queries show who can read and change what.

Do: write the SQL in `~/m25own/access.sql`, starting from an empty file. You may look at this lesson's worked examples and at PostgreSQL's own pages on GRANT and CREATE POLICY (linked in Sources). Don't paste from them, and don't ask an AI assistant to write the SQL, because the point is to find out what you can produce alone. Plan 30 to 45 minutes.

This is a practice database of its own, with FAKE rows. It changes nothing in `~/m25lab`. Dana owns the schema `study` and the table `study.visits`, which has one row for each visit: `visit` (a number), `study`, `participant`, `phone`, `day` and `status` (`planned`, `done` or `missed`). The roles exist, but so far only Dana can reach the table. This is her request:

| Role | Which rows | What it may read | What it may change |
|---|---|---|---|
| `s1_desk`, the reception desk of study S1 | visits of study S1 | `visit`, `study`, `participant`, `day`, `status` | `status`, and nothing else |
| `visit_report`, a service that counts finished visits | visits with the status `done`, of every study | `visit`, `study`, `day`, `status` | nothing |
| `dana`, the owner | every visit | everything | everything: she can also add and delete visits |

No other role gets anything. No role holds a right it doesn't need, even when a policy would stop it from using that right. Row security holds for the owner too, as in this lesson's row security example, so Dana's access must come from a policy. The checker runs your file as `dana`, and it adds visits and a third study afterward. Your policies must hold for rows you haven't seen.

Three things this lesson hasn't used yet. `UPDATE` can be granted on single columns, in the same way as `SELECT`. A policy written `FOR UPDATE` decides which existing rows a role can change. As soon as the update reads a column, for example in a `WHERE`, the role also needs a policy that lets it see those rows. And a policy without `FOR` holds for every kind of command, while a policy without `TO` holds for every role.

This block makes the folder and writes two files: `setup.sql`, the table with its first five rows, and the checker. Read `setup.sql` and the texts of the cases in the checker before you write anything.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Make the folder ~/m25own if it is not there yet and work in it
mkdir -p ~/m25own && cd ~/m25own
# Write setup.sql: the roles, the schema, the table and five FAKE visits
cat > setup.sql <<'EOF'
-- FAKE practice data for Lesson 25.2, Part 5. check_grants.py runs this file before yours.
CREATE ROLE dana LOGIN;
CREATE ROLE s1_desk LOGIN;
CREATE ROLE visit_report LOGIN;
CREATE ROLE other_role LOGIN;
CREATE SCHEMA study AUTHORIZATION dana;
SET ROLE dana;
CREATE TABLE study.visits (visit int, study text, participant text, phone text, day date, status text);
INSERT INTO study.visits VALUES
  (1, 'S1', 'FAKE-P-0001', 'FAKE-555-0001', '2027-01-04', 'done'),
  (2, 'S1', 'FAKE-P-0002', 'FAKE-555-0002', '2027-01-12', 'planned'),
  (3, 'S1', 'FAKE-P-0003', 'FAKE-555-0003', '2027-01-13', 'planned'),
  (4, 'S2', 'FAKE-P-0101', 'FAKE-555-0101', '2027-01-04', 'done'),
  (5, 'S2', 'FAKE-P-0102', 'FAKE-555-0102', '2027-01-14', 'planned');
EOF
# Write check_grants.py: it starts a throwaway server, runs setup.sql and your file, and asks questions as each role
cat > check_grants.py <<'EOF'
#!/usr/bin/env python3
"""Lesson 25.2, Part 5. check_grants.py: run access.sql as dana in a new throwaway PostgreSQL 16,
then ask real questions as each role. The server listens on a Unix socket in a private temporary folder,
with trust authentication as in pg.sh. It is stopped and deleted at the end, and ~/m25lab is never touched."""
import os, pwd, random, shutil, subprocess, sys, tempfile

ANSWER, SETUP, BIN = 'access.sql', 'setup.sql', '/usr/lib/postgresql/16/bin/'
SEE_ALL = "SELECT string_agg(visit::text, ' ' ORDER BY visit) FROM study.visits"
# Every right in the schema that someone other than its owner holds. "-" stands for every role (PUBLIC)
RIGHTS = """SELECT x.what || ' ' || a.privilege_type || ' ' || a.grantee::regrole || CASE WHEN a.is_grantable THEN ' pass on' ELSE '' END
FROM (SELECT 'schema' AS what, nspacl AS acl, nspowner AS owner FROM pg_namespace WHERE nspname = 'study'
  UNION ALL SELECT relname, relacl, relowner FROM pg_class WHERE relnamespace = 'study'::regnamespace
  UNION ALL SELECT relname || '.' || attname, attacl, relowner FROM pg_attribute JOIN pg_class c ON c.oid = attrelid
    WHERE relnamespace = 'study'::regnamespace
  UNION ALL SELECT proname, coalesce(proacl, acldefault('f', proowner)), proowner FROM pg_proc
    WHERE pronamespace = 'study'::regnamespace) x, aclexplode(x.acl) a WHERE a.grantee <> x.owner"""
WANTED = {'schema USAGE s1_desk', 'schema USAGE visit_report', 'visits.status UPDATE s1_desk'}
WANTED |= {'visits.%s SELECT s1_desk' % c for c in ('visit', 'study', 'participant', 'day', 'status')}
WANTED |= {'visits.%s SELECT visit_report' % c for c in ('visit', 'study', 'day', 'status')}
ROWS = {1: ('S1', 'done'), 2: ('S1', 'planned'), 3: ('S1', 'planned'), 4: ('S2', 'done'), 5: ('S2', 'planned')}


def stop(line):
    sys.exit('FAIL  ' + line)


def run(cmd, seconds=20, **more):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors='replace', timeout=seconds, **more)
    except subprocess.TimeoutExpired:
        stop('still running after %d seconds: %s' % (seconds, os.path.basename(cmd[0])))


def read(name):
    try:
        with open(name, encoding='utf-8') as f:
            return f.read()
    except FileNotFoundError:
        stop('there is no %s in this folder yet' % name)
    except (OSError, UnicodeDecodeError):
        stop('%s cannot be read as text' % name)


def main():
    answer, setup = read(ANSWER), read(SETUP)
    if not answer.strip():
        stop(ANSWER + ' is empty')
    if not os.path.exists(BIN + 'initdb') or not shutil.which('psql'):
        stop('PostgreSQL 16 is not installed here: see Before you start')
    tmp = tempfile.mkdtemp(prefix='m25own-', dir='/tmp')      # a short path: a socket path has a length limit
    who = {}
    if os.geteuid() == 0:                                     # the server refuses to run as root
        account = pwd.getpwnam('postgres')
        who = {'user': account.pw_uid, 'group': account.pw_gid, 'extra_groups': [], 'cwd': '/'}
        os.chown(tmp, account.pw_uid, account.pw_gid)
    data, server = tmp + '/pg', ['-D', tmp + '/pg', '-w']

    def sql(role, text, *options, db='research'):
        """Run SQL as a role. Returns (worked, output or the first error line)."""
        r = run(['psql', '-X', '-q', '-At', '-v', 'ON_ERROR_STOP=1', '-h', tmp, '-d', db, '-U', role, *options], input=text)
        return r.returncode == 0, (r.stdout if r.returncode == 0 else r.stderr).strip()

    results = []

    def case(text, ok):
        results.append(ok)
        print('%s  %s' % ('PASS' if ok else 'FAIL', text))

    def sees(role, visits):
        worked, out = sql(role, SEE_ALL)
        return worked and out.split() == [str(v) for v in sorted(visits)]

    def refused(role, text):
        worked, out = sql(role, text)
        return not worked and 'permission denied' in out

    try:
        r = run([BIN + 'initdb', '-D', data, '-U', 'labadmin', '--auth=trust', '-E', 'UTF8', '--locale=C', '--no-sync'], **who)
        if r.returncode == 0:
            r = run([BIN + 'pg_ctl', *server, '-l', tmp + '/log', '-o', "-c listen_addresses='' -c fsync=off -k " + tmp, 'start'],
                    **{**who, 'env': {**os.environ, 'LC_ALL': 'C'}})
        if r.returncode:
            stop('the throwaway server did not start: ' + (r.stderr.strip().splitlines() or ['no message'])[-1])
        worked, out = sql('labadmin', 'CREATE DATABASE research', db='postgres')
        worked, out = sql('labadmin', setup) if worked else (worked, out)
        if not worked:
            stop('setup.sql does not run: make this part\'s files again with its first block')
        worked, out = sql('dana', answer)
        if not worked:
            stop('%s stops with an error: %s' % (ANSWER, out.splitlines()[0][:200] if out else 'no message'))
        rows, rng = dict(ROWS), random.Random()                 # new rows on every run, one new study among them
        third = 'S%d' % rng.randint(10, 19)
        for visit in range(6, 18):                              # each study gets visits of every status
            state = ('planned', 'done', 'missed')[visit // 3 - 2] if visit < 15 else rng.choice(('planned', 'done', 'missed'))
            rows[visit] = ('S1', 'S2', third)[visit % 3], state
        values = ', '.join("(%d, '%s', 'FAKE-P-%04d', 'FAKE-555-%04d', '%d-01-20', '%s')" % (v, s, 2000 + v, v, 2018 + v, t)
                           for v, (s, t) in rows.items() if v > 5)
        sql('labadmin', 'INSERT INTO study.visits VALUES ' + values)
        s1 = [v for v, (s, _) in rows.items() if s == 'S1']
        done = [v for v, (_, t) in rows.items() if t == 'done']

        case('s1_desk sees every S1 visit and no other', sees('s1_desk', s1))
        case('s1_desk reads its five columns', sql('s1_desk', 'SELECT visit, study, participant, day, status FROM study.visits')[0])
        case('s1_desk is refused on phone', refused('s1_desk', 'SELECT phone FROM study.visits'))
        case('visit_report sees every visit that is done and no other', sees('visit_report', done))
        case('visit_report reads its four columns', sql('visit_report', 'SELECT visit, study, day, status FROM study.visits')[0])
        case('visit_report is refused on participant and on phone',
             all(refused('visit_report', 'SELECT %s FROM study.visits' % c) for c in ('participant', 'phone')))
        case('a role nobody named is refused', refused('other_role', 'SELECT visit FROM study.visits'))
        case('visit_report can change nothing', all(refused('visit_report', t) for t in (
            "UPDATE study.visits SET status = 'done'", 'DELETE FROM study.visits')))
        case('s1_desk can change only the column status', all(refused('s1_desk', "UPDATE study.visits SET " + c) for c in (
            "study = 'S2'", "participant = 'x'", "phone = 'x'", "day = '2027-02-01'", 'visit = 99')))
        case('s1_desk can add and delete nothing', refused('s1_desk', 'DELETE FROM study.visits') and refused(
            's1_desk', "INSERT INTO study.visits VALUES (98, 'S1', 'x', 'x', '2027-02-01', 'planned')"))
        changed = []
        for state in ('planned', 'done', 'missed'):
            _, before = sql('labadmin', "SELECT visit FROM study.visits WHERE status = '%s'" % state)
            sql('s1_desk', "UPDATE study.visits SET status = '%s'" % state)
            _, after = sql('labadmin', "SELECT visit FROM study.visits WHERE status = '%s'" % state)
            changed.append({int(v) for v in after.split()} == {int(v) for v in before.split()} | set(s1))
        case('an update without WHERE by s1_desk changes every S1 visit and no other', all(changed))
        case('dana sees every visit', sees('dana', rows))
        worked, _ = sql('dana', "UPDATE study.visits SET day = '2027-03-01' WHERE visit = 5; DELETE FROM study.visits WHERE visit = 4; "
                        "INSERT INTO study.visits VALUES (99, 'S3', 'FAKE-P-0999', 'FAKE-555-0999', '2027-03-02', 'planned')")
        _, out = sql('labadmin', "SELECT count(*) FILTER (WHERE visit = 5 AND day = '2027-03-01'), count(*) FILTER (WHERE visit = 4), "
                     "count(*) FILTER (WHERE visit = 99) FROM study.visits")
        case('dana can change, delete and add visits', worked and out == '1|0|1')
        worked, out = sql('labadmin', RIGHTS)
        case('no role holds a right that the request does not give it', worked and set(out.splitlines()) <= WANTED)
        _, out = sql('labadmin', "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = 'study.visits'::regclass")
        case('row security is on, for the owner too', out == 't|t')
    finally:
        if os.path.exists(data + '/postmaster.pid'):
            run([BIN + 'pg_ctl', *server, '-m', 'immediate', 'stop'], **who)
        shutil.rmtree(tmp, ignore_errors=True)
    print('%d of %d passed' % (sum(results), len(results)))
    sys.exit(sum(results) != len(results))


main()
EOF
# List the two files
ls
)
```

```text
check_grants.py
setup.sql
```

Run the checker once before you have written a line. Then write `access.sql` and run it again until everything passes. Every run starts a new server in a temporary folder and deletes it at the end, so you can't break anything, and your file always meets a fresh table:

**Linux**

```bash
# Go to the folder of this part
cd ~/m25own
# Run your SQL on a fresh throwaway server and check who can read and change what
python3 check_grants.py
```

Expected: the first run ends with `FAIL  there is no access.sql in this folder yet`. When your SQL is right, the last line is `15 of 15 passed`. Write down which case held out longest; that case is what to practice. Then compare with Check your answers.

If it differs: `access.sql stops with an error` comes with PostgreSQL's own message, and nothing after that statement ran. If a role fails even the case `reads its ... columns`, it was refused: check its columns, and ask whether it can reach the schema that holds the table. If that case passes but the role doesn't see its visits, it got no error and the wrong rows: think back to default deny. If a role sees more rows than it should, list every policy that holds for it, because permissive policies add up. If only the update case fails, check two things: the right to change the column, and a policy that lets the role change those rows. If only the case about rights fails, go through your `GRANT` lines: does each one name only roles, columns and rights that the request names? Without PostgreSQL 16, write the SQL anyway, go through the request table cell by cell, and compare with Check your answers.

Mission 25 builds on this: its evidence holds exports by several roles, each with its own list of columns, and you follow one of them out of the company.

## Summary

- A database role is the unit of identity and privilege; give each person and service its own, through groups.
- Grant only the columns a service needs; a column revoke cannot narrow a table-wide grant.
- Statement and connection logs show who did what, but they can hold passwords and are not a full audit; pgAudit adds per-object detail.
- Row-level security filters rows per role, with default deny; superusers, BYPASSRLS roles and table owners bypass it unless FORCE is set.
- A policy that trusts a client-set session value is only as strong as the client.
- Record every export with its query, role, time, row count and hash.
- DLP combines patterns, exact data match and fingerprints over data at rest, in motion and in use; each misses something, and data in a form the inspector cannot decode or decrypt passes all of them.

### Key terms

- **Database role:** an identity inside a database server that can own objects and hold privileges; a role that can log in acts as a user, one that cannot acts as a group.
- **Database auditing:** recording who connected to a database and which statements they ran, in enough detail to reconstruct access later.
- **Row-level security:** a database feature that filters which rows each role can read or change, using policies attached to a table.
- **Data in use:** data being processed in memory, shown on a screen or handled by a person or program, where it is necessarily readable.
- **Data loss prevention (DLP):** tools and policies that inspect data at rest, in motion or in use and block, warn or log when sensitive data goes where policy does not allow.
- **Exact data match:** a DLP detector that compares values found in content against a hashed list of the real sensitive values, flagging only data that exists in the source records.

## Check your answers

1. **The column grant.** portal_export holds `SELECT` on `study`, `participant` and `score` only, so `SELECT *` asked for `email` and failed. A column revoke does not narrow a table-wide `SELECT`: the documentation says the table-level grant is unaffected, so the role keeps every column.
2. **Who and what.** It showed which role made each connection and which statement each role ran, including the refused attempt by portal_export. With one shared login every line would carry the same name.
3. **Default deny and owner bypass.** With row security on and no policy for Jordan, they see no rows. Dana owns the table, and owners bypass row security unless it is forced.
4. **The client controls the setting.** Any session of `portal_app` can set `app.study` to any value, as the S2 run showed. A `TO portal_export` policy is tied to the authenticated role, which the client cannot change after logging in.
5. **The fingerprint missed; exact data match caught it.** Removing a row changed the file's hash, so it no longer matched the registered file. The two remaining participant IDs were still in the hashed list, which was enough to block an external message.
6. **The column grant, row security and the manifest.** The export held only S1 rows without emails because of the grants and the policy, so less left; the manifest records exactly what portal_export exported. The minimization in [The data lifecycle](25-01_data-lifecycle.md) (Lesson 25.1) would have removed even more.

**Try it answers.**

1. The run listed FAKE-P-0101 and FAKE-P-0102 for `s2_analyst` and the three S1 IDs for Jordan and portal_export, then `(0 rows)` for the S1 query. **Row security hides rows instead of raising an error.** To the S2 analyst, S1 data simply does not exist, which is good isolation and also means a policy mistake shows up as missing data, not as an alert.
2. The run printed `s1-export.csv: OK` and `s1-export-copy.csv: CHANGED (manifest ed6e29ff1483..., file 83587fe8f7b8...)`. **One changed score changes the whole hash.** The manifest proves which copy is the original; it cannot say what changed.
3. The run printed `BLOCK  m7 jdoe -> partner@example.net  edm=3`. **Normalization turned `fake p 0001`, `Fake_P_0002` and `FAKE P 0101` into the canonical form before hashing, so exact data match found all three.** No keyword appears anywhere in the message, so the pattern detector stayed silent; without normalization, exact data match would have missed them too.
4. **No, and the grant would not even fix the dump.** A sample reply: "No. A table-wide SELECT would add the email column, and a later column revoke could not take it back, because a column-level revoke leaves a table-level grant in place. It would not fix pg_dump either: portal_export does not bypass row security, and pg_dump turns row security off by default, so it would still stop with the row-level security error Dana got. Keep the three-column grant and export with the approved `\copy` query and its manifest, as the S1 export did." Any reply that refuses, names the email column and the row security error, and offers the controlled export is right.

5. The checker's last line is `15 of 15 passed` for this file:

    ```text
    -- Without USAGE on the schema, no grant on the table helps
    GRANT USAGE ON SCHEMA study TO s1_desk, visit_report;
    -- Columns: what each role may read, and the one column the desk may change
    GRANT SELECT (visit, study, participant, day, status), UPDATE (status) ON study.visits TO s1_desk;
    GRANT SELECT (visit, study, day, status) ON study.visits TO visit_report;
    -- Rows: switch row security on, for the owner too
    ALTER TABLE study.visits ENABLE ROW LEVEL SECURITY;
    ALTER TABLE study.visits FORCE ROW LEVEL SECURITY;
    -- One policy for each role and each thing it does
    CREATE POLICY owner_all ON study.visits TO dana USING (true);
    CREATE POLICY desk_reads ON study.visits FOR SELECT TO s1_desk USING (study = 'S1');
    CREATE POLICY desk_updates ON study.visits FOR UPDATE TO s1_desk USING (study = 'S1');
    CREATE POLICY report_reads ON study.visits FOR SELECT TO visit_report USING (status = 'done');
    ```

    **Grants choose the columns, policies choose the rows, and a role needs both.** The desk has one column to change, so `UPDATE` names that column. It needs two policies: one to see S1 visits and one to change them. Its `UPDATE` without a `WHERE` still changes S1 visits only. After `FORCE`, Dana is a role like the others, and `USING (true)` gives her every row.

    Another good solution gives the desk one policy without `FOR`, `CREATE POLICY desk ON study.visits TO s1_desk USING (study = 'S1')`. It would also hold for adding and deleting, but the desk has no grant for those. The common wrong one grants `SELECT` on the whole table and revokes `phone` afterward: the revoke runs without an error, and the desk still reads every phone number. Another is a policy without `TO`: `USING (status = 'done')` then holds for the desk as well, and the desk sees finished visits of other studies.

    Pass or not, the checker shows what these roles can do on this server. It can't say whether the desk should have this access; that is Dana's decision.

## Sources and further reading

Sources checked as of November 19, 2026 (Module 25 review; first checked November 13, 2026). The roles, rows, messages and DLP engine are made-up teaching data and models.

- Mandiant (Google Cloud), [UNC5537 Targets Snowflake Customer Instances for Data Theft and Extortion](https://cloud.google.com/blog/topics/threat-intelligence/unc5537-snowflake-data-theft-extortion) (June 10, 2024, updated June 17, 2024): stolen infostealer credentials, no MFA, unrotated passwords, no network allow lists, about 165 organizations notified, the SQL recon, staging and download steps, and no evidence of a breach of Snowflake's own environment.
- PostgreSQL, [Versioning Policy](https://www.postgresql.org/support/versioning/) (read December 21, 2026): 16.16 is the current 16.x release, and PostgreSQL 16 gets its last one on November 9, 2028.
- PostgreSQL 16 documentation, [GRANT](https://www.postgresql.org/docs/16/sql-grant.html): column privileges, a column revoke not narrowing a table grant, PUBLIC and role membership.
- PostgreSQL 16 documentation, [Row Security Policies](https://www.postgresql.org/docs/16/ddl-rowsecurity.html): default deny, superuser, BYPASSRLS and owner bypass, FORCE ROW LEVEL SECURITY, permissive policies and USING.
- PostgreSQL 16 documentation, [CREATE POLICY](https://www.postgresql.org/docs/16/sql-createpolicy.html) (read January 1, 2027 as the 16.16 source of the page): ALL and PUBLIC as the defaults of FOR and TO, and an UPDATE that reads columns also needing a SELECT or ALL policy.
- PostgreSQL 16 documentation, [pg_dump](https://www.postgresql.org/docs/16/app-pgdump.html): row_security off by default and the error when the user cannot bypass row security.
- PostgreSQL 16 documentation, [Error Reporting and Logging](https://www.postgresql.org/docs/16/runtime-config-logging.html): log_statement values, log_connections, log_line_prefix escapes and the warning that logged statements can contain plaintext passwords.
- pgAudit project, [pgAudit README](https://github.com/pgaudit/pgaudit): why basic statement logging is not enough for an audit, session and object audit logging and the AUDIT line format.
- Microsoft Learn, [Learn about exact data match based sensitive information types](https://learn.microsoft.com/en-us/purview/sit-learn-about-exact-data-match-based-sits) (updated January 21, 2025): salted hashing of the source table, matching against real values and fewer false positives than patterns.
- Broadcom Knowledge Base, [Is Symantec Data Loss Prevention (DLP) able to inspect Base64 encoded files?](https://knowledge.broadcom.com/external/article/184415/is-symantec-data-loss-prevention-dlp-abl.html): Symantec DLP cannot inspect base64 or ROT13 encoded files.
- Palo Alto Networks, [Supported Encoding Schemas](https://docs.paloaltonetworks.com/content/techdocs/en_US/enterprise-dlp/getting-started/whats-supported-with-enterprise-data-loss-prevention/supported-encoding-schemas.html): Enterprise DLP decodes base64 and other encodings during content inspection.
- Microsoft Learn, [Learn about optical character recognition in Microsoft Purview](https://learn.microsoft.com/en-us/purview/ocr-learn-about) (updated April 30, 2026): OCR lets Purview DLP scan images in Exchange, SharePoint, OneDrive, Teams and on devices.
- Microsoft Learn, [Learn about sensitive information types](https://learn.microsoft.com/en-us/purview/sensitive-information-type-learn-about) (updated July 24, 2026): supporting keywords must appear within a proximity window of the match, 250 characters in its examples.
- Microsoft Learn, [About document fingerprinting](https://learn.microsoft.com/en-us/purview/sit-document-fingerprinting) (updated March 31, 2025): fingerprints built from a template's word pattern, partial matching between 30 and 90 percent, and exact matching.
- Ubuntu Server documentation, [Install and configure PostgreSQL](https://ubuntu.com/server/docs/how-to/databases/install-postgresql/): the packaged service is configured automatically, accepts only local connections by default and keeps its configuration in /etc/postgresql.
- PostgreSQL 16 documentation, [COPY](https://www.postgresql.org/docs/16/sql-copy.html): COPY to or from a server file is limited to superusers and pg_read_server_files, pg_write_server_files or pg_execute_server_program, and how psql's \copy differs.
- PostgreSQL 16 documentation, [Trust Authentication](https://www.postgresql.org/docs/16/auth-trust.html): trust lets anyone who can connect use any database user name, even a superuser name, and restricting the Unix socket folder.

---

Previous: [The data lifecycle](25-01_data-lifecycle.md) (Lesson 25.1)

[Module 25 overview](00_Module_overview.md)

Next: [Email authentication: SPF, DKIM and DMARC](25-03_spf-dkim-dmarc.md) (Lesson 25.3)

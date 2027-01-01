# Lesson 15.1: Searching and correlating events

Module 15: Detection engineering · about 245 minutes · status: reviewed · facts checked 2026-12-17

## Why this matters

In late November 2020, FireEye's security team looked into what its CEO, Kevin Mandia, later called "a peculiar alert" in his testimony to Congress: one employee's account had registered a second phone to receive its two-factor sign-in codes. On its own, that alert meant almost nothing. Mandia's testimony notes that such registrations are common whenever popular new phones come out. But the team followed up and found that the employee hadn't registered a new device. Someone else had enrolled their own phone on that account. That thread led to the SolarWinds supply-chain compromise, one of the largest espionage campaigns ever discovered.

Two lessons sit inside that story. A single event is usually ambiguous; what makes it meaningful is how it relates to other events about the same person, host or address. And whether that relationship gets noticed depends on someone asking the right question of the logs, quickly. This lesson teaches you to ask those questions: filtering and grouping events, joining one kind of event to another, counting inside time windows, and setting thresholds, then writing the same searches in the two query languages you'll meet most in SOC job postings.

## Before you start

This lesson builds on these:

- SQL queries, from [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3).
- Normalized events and event time, from [The collection pipeline](../14_Logging_SIEM_and_security_operations/14-02_log-pipeline.md) (Lesson 14.2).
- What a SIEM does with events, from [SIEM, EDR, NDR and XDR](../14_Logging_SIEM_and_security_operations/14-03_siem-and-edr.md) (Lesson 14.3).
- Password spraying and brute force, from [Credential attacks](../12_Threats_attacks_and_threat_modeling/12-02_credential-attacks.md) (Lesson 12.2).
- True and false positives, from [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6).

## What you'll be able to do

- Filter, group and count events to answer a question about your logs.
- Correlate two kinds of events on a shared key within a time limit.
- Explain tumbling and sliding windows, and why a threshold depends on both the window and what you group by.
- Write the same searches in Kusto Query Language (KQL) and Splunk's Search Processing Language (SPL).

## Queries and correlation

### The problem

A SIEM holds millions of events. Scrolling them is useless; you need to ask precise questions. Most detection questions take one of three shapes: "show me events like this" (filter), "how many, and grouped by what?" (aggregate), and "did this happen together with that?" (correlate). The first two are everyday SQL. The third is where detection gets its power.

### Filter, aggregate, correlate

You met SQL queries in [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3). In a SIEM the same building blocks recur: a filter (`WHERE result = 'failure'`), a grouping (`GROUP BY src_ip`), and summary functions (`COUNT`, `COUNT(DISTINCT user)`, `MIN(time)`). Grouping by different fields answers different questions: failures grouped by source address show who is attacking; grouped by user, who is being attacked.

**Event correlation** is linking events from the same or different sources because they share something meaningful, usually within a time limit, so that together they show activity none shows alone. The shared field is the **correlation key**: the field whose value must match for events to be linked, such as a user name, host name, IP address or session ID. FireEye's case is a correlation: an MFA device registration and a sign-in, joined on the user, judged against what that user normally does.

Correlation depends on the pipeline work from [The collection pipeline](../14_Logging_SIEM_and_security_operations/14-02_log-pipeline.md) (Lesson 14.2). If one source writes `DANA` and another `dana@lab.test`, or one clock is off by five minutes, the join silently fails. Normalized fields and correct event time are what make correlation possible.

### Worked example: loading the data

It's the morning of November 4, 2026, and Northstar's identity provider exported today's sign-ins and MFA changes so far. The data is made up for this lesson. A small teaching tool loads every CSV file in the folder into an in-memory SQLite database (each file becomes a table) and runs one query, standing in for a SIEM's search bar.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m15lab/event-search && cd ~/m15lab/event-search
# Write signins.csv: a morning of sign-ins with user, source IP and result (sample data)
cat > signins.csv <<'EOF'
time,user,src_ip,result
2026-11-04T07:55:30Z,dana,10.20.30.3,success
2026-11-04T07:58:12Z,jdoe,10.20.30.15,success
2026-11-04T08:01:40Z,pwalsh,10.20.30.12,success
2026-11-04T08:05:03Z,jlee,10.20.30.7,success
2026-11-04T08:20:11Z,dana,203.0.113.77,failure
2026-11-04T08:21:02Z,dana,203.0.113.77,failure
2026-11-04T08:21:49Z,dana,203.0.113.77,failure
2026-11-04T08:22:30Z,dana,203.0.113.77,failure
2026-11-04T08:23:15Z,dana,203.0.113.77,failure
2026-11-04T08:24:02Z,dana,203.0.113.77,failure
2026-11-04T08:32:40Z,dana,203.0.113.77,success
2026-11-04T08:40:00Z,dana,10.20.30.3,success
2026-11-04T09:00:05Z,jdoe,198.51.100.40,failure
2026-11-04T09:00:31Z,pwalsh,198.51.100.40,failure
2026-11-04T09:00:58Z,jlee,198.51.100.40,failure
2026-11-04T09:01:22Z,dana,198.51.100.40,failure
2026-11-04T09:01:49Z,mpatel,198.51.100.40,failure
2026-11-04T09:02:15Z,tgray,198.51.100.40,failure
2026-11-04T09:02:41Z,rkhan,198.51.100.40,failure
2026-11-04T09:03:07Z,lnovak,198.51.100.40,failure
2026-11-04T09:13:30Z,jlee,198.51.100.9,failure
2026-11-04T09:14:10Z,jlee,198.51.100.9,failure
2026-11-04T09:14:50Z,jlee,198.51.100.9,failure
2026-11-04T09:15:30Z,jlee,198.51.100.9,failure
2026-11-04T09:16:00Z,jlee,198.51.100.9,failure
2026-11-04T09:16:30Z,jlee,198.51.100.9,failure
2026-11-04T09:30:00Z,pwalsh,10.20.30.12,success
EOF
# Write mfa.csv: two MFA device registrations (sample data)
cat > mfa.csv <<'EOF'
time,user,action,device
2026-11-04T08:02:55Z,pwalsh,device_registered,iPhone (new)
2026-11-04T08:31:58Z,dana,device_registered,Android (unknown)
EOF
# Write q.py: loads every CSV here into an in-memory SQLite database, one table per file, and runs the query you give it
cat > q.py <<'EOF'
#!/usr/bin/env python3
"""Load the lab CSVs into an in-memory SQLite database and run one query (teaching tool).
Usage: q.py "SELECT ..."   Tables: signins, mfa (one per CSV file in this folder)."""
import csv, glob, os, sqlite3, sys

db = sqlite3.connect(':memory:')
for path in sorted(glob.glob('*.csv')):
    rows = list(csv.DictReader(open(path)))
    table = os.path.splitext(path)[0]
    cols = list(rows[0])
    db.execute('CREATE TABLE %s (%s)' % (table, ', '.join(cols)))
    db.executemany('INSERT INTO %s VALUES (%s)' % (table, ', '.join('?' * len(cols))),
                   [[r[c] for c in cols] for r in rows])
cur = db.execute(sys.argv[1])
names = [d[0] for d in cur.description]
rows = [[str(v) for v in r] for r in cur.fetchall()]
widths = [max(len(x) for x in col) for col in zip(names, *rows)]
for r in [names] + rows:
    print('  '.join(v.ljust(w) for v, w in zip(r, widths)).rstrip())
EOF
# Count sign-in events and distinct users per result
python3 q.py "SELECT result, COUNT(*) AS events, COUNT(DISTINCT user) AS users FROM signins GROUP BY result"
```

```text
result   events  users
failure  20      8
success  7       4
```

Here's what `q.py` does.

- `glob.glob('*.csv')` lists the CSV files in the folder, sorted, and `csv.DictReader` reads each one as a list of dictionaries keyed by its header row, as in [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3). The file name without `.csv` (`os.path.splitext`) becomes the table name, and the header row becomes the column names.
- The tool declares no column types and the CSV module hands it every value as a string, so every value in these tables is stored as text, times included. That's why the queries below compare times as strings, and why one of them needs `CAST`.
- The rows go in through `?` placeholders, the parameter binding from [Injection: when data becomes code](../08_Scripting_automation_and_version_control/08-05_injection.md) (Lesson 8.5), but the table and column names are pasted into the SQL with `%` string formatting, because a placeholder can't stand for a name. That's safe only because you wrote these CSV files yourself; don't point a tool like this at a file someone else controls.
- Last, `cur.description` gives the result's column names, and the final lines pad each column to its widest value so the output lines up.

A real SIEM does the same jobs (parse, store, search, display) with typed fields and indexes, at far larger scale.

Twenty failures across eight users. That's the first question any analyst asks of new data: how much, of what? Now group the failures by where they came from:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/event-search
# Per source IP: failures, distinct users, first and last time, most failures first
python3 q.py "SELECT src_ip, COUNT(*) AS failures, COUNT(DISTINCT user) AS users,
                     MIN(time) AS first, MAX(time) AS last
              FROM signins WHERE result = 'failure'
              GROUP BY src_ip ORDER BY failures DESC"
```

```text
src_ip         failures  users  first                 last
198.51.100.40  8         8      2026-11-04T09:00:05Z  2026-11-04T09:03:07Z
203.0.113.77   6         1      2026-11-04T08:20:11Z  2026-11-04T08:24:02Z
198.51.100.9   6         1      2026-11-04T09:13:30Z  2026-11-04T09:16:30Z
```

Three outside addresses, three patterns you met in [Credential attacks](../12_Threats_attacks_and_threat_modeling/12-02_credential-attacks.md) (Lesson 12.2). `198.51.100.40` tried eight users once each in three minutes: a password spray. The other two each hammered one account: `203.0.113.77` against Dana (`dana`), `198.51.100.9` against Jordan Lee (`jlee`). The `users` column is what tells a spray from a brute-force attempt.

### Worked example: correlating MFA registration with sign-in

Northstar lets people register a new MFA device when they sign in with their password, so new staff can set up their phones. That's convenient, and it's exactly what FireEye's attacker abused. Identity providers differ in the order they log the two events: some record the registration in the middle of the sign-in, before the success, others after it. So this query joins each device registration to any successful sign-in by the same user (the correlation key) within 30 minutes of it, before or after, keeping only sign-ins from an address that user had never signed in from before the registration:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/event-search
# Join each MFA registration to successful sign-ins by the same user within 30 minutes, from an IP that user never used before
python3 q.py "SELECT m.user, m.time AS registered, m.device, s.time AS signin, s.src_ip
              FROM mfa m JOIN signins s
                ON s.user = m.user AND s.result = 'success'
               AND s.time BETWEEN strftime('%Y-%m-%dT%H:%M:%SZ', m.time, '-30 minutes')
                                AND strftime('%Y-%m-%dT%H:%M:%SZ', m.time, '+30 minutes')
              WHERE s.src_ip NOT IN (SELECT src_ip FROM signins p
                                     WHERE p.user = m.user AND p.result = 'success' AND p.time < m.time)"
```

```text
user  registered            device             signin                src_ip
dana  2026-11-04T08:31:58Z  Android (unknown)  2026-11-04T08:32:40Z  203.0.113.77
```

Read the query in four steps. `FROM mfa m JOIN signins s` pairs every MFA row with every sign-in row; `m` and `s` are short names (aliases) for the two tables, so `m.user` means the user column of `mfa`. `ON ...` keeps only the pairs that match: the same user (the correlation key), a successful sign-in, and a sign-in time `BETWEEN` two bounds, both bounds included. `strftime('%Y-%m-%dT%H:%M:%SZ', m.time, '-30 minutes')` reads the registration time, applies the modifier `-30 minutes`, and writes the result in the same format as the CSV, so the bounds are text shaped exactly like `s.time`. Comparing those strings works because ISO 8601 times written in one fixed format (same width, zero-padded, all UTC with `Z`) sort alphabetically in time order; mix in `+02:00` offsets or drop the seconds and that breaks. Last, `WHERE s.src_ip NOT IN (SELECT ...)` uses a subquery: for each pair, the inner query lists the addresses that user had already signed in from successfully before the registration (`p` is a third alias for `signins`), and the pair is dropped if its address is on that list.

One row out of two registrations. Pat Walsh's (`pwalsh`) new iPhone is ordinary: she registered it a minute after signing in from her own workstation, and her next sign-in, about an hour and a half later, came from the same place. Dana's is not: an unknown Android device registered 42 seconds before a successful sign-in from the same outside address that had failed six times against her account between about 12 and 8 minutes earlier. Each event alone is routine. Joined, they tell a story: password guessed, attacker's phone enrolled, attacker signed in. Finding it is only the start: disable the account, end its sessions, remove the unknown phone and reset the password, then check that the old password and an old session are refused. *Preparing for incidents*, the first lesson of Module 16, picks this case up as its event E2.

One limit of this query matters. "Known" here means any address the user signed in from successfully before the registration, even a minute before. That's what clears Pat: her only earlier sign-in is the one 75 seconds before her registration. It also means the query catches Dana only because the attacker's success was logged after the registration. If an identity provider logged the attacker's success first, that success would itself count as history, `203.0.113.77` would look known, and the row would vanish. The 30-minute window works in both directions; the idea of history doesn't. A production rule builds the list of known addresses from a longer history, such as the last 30 days, that ends before the window starts. Try it Part 4 shows both problems.

### Check your understanding

1. Explain to a colleague which column in the grouping by source address separates the spray from the two brute-force attempts, and why it does.
2. What is the correlation key in the MFA query, and what would break the join if [The collection pipeline](../14_Logging_SIEM_and_security_operations/14-02_log-pipeline.md) (Lesson 14.2)'s normalization hadn't been done?
3. A colleague asks why the correlation query drops addresses the user had already signed in from successfully. Explain it to them.

## Windows and thresholds

### The problem

"Alert on many failed sign-ins" sounds like a rule. It isn't yet. Many means how many? Counted over what period? Counted per what: per user, per source, per pair? Each choice catches some attacks and misses others, and each produces a different number of false positives. These choices are the difference between a detection that works and one that only looks like it does.

### Time windows

A **time window** is the span of time over which events are grouped and counted for a detection, such as five minutes. There are two common kinds, and a third you'll meet in some tools:

- A **tumbling window** is a series of fixed, back-to-back windows that don't overlap, such as 09:10 to 09:15, then 09:15 to 09:20. Every event falls into exactly one window. It's cheap to compute, which is why SIEM queries often use it, but an attack that straddles a boundary is split in two.
- A **sliding window** is a window that moves with time, so at any moment it covers the most recent span, such as the last five minutes before each event. It catches bursts wherever they fall, at the cost of more computation.
- A hopping window is a fixed-size window that starts again at a regular interval shorter than its size, such as a 5-minute window starting every minute. The windows overlap, so an event can fall into several. Any burst no longer than the window size minus the hop fits inside one window, so hopping windows shrink the boundary problem without removing it.

### Thresholds

A **threshold** is the value a count or measure must reach before a detection fires, such as five failed sign-ins. A threshold only means something together with its window and its grouping: "5 failures from one source address within any 5 minutes" is a rule; "5 failures" is not.

Set it too low and normal mistakes alert all day (users mistype passwords). Set it too high, or group by the wrong field, and attackers stay under it on purpose: a slow spray that tries one password per account per hour never trips a per-account threshold. In late 2023 Microsoft itself was breached through a low-volume password spray against a legacy test account, as [Credential attacks](../12_Threats_attacks_and_threat_modeling/12-02_credential-attacks.md) (Lesson 12.2) described. Thresholds are guesses until they're measured, which is what [Baselines, anomalies and measurement](15-02_baselines.md) (Lesson 15.2) and [Measuring a detection: precision and recall](15-03_precision-and-recall.md) (Lesson 15.3) teach.

### Worked example: tumbling versus sliding

The rule: alert when one source address has 5 or more failures within 5 minutes. First as tumbling windows, by rounding each event's time down to the start of its 5-minute window, then as a sliding window that counts, for each failure, the failures from the same source in the 5 minutes ending at it:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/event-search
# Print a heading
echo "Tumbling 5-minute windows, threshold 5 failures:"
# Count failures per IP in fixed 5-minute windows (time rounded down to a multiple of 300 s) and keep windows with 5 or more
python3 q.py "SELECT src_ip,
                     strftime('%H:%M', datetime((strftime('%s', time) / 300) * 300, 'unixepoch')) AS window,
                     COUNT(*) AS failures
              FROM signins WHERE result = 'failure'
              GROUP BY src_ip, window HAVING failures >= 5"
# Print a blank line
echo
# Print a heading
echo "Sliding 5-minute windows (ending at each failure), threshold 5 failures:"
# For each failure, count the same IP's failures in the 5 minutes ending at it; report IPs that reach 5, with first alert and peak
python3 q.py "SELECT a.src_ip, MIN(a.time) AS first_alert, MAX(n) AS peak
              FROM (SELECT a.src_ip, a.time,
                           (SELECT COUNT(*) FROM signins b
                             WHERE b.src_ip = a.src_ip AND b.result = 'failure'
                               AND CAST(strftime('%s', b.time) AS INTEGER) > CAST(strftime('%s', a.time) AS INTEGER) - 300
                               AND b.time <= a.time) AS n
                    FROM signins a WHERE a.result = 'failure') a
              WHERE n >= 5 GROUP BY a.src_ip"
```

```text
Tumbling 5-minute windows, threshold 5 failures:
src_ip         window  failures
198.51.100.40  09:00   8
203.0.113.77   08:20   6

Sliding 5-minute windows (ending at each failure), threshold 5 failures:
src_ip         first_alert           peak
198.51.100.40  2026-11-04T09:01:49Z  8
198.51.100.9   2026-11-04T09:16:00Z  6
203.0.113.77   2026-11-04T08:23:15Z  6
```

The picture puts `198.51.100.9`'s six failures on one timeline under both kinds of window.

![A timeline from 09:10 to 09:20 with the six failures from 198.51.100.9, at 09:13:30, 09:14:10, 09:14:50, 09:15:30, 09:16:00 and 09:16:30. Tumbling 5-minute windows cut the line at 09:15, so the 09:10 window holds three failures and the 09:15 window three: neither reaches the threshold of 5 and nothing fires. A sliding 5-minute window ending at the 09:16:00 failure covers 09:11:00 to 09:16:00, holds five failures and fires at 09:16:00.](assets/15-01-tumbling-sliding.svg)

The tumbling version misses `198.51.100.9` entirely. Its six failures ran from 09:13:30 to 09:16:30, so three landed in the 09:10 window and three in the 09:15 window, and neither reached five. The sliding version catches it at 09:16:00, the fifth failure within five minutes. It also shows something useful: when each alert would have fired. The brute force against Dana would have alerted at 08:23:15, nine minutes before the attacker's successful sign-in.

Here's how the two queries work. In the tumbling query, `strftime('%s', time)` gives each time as seconds since 1970, as text, which the division turns into a number. Dividing by 300 with whole numbers drops the remainder, and multiplying by 300 again rounds the time down to the start of its 5-minute window. `datetime(..., 'unixepoch')` turns those seconds back into a date and time, and `strftime('%H:%M', ...)` keeps only the hour and minute as a label. `GROUP BY src_ip, window` makes one group per source per window. `HAVING` filters groups after counting, while `WHERE` filters rows before; the threshold needs `HAVING` because the count doesn't exist until the groups do. SQLite lets `GROUP BY` and `HAVING` use the names given with `AS`; some databases make you repeat the expression. The label keeps only the time of day, which is fine for one morning but would merge the same window on different days.

The sliding query has two levels. The inner query, in parentheses after the first `FROM`, returns one row per failure `a`, plus `n`: a further subquery that counts failures `b` from the same source whose time is after `a`'s time minus 300 seconds and at or before `a`'s time. That's the window ending at each failure. The outer query keeps the rows where `n >= 5` and, for each source, reports the earliest of them (`first_alert`) and the largest count (`peak`). The name `a` is used twice, once inside and once for the inner query's whole result; SQLite allows that, but it's easy to misread.

One detail in the sliding query matters. SQLite's `strftime('%s', ...)` returns text, and subtracting 300 makes the right-hand side a number. SQLite converts a value before a comparison only when one side is a column with a declared type (its "type affinity" rules): a column declared INTEGER would turn the other side into a number, and one declared TEXT would turn a number into text. A function result has no such type, so here nothing is converted, and SQLite's sort order puts every number below every text value. Without the `CAST(... AS INTEGER)` on both sides, the lower bound `strftime('%s', b.time) > strftime('%s', a.time) - 300` is always true, and the "window" quietly counts every earlier failure from that source.

This data gives the same answer either way, because every burst here lasts under five minutes, so nothing warns you. Compare times as numbers or as ISO strings, never a mix. SQLite 3.38 and later, including the 3.45 that Python 3.12 uses on Ubuntu 24.04, also has `unixepoch(time)`, which returns a whole number of seconds, so `unixepoch(b.time) > unixepoch(a.time) - 300` does the same job without `CAST`.

Notice what grouping by source does to the spray, too: eight failures from one address, caught easily. Group the same rule by user instead and the spray vanishes, because each user saw only one failure. Try it 1 shows that.

### Check your understanding

4. A tumbling-window rule uses 5-minute windows starting on the hour. Describe the timing of an attack with 9 failures that this rule would miss at a threshold of 5.
5. A colleague asks whether "5 failures" is a good threshold. Explain why you can't answer without the window and the grouping.
6. An attacker tries one password against each of 300 accounts, one attempt every 2 minutes, from one address. Which grouping and window catch it, and which miss it?

## Query languages in practice: KQL on a free Azure Data Explorer cluster and SPL on Splunk Free

### The problem

SQL is everywhere, but most SIEMs speak their own language. Job postings for SOC analysts and detection engineers routinely ask for one of two: KQL, used by Microsoft Sentinel, Defender XDR advanced hunting and Azure Data Explorer, and SPL, used by Splunk. The ideas are the same as in the SQL you just wrote; the syntax is a pipeline instead of nested clauses.

### Two pipeline languages

**Kusto Query Language (KQL)** is the read-only query language used by Azure Data Explorer, Microsoft Sentinel and Microsoft Defender advanced hunting, in which a table name is followed by a pipeline of operators such as `where`, `summarize` and `join`. **Search Processing Language (SPL)** is Splunk's query language, in which a search is followed by a pipeline of commands such as `stats`, `bin` and `where`. In both, each `|` passes the results of one step to the next, like a shell pipeline.

You can practice both for free, without a payment method:

- **Azure Data Explorer free cluster.** Microsoft's documentation says anyone with a Microsoft account or a Microsoft Entra identity can create one, with no Azure subscription or credit card. You get one free cluster, granted for a year at a time, and Microsoft may change or discontinue the offer at any time. You create it from the Azure Data Explorer web UI (My cluster, then Create cluster), then choose Ingest data under Actions to upload a CSV file as a table. Storage is capped at about 100 GB of uncompressed data, far more than these labs need.
- **Splunk Free.** Splunk's documentation describes it as a license that doesn't expire, for a single standalone installation, indexing up to 500 MB a day. It removes some features, including alerts and user authentication, and if you exceed the daily volume Splunk disables search after three license warnings in a rolling 30-day window. Install Splunk Enterprise in a separate lab VM, not in WSL or on your own computer, because it runs as a server with its own services (it starts with a trial license), and switch to the Free license under Settings, Licensing.

The KQL below was run for this lesson on a free cluster on November 14, 2026, and the results shown are the real ones. The three `Signins` queries were run again on December 31, 2026 in Microsoft's Kusto emulator, after the dates in this lesson's sign-in data had moved from November 5 to November 4; the counts didn't change. The SPL wasn't run, because Splunk needs a separate server: those queries are written to Splunk's documented syntax. When you run them, compare the results with the SQL output above; they should match.

### Worked example: the same searches in KQL and SPL

First load the data. In the Azure Data Explorer web UI, open **Query** and select your database. Two management commands do the loading. A line that starts with a dot is a management command: it changes the database instead of reading it, and each one is run on its own. The first makes an empty table. Because `time` is also the name of a KQL data type, equivalent to `timespan`, the column is written as `['time']`, the form Microsoft's docs give for names that clash with keywords:

**Browser**

```kusto
.create table Signins (['time']: datetime, user: string, src_ip: string, result: string)
```

The second loads the rows. `.ingest inline` takes comma-separated rows typed after `<|`, in the table's column order, with no header line. Microsoft's page says this method is for exploration and prototyping, not for production. Paste all 27 data lines of `signins.csv` (every line except the `time,user,src_ip,result` header) under the first line and run the whole block as one command. It starts like this:

```kusto
.ingest inline into table Signins <|
2026-11-04T07:55:30Z,dana,10.20.30.3,success
2026-11-04T07:58:12Z,jdoe,10.20.30.15,success
```

Then check that every row arrived before you trust any result:

```kusto
Signins | count
```

```text
Count
27
```

For Splunk, add `signins.csv` as a data input with its `time` field recognized as the event time.

Failures by source address:

```kusto
Signins
| where result == "failure"
| summarize failures = count(), users = dcount(user) by src_ip
| order by failures desc
```

```text
src_ip         failures  users
198.51.100.40  8         8
203.0.113.77   6         1
198.51.100.9   6         1
```

That is the KQL result from the cluster, and it matches the SQL: one source that failed against eight users, and two that hammered one user each. The two rows with 6 failures are tied, and `order by failures desc` doesn't say which comes first, so your run may swap them. The same search in SPL:

```spl
source="signins.csv" result=failure
| stats count AS failures dc(user) AS users BY src_ip
| sort - failures
```

Tumbling 5-minute windows with a threshold of 5:

```kusto
Signins
| where result == "failure"
| summarize failures = count() by src_ip, window = bin(['time'], 5m)
| where failures >= 5
```

```text
src_ip         window                failures
203.0.113.77   2026-11-04T08:20:00Z  6
198.51.100.40  2026-11-04T09:00:00Z  8
```

Two rows, the same two the SQL tumbling query found, and `198.51.100.9` is missing for the same reason: its burst was split across two windows. The table shows each window's start as the engine returns it, in UTC; the web UI prints the same moment as `11/4/2026, 8:20:00 AM`. This query has no `order by`, so the row order isn't promised. The same search in SPL:

```spl
source="signins.csv" result=failure
| bin _time span=5m
| stats count AS failures BY src_ip _time
| where failures >= 5
```

The shapes map directly. `where` and the search terms filter; `summarize ... by` and `stats ... BY` group and count (one difference: KQL's `dcount()` returns an estimate of the number of distinct values, with a typical error of 0.8 percent at its default accuracy, and the result can vary between runs; SPL's `dc()` is the plain distinct count); `bin` rounds time down to a window, which makes it a tumbling window, with the same boundary problem you saw above. For sliding windows, SPL's `streamstats` command computes running statistics as events stream past and has a `time_window` option; read its documentation for exactly how the window behaves in your version before relying on it. In KQL, one approach is to join each event to the events before it, the way the SQL above did; Azure Data Explorer also has a `sliding_window_counts` plugin that counts values over a sliding look-back period.

Two habits carry over to any query language. First, filter early: putting `where result == "failure"` first means every later step works on fewer rows, which matters when the table holds billions of events. Second, make the time range explicit: a production search should state the period it covers, or it may silently search only the last 24 hours (or everything).

### Worked example: KQL on Sysmon process telemetry

Sign-in rows are simple. Endpoint telemetry is where a query language earns its place, so this example loads the Sysmon recordings from [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1) into the same free cluster. It was run on November 14, 2026, and every result below is the real one. You need `~/m14lab/process-tree` with the three recordings from that lesson's worked example.

First make one small table out of the three recordings. Save this as `mkrows.py` in `~/m15lab/event-search`:

```python
#!/usr/bin/env python3
"""mkrows.py: turn the three recordings from Lesson 14.1 into one small table, kql/sysmon.csv.
Keeps Sysmon events only, drops the three busiest event IDs (7, 10, 12) and keeps 15 columns."""
import csv, json, os

SRC = os.path.expanduser('~/m14lab/process-tree')
COLS = ['UtcTime', 'Recording', 'EventID', 'Image', 'CommandLine', 'ParentImage', 'ProcessGuid',
        'ParentProcessGuid', 'User', 'TargetObject', 'Details', 'TargetFilename', 'QueryName',
        'DestinationIp', 'DestinationPort']
rows = []
for rec in ('reg', 'cmd', 'psh'):
    with open(os.path.join(SRC, 'evt-%s.json' % rec), encoding='utf-8') as f:
        for line in f:
            e = json.loads(line)
            if e.get('Channel') != 'Microsoft-Windows-Sysmon/Operational' or e['EventID'] in (7, 10, 12):
                continue
            e['Recording'] = rec
            e['UtcTime'] = e['UtcTime'].replace(' ', 'T') + 'Z'      # 2022-08-04 14:51:04.726 -> ISO 8601
            rows.append(['' if e.get(c) is None else str(e[c]) for c in COLS])
rows.sort(key=lambda r: (r[0], r[1]))
os.makedirs('kql', exist_ok=True)
with open('kql/sysmon.csv', 'w', encoding='utf-8', newline='') as f:
    csv.writer(f, lineterminator='\n').writerows(rows)
print('wrote kql/sysmon.csv: %d rows, %d columns' % (len(rows), len(COLS)))
```

How the code works. Each recording is a file with one JSON event per line. The script keeps only events from the Sysmon channel and skips three event IDs that make up most of the volume and none of these questions (7, image loaded; 10, process accessed; 12, registry key created or deleted). It adds a `Recording` column so that the three files can share one table, rewrites Sysmon's `UtcTime` into ISO 8601 form so that the cluster reads it as a time, and writes fifteen columns with Python's `csv` module, which puts quotation marks around any value that contains a comma. It writes no header line, because `.ingest inline` wants data lines only, and it writes into a subfolder, `kql`, because `q.py` loads every `.csv` file in the folder it runs in: a header-less `sysmon.csv` next to `signins.csv` would stop every `q.py` query in Try it with an SQL error. `os.makedirs('kql', exist_ok=True)` makes the subfolder, and does nothing if it's already there.

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/event-search
# Write kql/sysmon.csv, the rows to load into the cluster
python3 mkrows.py
```

```text
wrote kql/sysmon.csv: 805 rows, 15 columns
```

In the cluster's query box, create the table with the command below. Then load the file: type `.ingest inline into table Sysmon <|`, paste all 805 lines of `kql/sysmon.csv` under it, and run the whole block as one command, as you did for `Signins`:

```kusto
.create table Sysmon (UtcTime: datetime, Recording: string, EventID: int, Image: string, CommandLine: string, ParentImage: string, ProcessGuid: string, ParentProcessGuid: string, User: string, TargetObject: string, Details: string, TargetFilename: string, QueryName: string, DestinationIp: string, DestinationPort: int)
```

```kusto
Sysmon | count
```

The count came back as 805. Counting by event ID shows what the table holds:

```kusto
Sysmon | summarize n = count() by EventID | order by n desc
```

```text
EventID  n
13       553
9        87
18       47
11       40
1        21
26       16
5        15
22       9
3        6
23       6
17       3
24       1
2        1
```

More than two thirds of the rows are Event ID 13, a registry value being set, and only 21 are Event ID 1, a process starting. The interesting rows are a small share of the table, which is the normal condition of endpoint data. [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1) found the registry change that disables the Windows Event Log service. Here it is as a query:

```kusto
Sysmon
| where EventID == 13 and TargetObject endswith @"\Services\EventLog\Start"
| project UtcTime, Recording, Image, Details
```

```text
UtcTime                    Recording  Image                                        Details
8/4/2022, 2:51:04.726 PM   reg        C:\Users\IT01-Pedro\Downloads\payload.exe    DWORD (0x00000004)
8/4/2022, 3:21:16.119 PM   cmd        C:\Windows\system32\reg.exe                  DWORD (0x00000004)
8/4/2022, 3:37:04.864 PM   psh        C:\Windows\system32\services.exe             DWORD (0x00000004)
```

Three things are new. `endswith` matches the end of a string and ignores case, like most KQL string operators that don't end in `_cs`. The `@` before the quoted text makes it a verbatim string, in which a backslash is just a backslash; without it you would have to double every one. And `project` chooses the columns to keep, like the list after `SELECT`. The same change was made three ways, by three different programs: that is one technique, and a rule that names only `reg.exe` catches one recording out of three.

Which process made each change, and what started it? The registry event carries the `ProcessGuid` of the process that wrote the value, and that process's own Event ID 1 carries its start time and its parent. Joining the two answers the question:

```kusto
Sysmon
| where EventID == 13 and TargetObject endswith @"\Services\EventLog\Start"
| join kind=inner (
    Sysmon
    | where EventID == 1
    | project ProcessGuid, Recording, StartTime = UtcTime, ParentImage
  ) on ProcessGuid, Recording
| project Recording, Image, ParentImage, Seconds = round((UtcTime - StartTime) / 1s, 1)
```

```text
Recording  Image                                        ParentImage  Seconds
reg        C:\Users\IT01-Pedro\Downloads\payload.exe                 8.6
cmd        C:\Windows\system32\reg.exe                               8.1
```

`join` matches each row on the left with rows from the query in parentheses, on the columns named after `on`: here the correlation key is the pair `ProcessGuid` and `Recording`. Subtracting two times gives a timespan, and dividing a timespan by `1s` turns it into a number of seconds. Always write the `kind`: if you leave it out, KQL uses `innerunique`, which first removes duplicate keys from the left side and can quietly return fewer rows than you expect.

Read this result for what's missing as well as what's there. The filter found three registry changes and the join returned two. An inner join keeps only rows that match on both sides, and the third recording holds no process-start event for `services.exe`, which was running long before the recording began. In an investigation, a row with no match matters as much as one with a match. Try it has you bring it back. The `ParentImage` column was also empty in the cluster's output for these two rows, because both sides of the join have a column of that name and the left side's, empty on a registry event, is the one that kept the plain name. The left outer join in Try it Part 7 shows the same thing, and its answer shows how to get the right side's value.

### The same ideas in CrowdStrike's query language

CrowdStrike's products use a third pipeline language, CrowdStrike Query Language (CQL), which its documentation describes as the query syntax of Falcon LogScale. You will meet it in job postings for teams that run Falcon. Nothing below was run: CrowdStrike offers no free tenant to run it on, so this is a reading map built from the public LogScale documentation, and you should treat every line as "check the manual" until you have used it on a real system.

The shape is the one you know. A filter comes first, each `|` passes results to the next step, and functions do the work that KQL gives to operators. CrowdStrike's own introductory example reads:

```text
error=true
| groupBy(hostname, function=count(as=error_count))
| sort(error_count, order=desc)
| head(10)
```

| Idea | SQL | KQL | SPL | CQL (from the documentation, not run) |
| --- | --- | --- | --- | --- |
| Filter rows | `WHERE result = 'failure'` | `where result == "failure"` | `result=failure` | `result = failure` |
| Count per group | `COUNT(*) ... GROUP BY src_ip` | `summarize n = count() by src_ip` | `stats count AS n BY src_ip` | `groupBy(src_ip, function=count(as=n))` |
| Order the result | `ORDER BY n DESC` | `order by n desc` | `sort - n` | `sort(n, order=desc)` |
| First rows only | `LIMIT 10` | `take 10` | `head 10` | `head(10)` |
| Time windows | arithmetic on the time | `bin(['time'], 5m)` | `bin _time span=5m` | `bucket()` with a `function=` |
| Join two searches | `JOIN ... ON` | `join kind=... (...) on key` | `join` | `join()` |
| The event's time | a column you choose | a column you choose | `_time` | `@timestamp` |

What the table can't give you is the data model. A Falcon sensor's events have their own names and fields, which are not Sysmon's, and CrowdStrike's reference for them sits behind a customer login. In an interview, the honest claim is the one this lesson supports: you have run KQL on real telemetry, you can read SPL and CQL because they are the same pipeline ideas, and you would need a week with a team's own data to be fluent in either.

### Check your understanding

7. In the KQL and SPL tumbling-window queries, which operator or command creates the windows, and which applies the threshold?
8. Explain to a colleague why filtering for failures before summarizing matters more in a real SIEM than in this lesson's SQLite database.

## Common mistakes

**Counting without a window.** "5 failures" over a day and "5 failures in 5 minutes" are completely different rules. Always state the window.

**Grouping by the field the attacker controls.** A spray spreads attempts across users to stay under per-user thresholds; a distributed attack spreads them across addresses. Ask what the attacker would vary, and group by what they can't.

**Trusting tumbling windows for bursts.** A burst split across a boundary can miss every window. Use sliding windows, or hopping (overlapping) windows with a short hop, for short bursts.

**Correlating unnormalized data.** If user names, time zones or clocks differ between sources, joins silently return nothing. An empty result is not proof of no attack.

**Searching without a time range.** An unbounded search is slow and expensive in a real SIEM, and a default range can hide old events. Say what period you searched in your notes.

## Try it

Parts 1 to 6 take about 55 minutes; Part 7 takes about 90 more. Parts 1 to 5 run in your Linux terminal; Parts 6 and 7 run in a browser on a free Azure Data Explorer cluster and are required, because a query language you have only read is not one you can claim. Part 7 also needs the recordings in `~/m14lab/process-tree` from [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1). Work in `~/m15lab/event-search`, the folder from the worked examples. It needs `signins.csv`, `mfa.csv` and `q.py`. If the folder or any of those files is missing, run the first block of "Worked example: loading the data" again: it recreates all three. Parts 1 to 5 only read those files, except Part 4, which works on copies in a folder of its own.

**Part 1: Group by user instead of source**

Purpose: see a per-user threshold lose the spray.

Do: count failures per user over the whole morning, with a threshold of 5.

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/event-search
# Count failures per user and keep users with 5 or more
python3 q.py "SELECT user, COUNT(*) AS failures FROM signins WHERE result = 'failure' GROUP BY user HAVING failures >= 5"
```

Expected: a short table of the users with 5 or more failures. Which users appear? Which attack disappears, and why?

If it differs: `no such table: signins` means you aren't in the lab folder or `signins.csv` is missing; rerun the loading block. A traceback ending in `IndexError` means a CSV file in the folder is empty: `q.py` loads every CSV file it finds. One ending in `OperationalError: near "2022": syntax error` means a header-less `sysmon.csv` sits in the folder: move it into the `kql` subfolder (`mkdir -p kql && mv sysmon.csv kql/`).

**Part 2: Widen the tumbling window**

Purpose: test whether a bigger tumbling window fixes the boundary problem.

Do: run the tumbling query again with 600 seconds (10 minutes) in place of 300.

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/event-search
# The tumbling-window query with 10-minute windows (600 s)
python3 q.py "SELECT src_ip,
                     strftime('%H:%M', datetime((strftime('%s', time) / 600) * 600, 'unixepoch')) AS window,
                     COUNT(*) AS failures
              FROM signins WHERE result = 'failure'
              GROUP BY src_ip, window HAVING failures >= 5"
```

```text
src_ip         window  failures
198.51.100.40  09:00   8
198.51.100.9   09:10   6
203.0.113.77   08:20   6
```

Expected: one row for each source and 10-minute window that holds 5 or more failures. Does `198.51.100.9` now appear? Does that mean 10-minute tumbling windows fix the problem?

If it differs: if you get the same two rows as the 5-minute version, check that both `600`s are in your command.

**Part 3: A success after many failures**

Purpose: build a second correlation, failures followed by a success from the same address.

Do: write a query that finds successful sign-ins from an address that had 5 or more failures in the hour before the success. Start from the sliding-window query: the trigger is a success, and the count looks back an hour from it. If you're stuck, one answer is below; try your own first.

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/event-search
# Find successful sign-ins from an IP that had 5 or more failures in the hour before
python3 q.py "SELECT s.time, s.user, s.src_ip,
                     (SELECT COUNT(*) FROM signins f
                       WHERE f.src_ip = s.src_ip AND f.result = 'failure'
                         AND f.time < s.time
                         AND CAST(strftime('%s', f.time) AS INTEGER) >= CAST(strftime('%s', s.time) AS INTEGER) - 3600) AS failures_before
              FROM signins s WHERE s.result = 'success' AND failures_before >= 5"
```

SQLite lets `WHERE` use the name `failures_before` given with `AS` in the same `SELECT`; most other databases don't, and you'd wrap the query in an outer query instead.

Expected: the successes that followed 5 or more failures from the same address. Which sign-in does it find, and how does this detection compare with the MFA correlation?

If it differs: if every success appears, check the `>= 5` at the end; if the count looks too big, check that `CAST` is on both sides of the time comparison.

**Part 4: Change the order of events**

Purpose: test the MFA correlation against an identity provider that logs the sign-in before the registration, and test a fix.

Do: copy the data into its own folder, with Dana's registration logged at 08:33:10, 30 seconds after the attacker's sign-in instead of 42 seconds before it. The `sed` command swaps that one time stamp, so you don't edit the file by hand.

**Linux**

```bash
# Make a second lab folder and move into it
mkdir -p ~/m15lab/event-search-order && cd ~/m15lab/event-search-order
# Copy the sign-ins and q.py into it (. = here)
cp ~/m15lab/event-search/signins.csv ~/m15lab/event-search/q.py .
# Write a copy of mfa.csv with dana's registration moved to 08:33:10
sed 's/08:31:58/08:33:10/' ~/m15lab/event-search/mfa.csv > mfa.csv
# Show the changed file
cat mfa.csv
```

```text
time,user,action,device
2026-11-04T08:02:55Z,pwalsh,device_registered,iPhone (new)
2026-11-04T08:33:10Z,dana,device_registered,Android (unknown)
```

Now run the lesson's MFA query unchanged, then a version that counts an address as known only if the user signed in from it before the 30-minute window started. The only change is the last line of the second query.

**Linux**

```bash
# Work in the second lab folder
cd ~/m15lab/event-search-order
# Run the MFA join unchanged on the moved registration
python3 q.py "SELECT m.user, m.time AS registered, m.device, s.time AS signin, s.src_ip
              FROM mfa m JOIN signins s
                ON s.user = m.user AND s.result = 'success'
               AND s.time BETWEEN strftime('%Y-%m-%dT%H:%M:%SZ', m.time, '-30 minutes')
                                AND strftime('%Y-%m-%dT%H:%M:%SZ', m.time, '+30 minutes')
              WHERE s.src_ip NOT IN (SELECT src_ip FROM signins p
                                     WHERE p.user = m.user AND p.result = 'success' AND p.time < m.time)"
# Print a blank line
echo
# Run it with "never used before" meaning before the window opened (registration minus 30 minutes)
python3 q.py "SELECT m.user, m.time AS registered, m.device, s.time AS signin, s.src_ip
              FROM mfa m JOIN signins s
                ON s.user = m.user AND s.result = 'success'
               AND s.time BETWEEN strftime('%Y-%m-%dT%H:%M:%SZ', m.time, '-30 minutes')
                                AND strftime('%Y-%m-%dT%H:%M:%SZ', m.time, '+30 minutes')
              WHERE s.src_ip NOT IN (SELECT src_ip FROM signins p
                                     WHERE p.user = m.user AND p.result = 'success' AND p.time < strftime('%Y-%m-%dT%H:%M:%SZ', m.time, '-30 minutes'))"
```

```text
user  registered  device  signin  src_ip

user    registered            device             signin                src_ip
pwalsh  2026-11-04T08:02:55Z  iPhone (new)       2026-11-04T08:01:40Z  10.20.30.12
dana    2026-11-04T08:33:10Z  Android (unknown)  2026-11-04T08:32:40Z  203.0.113.77
```

Expected: `cat mfa.csv` shows Dana's registration at 08:33:10. How many rows does each query return, and which users appear in the second? Which version would you ship, and what would it still need?

If it differs: if the first query still shows Dana, run `cat mfa.csv` again: `sed` changes the line only if the time matched exactly. If `cp` says a file doesn't exist, recreate `~/m15lab/event-search` first, as described at the top of this section.

**Part 5: Decide what to ship**

Purpose: practice the detection engineer's decision: which rules go live, and what you tell the SOC lead.

Do: first run a spray rule that counts distinct users failing from one source in each clock hour, which is a tumbling one-hour window.

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/event-search
# Per IP and hour: distinct users and failures, keeping rows with 5 or more users (password spraying)
python3 q.py "SELECT src_ip, strftime('%H', time) AS hour, COUNT(DISTINCT user) AS users, COUNT(*) AS failures
              FROM signins WHERE result = 'failure'
              GROUP BY src_ip, hour HAVING users >= 5"
```

```text
src_ip         hour  users  failures
198.51.100.40  09    8      8
```

Then decide. Your SOC lead can take two new alert rules this week. The candidates are:

- A: 5 or more failures from one source in a sliding 5 minutes (the windows example).
- B: 5 or more failures for one user over a morning (Part 1).
- C: 5 or more distinct users failing from one source in a clock hour (this part).
- D: the MFA correlation, with Part 4's fix.

Choose two. Write a note of three or four sentences to the SOC lead: what each rule caught in this morning's data, what each would miss, and what you'll measure in the first two weeks before you call the thresholds right. [Baselines, anomalies and measurement](15-02_baselines.md) (Lesson 15.2) and *Measuring a detection: precision and recall* cover how to measure.

Expected: the query prints one row per source and hour with 5 or more distinct users. Your note names two rules and gives a reason for each from this lesson's outputs.

If it differs: if the query prints nothing, check `HAVING users >= 5` and that you're in `~/m15lab/event-search`, not the Part 4 folder.

**Part 6: Run the KQL on your own free cluster**

Purpose: run this lesson's KQL on a real query engine, check it against the SQL, and keep the queries as a work sample.

Do: this part needs a browser and a Microsoft account. It asks for no payment method.

1. Open `https://dataexplorer.azure.com` and sign in. Click **My cluster**. If you have no cluster, create the free one, then create a database in it (any name; `Lab` is fine).
2. Click **Query** on the left and select your database under your cluster.
3. Run the `.create table` command from "Worked example: the same searches in KQL and SPL".
4. Run `.ingest inline into table Signins <|` followed by all 27 data lines of `signins.csv`, as one command. In your Linux terminal, `tail -n +2 ~/m15lab/event-search/signins.csv` prints exactly those lines for you to copy.
5. Run `Signins | count`.
6. Run the two KQL queries from the worked example: failures by source address, then the tumbling windows.
7. Save the three queries and their results in a text file named `kql-signins.txt`, with the date you ran them.

**Linux**

```bash
# Count the sign-in rows, skipping the header line
tail -n +2 ~/m15lab/event-search/signins.csv | wc -l
```

```text
27
```

Expected: the count is 27. The first query returns three rows: `198.51.100.40` with 8 failures and 8 users, and `203.0.113.77` and `198.51.100.9` with 6 failures and 1 user each. The second returns two rows: `203.0.113.77` in the 8:20 window with 6, and `198.51.100.40` in the 9:00 window with 8. Which source does the second query miss, and where did you see that before?

If it differs: a count that is a multiple of 27, such as 54, means the ingest ran more than once, and every number after it will be multiplied the same way. Make a second table under a new name (change `Signins` in every command) and load it once. A count under 27 means some lines weren't pasted. An error on any step is worth keeping: copy the exact text into `kql-signins.txt` and read which line and position it names before changing anything. If you can't make a cluster at all, write that down with the reason and compare the worked example's results with your SQL output instead; the part still counts once you have explained the match row by row.

**Part 7: Ten graded questions on Sysmon data**

Purpose: write KQL from a blank query box against real endpoint telemetry, and score yourself against results from a real cluster.

Do: build `sysmon.csv` with `mkrows.py` and load it into a `Sysmon` table on your cluster, as "Worked example: KQL on Sysmon process telemetry" did. For the load, run `.ingest inline into table Sysmon <|` followed by every line of `sysmon.csv` as one command (`cat ~/m15lab/event-search/kql/sysmon.csv` prints them; it is 805 lines, so select from the first to the last before you copy). Check that `Sysmon | count` returns 805 before you go on. Then answer each question with one query. The questions say what to find, not how; the operators you need are all in this lesson, and each question names any that is new. Don't open the answers until you have a result for all ten.

1. How many processes started (Event ID 1) in each recording?
2. A program run from a `Downloads` folder is worth a look. Which process starts have `Downloads` in the `Image` path (the `has` operator matches a whole word inside a string), and what was each one's parent?
3. Which processes did `payload.exe` start? Show the recording, the image and the command line.
4. Which programs made network connections (Event ID 3), to which address and port, and how many times?
5. For each event ID, give the count and the first and last `UtcTime` (`min()` and `max()` are aggregation functions, like `count()`). If you name a result column `first` or `last`, write the name in brackets and quotes, as `['first']`, the way this lesson writes `['time']`. What does the result tell you about the times of two event IDs?
6. In which recordings did `payload.exe` itself create a file or a file stream (Event IDs 11 and 23; `in (11, 23)` tests a list), and how many times in each?
7. Which user accounts set registry values (Event ID 13), most active first?
8. Repeat the worked example's join with `kind=leftouter` and show the recording, the image and the process's start time. How many rows now, and which row has no start time?
9. Leave out everything before August 4, 2022 (`datetime(2022-08-04)` writes a date), then give each recording's row count and its first and last time. How long does each recording last?
10. Which DNS names were looked up (Event ID 22), by which program, how many times?

Score one point for each query that runs and returns the rows in the answer. Save all ten queries with their results and your score in `kql-sysmon.txt`, with the date. Then write three sentences: which question took you longest and why, and which result would change what you'd do next in an investigation.

Expected: ten results that match the answer's, and a score. Eight or more on the first attempt is a strong result. Whatever you scored, a query you got wrong and then fixed is worth more in your notes than one you got right by luck, so keep the wrong version too.

If it differs: `Failed to resolve table or column expression named 'Sysmon'` means the table hasn't been created in the database you have selected; it usually means you ran a query before the load. A count of 1,610 means the ingest ran twice: make a new table under another name and load it once. An error at a column name you chose usually means the name is a reserved word; put it in `['...']`. If a string filter returns nothing, check for a missing `@` before a quoted path, which turns `\S` and `\p` into escape sequences.

**Part 8: Microsoft Learn's first-KQL-query module (optional, online)**

Purpose: Part 6 ran this lesson's KQL on your own free cluster. Microsoft's free training module "Write your first query with Kusto Query Language" practices the core operators, `take`, `project`, `where` and `sort`, on Microsoft's public sample data, and ends with a challenge.

**Before you do it:** Microsoft Learn's training is free to read. The module's exercises sign in to the Azure Data Explorer web UI and add Microsoft's public `help` cluster. The module lists "An Azure subscription; you can create a free Azure account" as a prerequisite and its first exercise says you need an Azure account; the sign-in you used for your free cluster in Part 6 is a Microsoft account with no subscription. If the web UI asks you to create a subscription or enter a card to continue, stop: this part is optional, and Part 6 already practiced the same operators.

Do:

1. Open `https://learn.microsoft.com/training/modules/write-first-query-kusto-query-language` and read units 1 and 2.
2. Unit 3: at `https://dataexplorer.azure.com/` choose **Query**, then **Add**, **Connection**, type `help` as the connection URI and add it. Expand **help**, then the **Samples** database, and find the `StormEvents` table.
3. Units 4 to 7: run each query the unit gives, starting with `StormEvents | take 5`.
4. Unit 8, the Challenge: write your own query before you read unit 9's solution, then compare.
5. Write the `where` line you'd use to keep only Northstar's failed sign-ins in this lesson's `Signins` table, and compare it with the one you wrote for the storm data.

Expected: each query returns rows from `StormEvents`; `take 5` returns five arbitrary rows, as unit 4 says, so yours may differ from the screenshot.

If it differs: if **help** doesn't appear after you add it, check that you typed `help` alone, not a full address. If sign-in fails, Part 6's notes on the free cluster apply here too.

## Summary

- Most detection questions are filters, aggregations or correlations. Grouping by different fields reveals different attacks.
- Event correlation links events on a correlation key, such as a user or address, usually within a time limit, so that together they show what none shows alone.
- Correlation depends on normalized fields and correct event time.
- A time window is the span over which events are counted. Tumbling windows are fixed and can split bursts; sliding windows move with each event.
- A threshold is only meaningful with its window and grouping, and attackers deliberately stay under it.
- KQL and SPL express the same ideas as pipelines. Both can be practiced for free, on an ADX free cluster and on Splunk Free. The KQL here was run on a free cluster and matched the SQL row for row; CrowdStrike's CQL is a third pipeline language with the same shape.

### Key terms

- **Event correlation:** Linking events from the same or different sources because they share something meaningful, usually within a time limit, so that together they show activity none shows alone.
- **Correlation key:** The field whose value must match for events to be linked, such as a user name, host name, IP address or session ID.
- **Time window:** The span of time over which events are grouped and counted for a detection.
- **Tumbling window:** A series of fixed, back-to-back time windows that don't overlap, so every event falls into exactly one.
- **Sliding window:** A time window that moves with time, so at any moment it covers the most recent span.
- **Threshold:** The value a count or measure must reach before a detection fires.
- **Kusto Query Language (KQL):** The read-only query language of Azure Data Explorer, Microsoft Sentinel and Defender advanced hunting, written as a table followed by a pipeline of operators.
- **Search Processing Language (SPL):** Splunk's query language, written as a search followed by a pipeline of commands.

## Check your answers

1. **The `users` column.** The spray from `198.51.100.40` touched 8 different users once each; each brute-force source hit 1 user many times. A spray guesses one password across many accounts; brute force guesses many passwords for one account.
2. **The user.** If one source logged `dana` and the other `DANA` or `dana@lab.test`, or their clocks disagreed so the sign-in appeared outside the 30-minute window, the join would return nothing, and the attack would look like two unrelated routine events.
3. **Because a sign-in from a familiar address after a registration is normal** (`pwalsh`'s new phone). Excluding known addresses keeps the question to "a new device followed by access from somewhere new", which is what FireEye's alert was really about.
4. **Any burst spread across boundaries so that no single window reaches 5.** For example: 4 failures between 09:03 and 09:04:59, 4 between 09:05:00 and 09:06, and 1 at 09:12. The 09:00, 09:05 and 09:10 windows hold 4, 4 and 1, so nothing fires, although 8 failures happened within three minutes.
5. **Because the same count means different things.** Five failures in a minute from one address is an attack; five failures by one user across a week is normal typing. The window sets the time scale and the grouping sets what's being counted.
6. **Grouping by source address with a window long enough to see the pattern** (for example, distinct users per source over an hour) catches it: 30 users an hour from one address. Grouping by user misses it (one attempt each), and a 5-minute window per source sees only 2 or 3 attempts, under most thresholds.
7. **`bin` creates the windows** (`bin(['time'], 5m)` in KQL, `bin _time span=5m` in SPL), and **`where failures >= 5` applies the threshold** in both.
8. **Because a SIEM may hold billions of events.** Filtering first means the expensive grouping step works on a small fraction of them, which makes searches faster and, in priced services, cheaper.

**Try it answers.**

1. The real run printed `dana 7` and `jlee 7`. Each had 6 brute-force failures plus 1 from the spray. **The spray disappears:** grouped by user, each of the eight users saw only one failure from `198.51.100.40`, far under the threshold.
2. The real run printed three rows, including `198.51.100.9  09:10  6`: with 10-minute windows, all six failures fall in 09:10 to 09:20. **It doesn't fix the problem**, it moves the boundaries: a burst at 09:18 to 09:22 would now be split instead. Only sliding windows remove the boundary problem; hopping (overlapping) windows shrink it.
3. The real run printed one row: `2026-11-04T08:32:40Z  dana  203.0.113.77  6`. It finds the same attack as the MFA correlation from a different angle: failures then success from one address. Each would catch attacks the other misses: this one needs the attacker to guess the password from the same address, while the MFA one needs a device registration. Mission 15 builds this detection properly.
4. **The original query loses Dana; the fixed one finds her, and Pat too.** Reading the data: in the first query, the attacker's 08:32:40 success now comes before the registration, so `203.0.113.77` counts as an address Dana had already used, and no rows come back. The second finds Dana's sign-in from `203.0.113.77`, but also Pat's 08:01:40 sign-in from her own workstation, because this file holds nothing for Pat before 07:32:55: her address looks new only because the data starts that morning. Ship the second idea, not this exact query: build the known-address list from a longer history, such as the last 30 days, ending before the window. The real run printed exactly that: the first query a header with no rows, the second the Pat and `dana` rows.
5. **Any two rules, with reasons from the outputs; a strong pair is A and C.** A caught both brute-force attempts, the one against Dana at 08:23:15, nine minutes before the attacker got in. C catches the spray (the real run printed one row: `198.51.100.40`, hour `09`, 8 users, 8 failures). A caught the spray too, but only because it was fast; a slow spray like the one in Question 6 passes A and trips C. B adds little to A and loses the spray. D catches the account takeover itself, but only after Part 4's fix and a real history of known addresses, so it's the next gap to close. A good note also says what you'll measure: how many alerts each rule raises over two weeks of real logs, and how many of them were real attacks.
6. **The count is 27 and both queries match the SQL.** The real run on a free cluster (November 14, 2026) returned 27 for `Signins | count`; three rows for failures by source (`198.51.100.40` 8 and 8, `203.0.113.77` 6 and 1, `198.51.100.9` 6 and 1); and two rows for the tumbling windows (`203.0.113.77` at 8:20 with 6, `198.51.100.40` at 9:00 with 8). The tumbling query misses `198.51.100.9`, exactly as the SQL tumbling query did: three of its six failures fell in the 9:10 window and three in the 9:15 window. A different query language doesn't fix a windowing problem. `kql-signins.txt` is the kind of file that goes in your portfolio repository under this module.
7. **These are the course's queries and results from a free cluster on November 14, 2026.** Your queries may be written differently; what counts is the rows. The web UI prints times like `8/4/2022, 2:50:47.421 PM`, in UTC.
    1. `Sysmon | where EventID == 1 | summarize n = count() by Recording` returned `reg 5`, `cmd 8`, `psh 8`.
    2. `Sysmon | where EventID == 1 and Image has "Downloads" | project UtcTime, Recording, Image, ParentImage` returned three rows, one per recording: `C:\Users\IT01-Pedro\Downloads\payload.exe`, started by `C:\Windows\explorer.exe` each time (2:50:56 PM, 3:20:23 PM, 3:36:35 PM). A program in Downloads whose parent is Explorer was double-clicked by the signed-in user.
    3. `Sysmon | where EventID == 1 and ParentImage endswith @"\payload.exe" | project Recording, Image, CommandLine` returned one row: `cmd`, `C:\Windows\System32\cmd.exe`. In the other two recordings `payload.exe` started nothing, yet the registry still changed. A detection built on child processes sees one recording in three.
    4. `Sysmon | where EventID == 3 | summarize n = count() by Image, DestinationIp, DestinationPort` returned one row: `payload.exe`, `192.168.56.40`, port 8443, 6 times. That is the program's control channel, a private lab address.
    5. `Sysmon | summarize n = count(), ['first'] = min(UtcTime), ['last'] = max(UtcTime) by EventID | order by EventID asc` returned 13 rows. Eleven event IDs run from about 2:50 PM to 3:37 PM on August 4, 2022. Event IDs 3 and 22 are dated August 3, 6:27 to 6:28 AM, more than a day earlier. The recordings don't say why those two event types carry a different date from the rest, and it doesn't matter for the lesson: a timeline sorted on `UtcTime` puts the network connections a day before the program that made them started. Check each source's time range before you trust an order of events ([The collection pipeline](../14_Logging_SIEM_and_security_operations/14-02_log-pipeline.md) (Lesson 14.2)).
    6. `Sysmon | where EventID in (11, 23) and Image endswith @"\payload.exe" | summarize n = count() by Recording` returned `reg 1`, `cmd 1`, `psh 5`. The extra four in `psh` are PowerShell's own policy test files, written by `payload.exe` itself, which suggests it ran PowerShell inside its own process without ever starting `powershell.exe`.
    7. `Sysmon | where EventID == 13 | summarize n = count() by User | order by n desc` returned `NT AUTHORITY\SYSTEM 240`, `PEDRO01\IT01-Pedro 175`, `NT AUTHORITY\LOCAL SERVICE 106`, `PEDRO01\pedro 29`, `NT AUTHORITY\NETWORK SERVICE 3`. Two human accounts appear: the signed-in user and `pedro`, the account `payload.exe` ran as when it changed the Event Log setting.
    8. The worked example's join with `kind=leftouter`, ending `| project Recording, Image, ParentImage, StartTime`, returned three rows. The `psh` row, `C:\Windows\system32\services.exe`, has no start time, because the recording holds no process-start event for it; the other two started at 2:50:56.154 PM and 3:21:07.983 PM. A left outer join keeps every left row and leaves the right side's columns empty where nothing matched. `ParentImage` was empty in all three rows for the reason the worked example gave: the name belongs to the left side's column. KQL renames a right-side column that clashes by adding a `1`, so `ParentImage1` is the one to project. Run with `ParentImage1` in place of `ParentImage`, the same query showed the parents: `C:\Windows\explorer.exe` for `payload.exe`, `C:\Windows\System32\cmd.exe` for `reg.exe`, and nothing for `services.exe`.
    9. `Sysmon | where UtcTime >= datetime(2022-08-04) | summarize n = count(), earliest = min(UtcTime), latest = max(UtcTime) by Recording | order by ['earliest'] asc` returned `reg 223` (2:50:43.941 PM to 2:51:12.945 PM), `cmd 275` (3:20:05.599 PM to 3:21:26.520 PM) and `psh 292` (3:36:14.587 PM to 3:37:13.686 PM). The recordings last about 29, 81 and 59 seconds. The three counts add up to 790: the 15 rows left out are the network and DNS events from question 5.
    10. `Sysmon | where EventID == 22 | summarize n = count() by QueryName, Image` returned one row: `checkappexec.microsoft.com`, `C:\Windows\System32\smartscreen.exe`, 9. That is Windows SmartScreen checking the downloaded program's reputation, an ordinary lookup. The payload itself made no DNS query, because it connected to an address, not a name: a hunt that starts from DNS logs alone would never have found it.

**Part 8.** Learn checks nothing; unit 9 shows its solution. The two `where` lines have the same shape: a column, a comparison and a value, such as `| where result == "failure"` for the lesson's sign-ins and `| where State == "TEXAS"` for the storm data. `take` returns arbitrary rows, so never use it to decide what a table contains; `sort` plus `take` (or `top`) is how you get the newest or largest.

## Sources and further reading

Sources and facts checked as of November 14, 2026.

- Kevin Mandia, [Prepared statement before the House Committee on Oversight and Reform and Committee on Homeland Security](https://oversightdemocrats.house.gov/sites/evo-subsites/democrats-oversight.house.gov/files/Mandia%20Testimony.pdf) (February 26, 2021): "a peculiar alert" about a second registered phone, common during new phone releases; the employee hadn't registered it.
- Microsoft Learn, [Create a free Azure Data Explorer cluster](https://learn.microsoft.com/azure/data-explorer/start-for-free-web-ui) and [What is a free Azure Data Explorer cluster?](https://learn.microsoft.com/azure/data-explorer/start-for-free) (updated July 23, 2026 and February 4, 2026, checked November 19, 2026): Microsoft account or Entra identity, no Azure subscription or credit card, My Cluster then Create cluster, Ingest data under Actions; one free cluster for a period of one year, which Microsoft may renew, change or discontinue; about 100 GB of uncompressed storage.
- Splunk, [About Splunk Free](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.2/configure-splunk-licenses/about-splunk-free): 500 MB a day, doesn't expire, standalone single instance, removed features, search disabled after 3 license warnings in a rolling 30 days.
- Microsoft Learn, [Kusto Query Language overview](https://learn.microsoft.com/kusto/query/): "A Kusto query is a read-only request to process data and return results"; products that use KQL, including Azure Data Explorer, Microsoft Sentinel and Defender advanced hunting.
- Splunk, [streamstats](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.2/search-commands/streamstats) in the SPL Search Reference: `time_window`, and the requirement that events be sorted by time.
- Microsoft Threat Intelligence, [Midnight Blizzard: Guidance for responders on nation-state attack](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/) (January 25, 2024): a password spray "using a low number of attempts to evade detection" that compromised "a legacy, non-production test tenant account" without MFA.
- Microsoft Security Response Center, [Microsoft Actions Following Attack by Nation State Actor Midnight Blizzard](https://www.microsoft.com/en-us/msrc/blog/2024/01/microsoft-actions-following-attack-by-nation-state-actor-midnight-blizzard) (January 19, 2024): "Beginning in late November 2023", a password spray against "a legacy non-production test tenant account".
- SQLite, [Datatypes In SQLite](https://sqlite.org/datatype3.html): a column with no declared type has BLOB affinity, function results have no affinity, numbers sort below text, and when values are converted before a comparison (sections 3 and 4).
- SQLite, [Date And Time Functions](https://sqlite.org/lang_datefunc.html): accepted time formats including the `Z` suffix, modifiers such as `-30 minutes` and `unixepoch`, and the `unixepoch()` function, added in [SQLite 3.38.0](https://sqlite.org/releaselog/3_38_0.html) (February 22, 2022). Python 3.12 on Ubuntu 24.04 reports SQLite 3.45.1 (`python3 -c "import sqlite3; print(sqlite3.sqlite_version)"`, run November 19, 2026).
- Microsoft Learn, [Azure Stream Analytics windowing functions overview](https://learn.microsoft.com/azure/stream-analytics/stream-analytics-window-functions): tumbling, hopping and sliding windows.
- Microsoft Learn, [join operator](https://learn.microsoft.com/en-us/kusto/query/join-operator) (fetched November 14, 2026): the default kind is `innerunique`, "Inner join with left side deduplication"; `inner` and `leftouter`; several conditions after `on`, separated by commas. [leftouter join](https://learn.microsoft.com/kusto/query/join-leftouter) (checked November 19, 2026): its example's output names the right side's clashing `Key` column `Key1`.
- CrowdStrike, [CrowdStrike Query Language (CQL)](https://library.humio.com/crowdstrike-query-language/cql.html) and [CrowdStrike Query Language Defined](https://library.humio.com/training/queries-filter-transform-aggregate.html) in the Falcon LogScale documentation (fetched November 14, 2026): the pipeline, the `groupBy`, `sort` and `head` example, `bucket()`, `join()` and `@timestamp`.
- OTRF, [Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT license): the recordings behind the `Sysmon` table, described in [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1).
- Microsoft Learn, [.ingest inline command (push)](https://learn.microsoft.com/azure/kusto/management/data-ingestion/ingest-inline) (fetched November 14, 2026): inline ingestion is "intended for exploration and prototyping" and needs at least Table Ingestor permissions. The `.create table` command, the inline ingest of the 27 rows, `Signins | count` and both KQL queries were run in the Azure Data Explorer web UI on a free cluster on November 14, 2026 (result pane time 2026-11-15 02:57 to 02:59 UTC); the SPL queries were not run.
- Microsoft Learn, [dcount() (aggregation function)](https://learn.microsoft.com/kusto/query/dcount-aggregation-function), [The timespan data type](https://learn.microsoft.com/kusto/query/scalar-data-types/timespan), [Entity names](https://learn.microsoft.com/kusto/query/schema-entities/entity-names) and [sliding_window_counts plugin](https://learn.microsoft.com/kusto/query/sliding-window-counts-plugin): dcount is an estimate; `time` and `timespan` are equivalent types; quoting names that clash with keywords; sliding-window counts in Azure Data Explorer.
- Microsoft Learn, [Write your first query with Kusto Query Language](https://learn.microsoft.com/training/modules/write-first-query-kusto-query-language) (11 units, 39 minutes, module updated October 28, 2026; prerequisite "An Azure subscription"; unit 3 adds the `help` cluster in the Azure Data Explorer web UI and opens Samples, StormEvents; unit 4 runs `StormEvents | take 5`), read December 14, 2026. The course has not checked whether the `help` cluster opens with a Microsoft account that has no subscription. Used by Try it Part 8 (optional).

---

[Module 15 overview](00_Module_overview.md)

Next: [Baselines, anomalies and measurement](15-02_baselines.md) (Lesson 15.2)

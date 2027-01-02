# Lesson 15.2: Baselines, anomalies and measurement

Module 15: Detection engineering · about 95 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

[What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1) opened with a U.S. federal agency catching a nation-state intruder in its Microsoft 365 mail in June 2023. Look again at what the agency actually saw. It didn't match a known piece of malware or a known bad address; the attacker used forged authentication tokens and Microsoft's own services. The agency's audit logs showed `MailItemsAccessed` events (records of mail being read) with an application ID that, in CISA's words, "did not normally access mailbox items in their environment." CISA credits two things: enhanced logging of those events, and "an established baseline of normal Outlook activity", such as which application IDs were expected. That's baseline detection: the agency knew what normal looked like and noticed something that didn't fit it.

Signature rules catch what you already know is bad. Baseline rules can catch what you didn't know to look for, which is why attackers who "live off the land" with valid accounts and built-in tools are so often found this way. But baselines are also the fastest way to drown a SOC in noise, because new and unusual things happen every day for innocent reasons. This lesson covers both sides: how to build a baseline and flag departures from it, and the handful of statistics that tell you whether a departure is big enough to matter.

## Before you start

This lesson builds on these:

- Signature-based and anomaly-based detection, and false positives, from [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6).
- Event sources and retention, from [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1).
- Windows, thresholds and grouping, from [Searching and correlating events](15-01_event-search.md) (Lesson 15.1).
- Insider data theft, from [Insiders and third parties](../12_Threats_attacks_and_threat_modeling/12-04_insider-threats.md) (Lesson 12.4).

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Build a behavioral baseline from past events and flag what's new or unusual against it.
- Explain why "new" and "unusual" are different questions, and why both produce false positives.
- Calculate and interpret mean, median, standard deviation, percentiles, z-scores and the median absolute deviation.
- Choose a robust statistic when the baseline contains outliers, and account for seasonality.

## Baselines and anomalies

### The problem

To say "this is unusual", you first need to know what's usual, for this user, this host, this time of day. A rule that says "alert when anyone downloads more than 500 MB" is wrong for both the analyst who downloads 2 GB of datasets every morning and the receptionist who never downloads anything. Normal is different for every entity, and it changes over time.

### Baselines and anomalies

A **behavioral baseline** is a description of an entity's normal activity built from its own past events, such as which applications a user signs in with, which hosts an account touches, or how much data a host uploads each day. It's built over a learning period and compared with new activity. Products differ in how long they learn: Microsoft Defender for Cloud Apps, for example, has an initial learning period of seven days for its anomaly detection policies, during which not all anomaly alerts are raised. (Since June 2025 Microsoft has been moving these policies to a model that adapts its detection logic by itself, and has switched off several of the old ones.) This lesson's examples use four weeks of history. Commercial products that build baselines like this for users and machines are often sold as user and entity behavior analytics (UEBA). This is a different idea from the security configuration baseline in [Baselines, updates and server roles](../07_Windows/07-07_windows-baselines.md) (Lesson 7.7), which describes how a machine should be set up; a behavioral baseline describes what it actually does.

An **anomaly** is an observation that departs significantly from its baseline. Two kinds come up constantly:

- **New:** something never seen before for this entity, such as a first-time application, country, host or process. The Microsoft 365 case was this kind. It needs only a list of what has been seen, not statistics.
- **Unusual amount:** a count or volume far outside the entity's normal range, such as ten times the usual uploads. This needs the statistics in the next section.

An anomaly isn't an attack. New staff have no history, so everything they do is new. A new application rolled out on Monday is new for everyone. A month-end report makes the finance team's volumes unusual every month. Anomaly rules usually earn their keep in combination: a new application *and* an unusual volume, or an anomaly on a high-value account. [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6) described anomaly-based detection's strength and its weakness; this is the weakness in practice.

### Worked example: first seen

Northstar's mail logs give, for the last 28 days, every user and application pair that read mail and on how many days. Today's events are compared against it. Both files are made up for this lesson, and they're a case of their own, not part of the break-in that Module 16 investigates.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m15lab/baselines && cd ~/m15lab/baselines
# Write mail-baseline.csv: which mail apps each user used over the last month, and on how many days (sample data)
cat > mail-baseline.csv <<'EOF'
user,app,days_seen
dana,Outlook desktop,27
dana,Outlook mobile,22
jdoe,Outlook desktop,28
jdoe,Backup connector,28
jlee,Outlook desktop,26
jlee,Outlook web,9
pwalsh,Outlook desktop,25
pwalsh,Outlook mobile,18
EOF
# Write mail-today.csv: today's mailbox access by user and app (sample data)
cat > mail-today.csv <<'EOF'
time,user,app,items_read
2026-11-05T08:10:00Z,dana,Outlook desktop,41
2026-11-05T08:12:00Z,jdoe,Backup connector,1840
2026-11-05T08:15:00Z,pwalsh,Outlook mobile,12
2026-11-05T08:40:00Z,jlee,Outlook web,7
2026-11-05T09:05:00Z,dana,Research Export Helper,2310
2026-11-05T09:20:00Z,mpatel,Outlook desktop,30
EOF
# Run the Python below (python3 - reads the program from the here-document): flag each user and app pair not in the baseline
python3 - <<'EOF'
import csv
seen = {(r['user'], r['app']) for r in csv.DictReader(open('mail-baseline.csv'))}
users = {u for u, _ in seen}
for r in csv.DictReader(open('mail-today.csv')):
    if (r['user'], r['app']) not in seen:
        why = 'new app for this user' if r['user'] in users else 'user has no baseline'
        print('%s  %-7s %-24s %5s items  NEW: %s' % (r['time'], r['user'], r['app'], r['items_read'], why))
EOF
```

```text
2026-11-05T09:05:00Z  dana    Research Export Helper    2310 items  NEW: new app for this user
2026-11-05T09:20:00Z  mpatel  Outlook desktop             30 items  NEW: user has no baseline
```

How the script works: the first line inside it is a set comprehension. `{(r['user'], r['app']) for r in ...}` builds a set of (user, app) tuples, one per baseline row, the same set a loop calling `add` would build. The next line, `{u for u, _ in seen}`, unpacks each tuple into `u` and `_` (a conventional name for a value you don't need) and keeps only the user names. Each of today's events is then checked against the set. In the `print`, `%-7s` means text left-aligned in 7 characters and `%5s` text right-aligned in 5, which lines up the columns. The `days_seen` column isn't used by this simple rule; a refinement could, for example, treat a pair seen on only one or two days as still new.

Two anomalies out of six events, and they need very different handling:

- **Dana (`dana`) and "Research Export Helper"** reading 2,310 items is the pattern from the Microsoft 365 case, an application that doesn't normally read her mail, and here it's also reading a lot of it. It deserves triage now: who registered the app, and who consented to it?
- **Maya Patel (`mpatel`)** is new because she has no baseline at all. She joined last week. Flagging every action by every new hire is the classic baseline false positive. A better rule treats "no baseline yet" separately, for example by comparing new staff with their team's baseline until they have their own.

Notice also what isn't flagged: Joe Doe's (`jdoe`) backup connector reading 1,840 items. It's high, but it reads mail every day; that's what backups do. A pure volume rule would have flagged it, and an analyst would have learned to ignore it.

### Check your understanding

1. A classmate thinks a behavioral baseline is the same thing as the security baseline from [Baselines, updates and server roles](../07_Windows/07-07_windows-baselines.md) (Lesson 7.7). Explain the difference.
2. Why would a rule that flags every first-seen user and application pair be noisy in practice, and what two refinements does the worked example suggest?
3. Why did the first-seen rule not flag Joe's 1,840 items, and what kind of rule would have?

## Statistics and measurement

### The problem

"Unusual amount" needs a number. Is 210 MB of uploads from a workstation unusual? It depends on what that workstation normally uploads and how much that varies. A handful of statistics answer those questions, and choosing the wrong one gives you a detection that's either blind or deafening.

### Summary statistics

For a list of values, such as one host's daily upload in MB over 28 days:

- The **mean** is the sum of the values divided by how many there are: the ordinary average. One huge value drags it a long way.
- The **median** is the middle value when the values are sorted (or the average of the two middle values). One huge value barely moves it.
- The **standard deviation** is a measure of how far values typically sit from the mean; small means the values cluster tightly, large means they vary widely. Like the mean, it's dragged by outliers. There are two versions: the population standard deviation divides by the number of values, and the sample standard deviation divides by one less. This lesson's tool uses the sample version (Python's `statistics.stdev`), the usual choice when the values are a sample of an entity's behavior; for 28 values the two differ by about 2%.
- A **percentile** is the value below which a given percentage of the values fall; the 95th percentile (p95) is exceeded by only about 5% of values. Percentiles are a simple way to set a threshold: "alert above this host's p95" fires roughly one day in twenty by design.

Two scores turn "how far from normal?" into a single number:

- A **z-score** is how many standard deviations a value lies from the mean: (value minus mean) divided by standard deviation. A common rule of thumb treats a z-score beyond 3 as unusual.
- The **median absolute deviation (MAD)** is the median of how far each value lies from the median. Dividing (value minus median) by 1.4826 times the MAD gives a *robust* score, read like a z-score, that outliers in the baseline barely affect. (The constant 1.4826 makes the MAD comparable to a standard deviation for normally distributed data, so 1.4826 times the MAD plays the part the standard deviation plays in a z-score. That's why a robust score of 3 means roughly what a z-score of 3 means.) This is the same number as the modified z-score in the NIST/SEMATECH e-Handbook, written there as 0.6745 times (value minus median) divided by the MAD; 0.6745 is 1 divided by 1.4826. The authors the handbook cites, Iglewicz and Hoaglin, recommend labeling values beyond 3.5 as potential outliers. This lesson's tool uses 3 for both scores to keep one rule of thumb, so its robust score flags a little more readily.

Real activity also has **seasonality**: regular, repeating patterns in activity tied to time, such as weekdays versus weekends, office hours, or month-end. A baseline that mixes weekdays and weekends is wrong for both.

### Worked example: whose uploads are unusual?

Northstar exported 28 days of daily upload volume (MB) from three machines: `ws07`, Jordan Lee's (`jlee`) workstation; `ws12`, Pat Walsh's (`pwalsh`); and `lab-bench`, a shared instrument PC that sends results to the portal day and night. On October 21, `ws12` uploaded 912 MB during an approved file-share migration. The data is made up for this lesson. A teaching tool calculates each statistic and both scores for today's value, a Thursday:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/baselines
# Write uploads.csv: 28 days of upload volume for three hosts (sample data)
cat > uploads.csv <<'EOF'
date,day,ws07,ws12,lab-bench
2026-10-08,Thu,44,18,134
2026-10-09,Fri,61,19,123
2026-10-10,Sat,3,1,119
2026-10-11,Sun,3,3,125
2026-10-12,Mon,41,28,132
2026-10-13,Tue,60,29,126
2026-10-14,Wed,50,26,129
2026-10-15,Thu,45,24,129
2026-10-16,Fri,48,25,127
2026-10-17,Sat,6,4,125
2026-10-18,Sun,6,4,131
2026-10-19,Mon,53,20,132
2026-10-20,Tue,56,29,132
2026-10-21,Wed,56,912,140
2026-10-22,Thu,58,32,130
2026-10-23,Fri,62,20,133
2026-10-24,Sat,2,2,122
2026-10-25,Sun,6,2,137
2026-10-26,Mon,60,18,127
2026-10-27,Tue,54,33,122
2026-10-28,Wed,41,21,130
2026-10-29,Thu,39,20,132
2026-10-30,Fri,61,27,130
2026-10-31,Sat,6,2,123
2026-11-01,Sun,6,3,120
2026-11-02,Mon,45,27,127
2026-11-03,Tue,43,28,130
2026-11-04,Wed,53,28,132
EOF
# Write baseline.py: compares today's value for each host with its baseline (mean and stdev, median and MAD, p95) and scores it
cat > baseline.py <<'EOF'
#!/usr/bin/env python3
"""Compare today's value for each host with its baseline (teaching tool).
Usage: baseline.py uploads.csv DAY HOST=VALUE ...   DAY is today's weekday (Mon..Sun).
Add --same-kind-of-day to compare weekdays only with weekdays, weekends with weekends."""
import csv, statistics as st, sys

args = [a for a in sys.argv[1:] if not a.startswith('--')]
rows = list(csv.DictReader(open(args[0])))
today_day = args[1]
weekend = {'Sat', 'Sun'}
if '--same-kind-of-day' in sys.argv:
    rows = [r for r in rows if (r['day'] in weekend) == (today_day in weekend)]
print('%-10s %3s %7s %7s %7s %5s %6s %6s %7s %7s' % (
    'host', 'n', 'mean', 'stdev', 'median', 'MAD', 'p95', 'today', 'z', 'robust'))
for pair in args[2:]:
    host, value = pair.split('=')
    x = float(value)
    v = [float(r[host]) for r in rows]
    mean, sd, med = st.mean(v), st.stdev(v), st.median(v)
    mad = max(st.median(abs(a - med) for a in v), 1.0)   # floor: a MAD of 0 makes any change look infinite
    p95 = st.quantiles(v, n=20)[18]
    z = (x - mean) / sd
    robust = (x - med) / (1.4826 * mad)
    flag = '  <- z' if abs(z) > 3 else ''
    flag += '  <- robust' if abs(robust) > 3 else ''
    print('%-10s %3d %7.1f %7.1f %7.1f %5.1f %6.1f %6.0f %7.2f %7.2f%s' % (
        host, len(v), mean, sd, med, mad, p95, x, z, robust, flag))
EOF
# Score Thursday's values for the three hosts
python3 baseline.py uploads.csv Thu ws07=61 ws12=210 lab-bench=133
```

```text
host         n    mean   stdev  median   MAD    p95  today       z  robust
ws07        28    38.1    22.5    45.0  12.0   61.5     61    1.02    0.90
ws12        28    50.2   169.3    20.5   7.5  516.5    210    0.94   17.04  <- robust
lab-bench   28   128.5     5.0   129.5   2.5  138.7    133    0.89    0.94
```

How to read the table: one row per host. `n` is the number of baseline days used; `mean`, `stdev`, `median`, `MAD` and `p95` describe those days; `today` is the value you passed on the command line; `z` and `robust` are the two scores for it. An arrow such as `<- robust` means that score is beyond 3 (above 3 or below minus 3).

How `baseline.py` works: `args` keeps every command-line argument that doesn't start with `--`, so the flag can go anywhere. The first is the CSV file, the second today's weekday, and each one after that is a `HOST=VALUE` pair, which `pair.split('=')` cuts into the host name and the value. With `--same-kind-of-day`, a list comprehension keeps only the rows where "is this row a weekend day?" gets the same True or False answer as "is today a weekend day?". For each host, `v` is that host's column as a list of numbers, and the `statistics` module (imported as `st`) supplies `mean`, `stdev`, `median` and `quantiles`. The MAD line takes the median of every value's distance from the median (`abs` gives the distance without its sign), then `max(..., 1.0)` raises the result to 1 if it is smaller. In the format string of the last `print`, `%-10s` is text left-aligned in 10 characters, `%7.1f` a number 7 characters wide with one decimal place, `%6.0f` one with no decimal places, and `%3d` a whole number.

The picture puts `ws12`'s 28 days and today's 210 MB on one scale, with the line a value must cross for each score to flag it.

![ws12's 28 days of uploads on one scale from 0 to 1,000 MB: 27 days between 1 and 33 MB and the 912 MB migration day. Today's 210 MB sits between two lines. The z-score would need a value above the mean plus 3 standard deviations, 558 MB, because the migration day pulled the mean to 50.2 and the standard deviation to 169.3; 210 MB stays under it, z 0.94. The robust score needs a value above the median plus 3 times 1.4826 times the MAD, 53.9 MB, from a median of 20.5 and a MAD of 7.5; 210 MB is far over it, robust score 17.04.](assets/15-02-ws12-scores.svg)

Read `ws12`'s row carefully, because it's the point of the lesson. Pat's workstation normally uploads about 20 MB a day (median 20.5). Today it uploaded 210 MB, ten times normal. The z-score says 0.94: nothing to see.

Why? The single 912 MB migration day dragged the mean up to 50.2 and the standard deviation up to 169.3, so 210 looks ordinary next to them. Even the p95 (516.5 MB) is inflated.

Here's why. `statistics.quantiles(v, n=20)` cuts the sorted values into 20 groups of equal probability and returns the 19 cut points between them; index 18, the last one, is the 95th percentile. With only 28 values, its default method places that point between the second-largest and the largest value. `ws12`'s two largest days are 33 MB and the 912 MB migration, so its p95 lands at 516.5. The same rule explains `ws07`'s p95 of 61.5 when its largest day is 62: its two largest days are 61 and 62 MB, and the cut point falls between them (61.55, printed as 61.5).

The median and MAD barely noticed the migration, and the robust score of 17 flags today immediately.

The other two machines behave as you'd hope. `ws07` and `lab-bench` are both close to normal on every measure. `lab-bench` has a tiny standard deviation (5.0), because an instrument PC does the same thing every day; that makes even a small change significant for it (Try it 1).

The lesson for detection rules: one past outlier, whether an approved migration, a backup, or an earlier undetected incident, can blind a mean-and-standard-deviation rule for as long as it stays in the baseline. Use robust statistics, or remove known one-off events from the baseline (Try it 2).

### Worked example: seasonality

Now suppose `ws07` uploads 40 MB on a Saturday. Compared with all 28 days, then with weekend days only:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/baselines
# Print a heading
echo "All days:"
# Score a Saturday value against every day
python3 baseline.py uploads.csv Sat ws07=40
# Print a heading
echo "Same kind of day only:"
# Score it against weekend days only
python3 baseline.py uploads.csv Sat ws07=40 --same-kind-of-day
```

```text
All days:
host         n    mean   stdev  median   MAD    p95  today       z  robust
ws07        28    38.1    22.5    45.0  12.0   61.5     40    0.08   -0.28
Same kind of day only:
host         n    mean   stdev  median   MAD    p95  today       z  robust
ws07         8     4.8     1.8     6.0   1.0    6.0     40   20.11   22.93  <- z  <- robust
```

Against all days, 40 MB looks perfectly normal; it's a typical weekday. Against weekends, when Jordan's machine uploads about 6 MB, it's more than six times the usual. Whether that's Jordan catching up on work or someone else using an unattended machine is for triage to find out, but the baseline should raise the question. Seasonality hides anomalies when the baseline mixes different kinds of time.

The tool floors the MAD at 1 MB (more on that below), but it has no such guard for the standard deviation: if every baseline value were identical, the standard deviation would be 0 and the z-score line would stop with a `ZeroDivisionError`. It also needs at least two baseline rows (with fewer, Python's `stdev` raises a `StatisticsError`), and it ignores any argument starting with `--` other than `--same-kind-of-day`, so a mistyped flag silently gives you the all-days baseline. Those are teaching shortcuts. A tool you put into production must check its inputs and handle a spread of 0 for both scores.

Two details in the weekend row. With only 8 weekend days, the baseline is thin; small samples make every statistic shaky, which is one reason real products hold back anomaly alerts during a learning period. And the weekend values are so uniform that their true MAD is 0, which would make any change look infinitely unusual; the tool floors the MAD at 1 MB. That floor is this teaching tool's own choice, in the data's own units. Real tools guard against a zero spread in different ways, so check what yours does before you trust its scores on very steady entities.

### Check your understanding

4. Explain in one sentence each why the 912 MB day hides today's `ws12` upload from the z-score but not from the robust score.
5. A detection fires when a host exceeds its own 95th percentile. Roughly how often will it fire on a host that is behaving normally, and is that acceptable?
6. Give two kinds of seasonality, other than weekdays and weekends, that a SOC baseline might need to handle.

## Common mistakes

**Treating every anomaly as an attack.** New and unusual things happen constantly for innocent reasons. Anomaly rules need context, combination with other signals, or a high-value target to be worth an analyst's time.

**Using the mean and standard deviation on spiky data.** Security data is full of one-off spikes (backups, migrations, incidents). They inflate both and hide later anomalies. Prefer the median and MAD, or remove documented one-off events first. A high percentile such as p95 isn't automatically safe: with a few weeks of data it sits among the largest values, so one spike can inflate it, as `ws12`'s 516.5 MB p95 showed.

**Ignoring seasonality.** Mixing weekdays with weekends, or office hours with nights, makes the baseline wrong for both. Compare like with like.

**Baselining an attacker.** If an intruder is already active during the learning period, their activity becomes "normal". Review what goes into a baseline, and rebuild it after an incident.

**Scoring entities with no history.** New users, hosts and apps have no baseline. Handle them explicitly, for example with a peer-group baseline, rather than flagging everything they do.

## Try it

This exercise takes about 40 minutes. Every part runs as your ordinary user in `~/m15lab/baselines`, needs only Python's standard library and no internet access, and works the same in WSL2 and the lab guest. Parts 1 to 4 and 6 need `uploads.csv` and `baseline.py`; Part 5 needs `mail-baseline.csv` and `mail-today.csv`. If any of them is missing, run the worked example blocks above again, in order: the first-seen block makes the mail files, and the "whose uploads are unusual?" block makes `uploads.csv` and `baseline.py`.

**Part 1: A small change on a steady machine**

Purpose: see that "unusual" is relative to each entity's own spread.

Do: suppose `lab-bench` uploads 160 MB today, a Thursday. Score it:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/baselines
# Score a small rise for lab-bench
python3 baseline.py uploads.csv Thu lab-bench=160
```

Expected: one row for `lab-bench`. Look at the `z` and `robust` columns and the arrows. Then answer: is it flagged, and why does such a small increase (about 25%) matter for this machine when a 25% increase wouldn't for `ws07`?

If it differs: a `KeyError: 'lab-bench'` means the host name doesn't match the CSV header exactly; a `FileNotFoundError` means you're in the wrong folder or `uploads.csv` is missing.

**Part 2: Remove a documented one-off event**

Purpose: see how one past spike blinds the mean and standard deviation, and how removing it restores them.

Do: `grep -v` prints every line that does NOT match a pattern, so the first command below writes a copy of the data without the migration day. The second scores `ws12` against the clean copy:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/baselines
# Copy the upload data without the 2026-10-21 row (-v = lines that don't match)
grep -v '2026-10-21' uploads.csv > uploads-clean.csv
# Score ws12 against the cleaned data
python3 baseline.py uploads-clean.csv Thu ws12=210
```

Expected: `n` is 27, one fewer than before. Compare the `mean`, `stdev` and `z` columns with `ws12`'s row in the worked example. What happens to each?

If it differs: if `n` is still 28, the pattern didn't match. Check the date with `grep -c '2026-10-21' uploads.csv`, which counts the matching lines in the original file, and type the pattern exactly as shown.

**Part 3: Where does the line sit?**

Purpose: find roughly where `ws07` starts being flagged on a Thursday.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/baselines
# Score three possible values for ws07
python3 baseline.py uploads.csv Thu ws07=61 ws07=95 ws07=130
```

Expected: three rows for `ws07`, one per value. Which values are flagged by each score? Would you set the rule for Jordan's workstation there?

If it differs: each `HOST=VALUE` pair must have no spaces around the `=`.

**Part 4: Compare weekdays with weekdays**

Purpose: see how removing the weekend days changes the line you found in part 3.

Do: run the same three values against a weekday-only baseline:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/baselines
# Score them against weekdays only
python3 baseline.py uploads.csv Thu ws07=61 ws07=95 ws07=130 --same-kind-of-day
```

```text
host         n    mean   stdev  median   MAD    p95  today       z  robust
ws07        20    51.5     7.7    53.0   7.5   62.0     61    1.23    0.72
ws07        20    51.5     7.7    53.0   7.5   62.0     95    5.63    3.78  <- z  <- robust
ws07        20    51.5     7.7    53.0   7.5   62.0    130   10.17    6.92  <- z  <- robust
```

Expected: `n` drops to 20, the number of weekdays in the file. Compare the mean, the standard deviation and the flags with part 3. Which of the three values is flagged now that wasn't before?

If it differs: if `n` is still 28, check the spelling of `--same-kind-of-day`. The tool silently ignores any other argument starting with `--`.

**Part 5: A second day of first-seen events**

Purpose: reuse the first-seen rule on a new day and decide which hits to triage first.

Do: save the worked example's check as a script that takes the two file names, confirm it gives the same result as before, then run it on a new day of made-up events:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/baselines
# Write firstseen.py: the first-seen check from the worked example, as a script that takes the two files
cat > firstseen.py <<'EOF'
#!/usr/bin/env python3
"""Flag (user, app) pairs that are not in the baseline (teaching tool).
Usage: firstseen.py BASELINE.csv TODAY.csv"""
import csv, sys
seen = {(r['user'], r['app']) for r in csv.DictReader(open(sys.argv[1]))}
users = {u for u, _ in seen}
for r in csv.DictReader(open(sys.argv[2])):
    if (r['user'], r['app']) not in seen:
        why = 'new app for this user' if r['user'] in users else 'user has no baseline'
        print('%s  %-7s %-24s %5s items  NEW: %s' % (r['time'], r['user'], r['app'], r['items_read'], why))
EOF
# Check today
python3 firstseen.py mail-baseline.csv mail-today.csv
# Write mail-today2.csv: the next day's mailbox access (sample data)
cat > mail-today2.csv <<'EOF'
time,user,app,items_read
2026-11-06T08:05:00Z,dana,Outlook desktop,38
2026-11-06T08:30:00Z,jlee,Outlook mobile,14
2026-11-06T09:10:00Z,pwalsh,Research Export Helper,1975
2026-11-06T09:25:00Z,mpatel,Outlook desktop,26
2026-11-06T10:00:00Z,jdoe,Backup connector,1902
EOF
# Check the next day against the same baseline
python3 firstseen.py mail-baseline.csv mail-today2.csv
```

```text
2026-11-05T09:05:00Z  dana    Research Export Helper    2310 items  NEW: new app for this user
2026-11-05T09:20:00Z  mpatel  Outlook desktop             30 items  NEW: user has no baseline
2026-11-06T08:30:00Z  jlee    Outlook mobile              14 items  NEW: new app for this user
2026-11-06T09:10:00Z  pwalsh  Research Export Helper    1975 items  NEW: new app for this user
2026-11-06T09:25:00Z  mpatel  Outlook desktop             26 items  NEW: user has no baseline
```

Expected: the first run prints the same two lines as the worked example. The second run flags three of the five events. Put them in the order you'd triage them, with one reason each.

Then practice joining events into one case. These mail logs are made up and stand apart from the break-in, but pretend for this step that they belong to the same week as the stolen sign-in in [Searching and correlating events](15-01_event-search.md) (Lesson 15.1): on November 4 an unknown phone was registered on Dana's account at 08:31:58, and 42 seconds later the account signed in from `203.0.113.77`. Put those two events and the two "Research Export Helper" events in time order. For each step from one event to the next, write *shown* or *possible*, and name the record that would decide.

Last question: should yesterday's "Research Export Helper" event for Dana have been added to the baseline before today's run?

If it differs: a `KeyError` names a column the script couldn't find: check the header line of the CSV you typed. If the first run doesn't match the worked example, compare `mail-baseline.csv` with the worked example's block.

**Part 6: Decide what to ship**

Purpose: practice the detection engineer's decision, not just the tool. Your SOC lead wants one upload-anomaly rule for 400 workstations and asks which one you'd ship.

Do: score all three machines against same-kind-of-day baselines:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/baselines
# Score Thursday's values against weekdays only
python3 baseline.py uploads.csv Thu ws07=61 ws12=210 lab-bench=133 --same-kind-of-day
```

```text
host         n    mean   stdev  median   MAD    p95  today       z  robust
ws07        20    51.5     7.7    53.0   7.5   62.0     61    1.23    0.72
ws12        20    69.2   198.4    26.5   4.0  868.0    210    0.71   30.94  <- robust
lab-bench   20   129.8     4.0   130.0   2.0  139.7    133    0.79    1.01
```

Then write a three- or four-sentence note to the SOC lead that chooses between these options and says why: (a) z-score above 3 on all days; (b) robust score above 3 on all days; (c) robust score above 3 on same-kind-of-day baselines, with documented one-off events such as the migration removed; (d) above each host's own p95. Say what the rule does with hosts that have no history yet, and one thing you'd fix in the tool before it goes live.

Expected: a note you could defend from this lesson's outputs. Compare `ws12`'s row here with its row in the worked example: is it still flagged by the robust score only?

If it differs: there's no single right note. Check yours against the answer below: it should name the alert volume, the seasonality, the outlier problem and the no-history case.

## Summary

- A behavioral baseline describes an entity's normal activity from its own history; an anomaly departs significantly from it.
- "New" anomalies need only a list of what's been seen; "unusual amount" anomalies need statistics.
- Anomalies aren't attacks. New staff, new apps and business cycles produce them innocently, so anomaly rules work best combined with context.
- The mean and standard deviation are dragged by outliers; the median and MAD aren't. One past spike can blind a z-score rule.
- Percentiles give thresholds with a known firing rate.
- Seasonality means comparing like with like: weekdays with weekdays, nights with nights.

### Key terms

- **Behavioral baseline:** A description of an entity's normal activity built from its own past events, used to judge new activity.
- **Anomaly:** An observation that departs significantly from its baseline.
- **Mean:** The sum of a set of values divided by how many there are.
- **Median:** The middle value of a sorted set of values, or the average of the two middle values.
- **Standard deviation:** A measure of how far values typically sit from their mean.
- **Percentile:** The value below which a given percentage of a set of values fall.
- **Z-score:** How many standard deviations a value lies from the mean.
- **Median absolute deviation (MAD):** The median of how far each value lies from the median, used for a robust measure of spread.
- **Seasonality:** Regular, repeating patterns in activity tied to time, such as weekdays and weekends or month-end.

## Check your answers

1. **A behavioral baseline describes what an entity actually does,** learned from its own history. **A security configuration baseline describes how it should be set up.** The first supports anomaly detection; the second supports hardening and drift checks.
2. **Because new things happen innocently all the time:** new hires have no history, and new applications appear for everyone when IT rolls them out. The example suggests handling users with no baseline separately (for example with a peer group), and combining "new" with another signal such as a large volume.
3. **The pair (`jdoe`, Backup connector) was already in the baseline,** seen on all 28 days, so it wasn't new. **A volume rule** (unusual amount) would have flagged 1,840 items, and in this case would have been a false positive, since backups read a lot every day.
4. **The z-score uses the mean and standard deviation,** which the 912 MB day inflated to 50.2 and 169.3, so 210 MB looks close to normal. **The robust score uses the median and MAD,** which one outlier among 28 values barely moves (20.5 and 7.5), so 210 MB stands out clearly.
5. **About one day in twenty,** by definition, about 5% of normal days. Whether that's acceptable depends on how many hosts the rule covers: across 400 hosts it means about 20 alerts a day from normal behavior alone. That's why a percentile threshold is often combined with a minimum volume or another signal.
6. Any two of: **office hours versus nights, month-end or quarter-end processing, payroll days, term or semester start, holiday periods, scheduled backups or patching windows, shift patterns.**

**Try it answers.**

1. The real run printed `z 6.28` and `robust 8.23`, both flagged. **`lab-bench` is so steady** (standard deviation 5.0 MB, MAD 2.5 MB) that 160 MB is far outside its normal range, while `ws07` varies by tens of MB from day to day. Unusualness is relative to each entity's own variation.
2. The real run printed `n 27, mean 18.3, stdev 11.1, z 17.30` (and robust 16.02). With the migration removed, **the mean drops from 50.2 to 18.3 and the standard deviation from 169.3 to 11.1,** and the z-score flags today. Removing known, documented one-off events from a baseline is good practice; removing events you don't understand is how attackers get baselined in.
3. The real run printed: 61 MB, z 1.02 and robust 0.90 (not flagged); 95 MB, z 2.53 and robust 2.81 (not flagged); 130 MB, z 4.09 and robust 4.78 (both flagged). **So the line sits between about 95 and 130 MB.** Whether to set the rule there depends on what Jordan's work needs and on the weekend problem from the seasonality example: a weekday-only baseline for weekdays, and a separate weekend baseline, would serve this workstation better than one rule for all days.
4. The real run printed `n 20`, mean 51.5 and standard deviation 7.7 for all three rows: 61 MB scored z 1.23 and robust 0.72 (not flagged), 95 MB z 5.63 and robust 3.78 (both flagged), 130 MB z 10.17 and robust 6.92. **With the near-zero weekend days gone, the mean rises and the standard deviation shrinks,** so 95 MB, which passed against all days in part 3, is now flagged by both scores, while 61 MB still isn't. A weekday-only baseline puts the line lower and closer to Jordan's real weekday pattern.
5. The real run printed the worked example's two lines, then three for the new day: Jordan with Outlook mobile (14 items), Pat with Research Export Helper (1975 items) and Maya with no baseline (26 items). **The three hits are Pat with "Research Export Helper", Jordan with "Outlook mobile" and Maya with no baseline.** Triage Pat first: the same unknown application that read 2,310 of Dana's items yesterday is now reading a second mailbox in bulk, which turns one odd event into a pattern. Jordan's mobile access is new but small, most likely a new phone; confirm it with Jordan. Maya still has no history and needs the peer-group handling from the worked example. And no: an event you haven't triaged must not join the baseline. Adding yesterday's "Research Export Helper" event would have made the attacker's application "normal" for Dana, the "baselining an attacker" mistake. Triage doesn't end with the ranking, either. If nobody can vouch for the application, take away its access to both mailboxes, because an application that was given its own permission reads the mail without the user's password, and a password reset alone doesn't end that. Check that no new line for it appears in the mail log, then search the log for everything it read and for other users who allowed it.

    The joined case, in time order: November 4, 08:31:58, a phone is registered on Dana's account; 08:32:40, the account signs in from `203.0.113.77`; November 5, 09:05, the application reads 2,310 of her items; November 6, 09:10, an application with the same name reads 1,975 of Pat's. **Phone to sign-in: shown** as far as it goes, the same account within a minute. **Sign-in to application: possible.** Same account, a day later, and nothing in these logs says who let the application in. The consent record decides: who approved it, when and from which address. **Dana to Pat: possible, and likely.** The name matches, but anyone can give an application that name; compare the application ID. Until the consent record is read, the case says "mail may have been read by the intruder", not "no data was exposed".
6. The real run printed three rows with `n 20`, and `ws12` is still flagged by the robust score only (z 0.71, robust 30.94): the migration day was a Wednesday, so it stays in the weekday baseline and still inflates the mean and standard deviation. **A defensible note ships option (c):** robust scores on same-kind-of-day baselines, with documented one-off events (with their change records) removed. It rules out (a) because one migration blinded the z-score, and (d) because a p95 rule fires on about 5% of normal days, about 20 alerts a day across 400 hosts, and one spike can inflate it. It says new hosts are compared with a peer group until they have their own history, and that the alert volume must be measured on past data before go-live. One fix before go-live: guard the z-score against a standard deviation of 0 and reject mistyped flags, or decide deliberately on the MAD floor and the 3 versus 3.5 cutoff.

## Sources and further reading

Sources and facts checked as of November 13, 2026.

- CISA and FBI, [Enhanced Monitoring to Detect APT Activity Targeting Outlook Online (AA23-193A)](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-193a) (July 12, 2023; also as an [FBI-hosted PDF](https://www.ic3.gov/CSA/2023/230712.pdf)): the agency's detection of `MailItemsAccessed` events with an unexpected ClientAppID and AppID, using enhanced logging and "an established baseline of normal Outlook activity", as summarized in [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1).
- Microsoft Learn, [Anomaly detection policies in Microsoft Defender for Cloud Apps](https://learn.microsoft.com/defender-cloud-apps/anomaly-detection-policy): the seven-day initial learning period.
- Microsoft Learn, [Advanced threat detection with User and Entity Behavior Analytics (UEBA) in Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/identify-threats-with-entity-behavior-analytics): an example of the UEBA product category.
- Microsoft Learn, [Detect and remediate illicit consent grants](https://learn.microsoft.com/en-us/defender-office-365/detect-and-remediate-illicit-consent-grants) (read December 31, 2026): an application that was granted consent "has account-level access to data without the need for an organizational account", and the ways to remove its permission.
- Python documentation, [statistics: Mathematical statistics functions](https://docs.python.org/3/library/statistics.html): `mean`, `median`, `stdev`, `quantiles`.
- NIST/SEMATECH, [e-Handbook of Statistical Methods](https://www.itl.nist.gov/div898/handbook/): measures of location and scale, including the median absolute deviation.
- NIST/SEMATECH e-Handbook, [1.3.5.17. Detection of Outliers](https://www.itl.nist.gov/div898/handbook/eda/section3/eda35h.htm): the Iglewicz and Hoaglin modified z-score (0.6745 times the distance from the median, divided by the MAD) and their 3.5 cutoff.

---

Previous: [Searching and correlating events](15-01_event-search.md) (Lesson 15.1)

[Module 15 overview](00_Module_overview.md)

Next: [Measuring a detection: precision and recall](15-03_precision-and-recall.md) (Lesson 15.3)

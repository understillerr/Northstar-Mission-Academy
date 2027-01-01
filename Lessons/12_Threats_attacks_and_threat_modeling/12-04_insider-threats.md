# Lesson 12.4: Insiders and third parties

Module 12: Threats, attacks and threat modeling · about 80 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

On May 10, 2023, the German newspaper Handelsblatt told Tesla it had received confidential company data. Tesla's investigation found that two former employees had taken the information, in violation of Tesla's policies, and shared it with the paper. Tesla's breach notice to the Maine Attorney General listed 75,735 people affected, with names, addresses, phone numbers, employment records and Social Security numbers. No outsider broke in. The people involved had been given access as part of their jobs.

A year earlier, in January 2022, the Lapsus$ group reached Okta, an identity provider that thousands of companies trust for sign-in, through a different side door: a workstation used by a support engineer at Sitel, a contractor Okta used for customer support. Okta later said the attackers controlled that laptop for 25 minutes on January 21 and accessed two customer tenants.

Most security effort faces outward. These two cases show the risk that's already inside the walls or holding a key to them: employees, contractors and vendors with legitimate access. This lesson covers what makes insider and third-party risk different, how defenders notice it in logs without treating everyone as a suspect, and the controls that keep a trusted account from becoming a disaster.

This lesson's hands-on parts use only supplied, made-up logs and account lists. Monitoring real people is governed by law, policy and HR process; never investigate a colleague on your own initiative, and practice only on supplied data or your own lab. Written authorization is covered in [Law, ethics and permission](../01_Security_orientation/01-04_law-and-ethics.md) (Lesson 1.4), and Module 22 returns to it for security testing.

## Before you start

No earlier lesson is required, but this one recaps these:

- Least privilege and separation of duties, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3). Most insider controls are these two principles applied carefully.
- Joiner-mover-leaver processes and deprovisioning, from [Identity lifecycle and workload identities](../10_Identity_and_access/10-08_identity-lifecycle.md) (Lesson 10.8). Departures are the riskiest moment.
- Just-in-time access and standing privilege, from [Privileged and conditional access](../10_Identity_and_access/10-07_privileged-access.md) (Lesson 10.7).
- Querying JSON lines with `jq`, from [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3) (install it with `sudo apt install jq` if you skipped it).
- A Linux terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. You need `python3` and `jq`, and nothing here needs `sudo`. The outputs shown here were captured in WSL2 Ubuntu 24.04 (jq 1.7.1) in November 2026.

**If you have not read one of these, this is enough to start:**

- [Privileged and conditional access](../10_Identity_and_access/10-07_privileged-access.md) (Lesson 10.7): Standing privilege is access an account holds all the time, whether or not it's being used. Just-in-time access is granted only when it's needed, for one task, and expires by itself.

## What you'll be able to do

- Define insider threat and distinguish malicious, negligent and compromised insiders.
- Explain why third-party access is an insider risk and name the common weaknesses in vendor accounts.
- Find unusual data access by a departing user in a file-access log, comparing against their own baseline.
- Review a list of vendor accounts and flag shared, unprotected, standing or stale access.
- Choose controls that limit insider damage while keeping trust and privacy.

## Insiders and third-party access

### The problem

Every control that keeps outsiders out (firewalls, MFA, phishing defenses) assumes that the person behind a valid login is entitled to what they're doing. Insiders already have valid logins. A scientist who downloads her own project's data is doing her job; the same scientist downloading every project the week she resigns is not, and nothing at the login screen can tell the two apart. Vendors and contractors add a twist: their access is real, but their security is someone else's responsibility.

### What an insider threat is

CISA defines an **insider** as any person who has or had authorized access to or knowledge of an organization's resources, including personnel, facilities, information, equipment, networks and systems: employees, contractors, interns, vendors' staff and former staff whose access hasn't been removed. An **insider threat** is the potential for an insider to use their authorized access or understanding of an organization to harm that organization.

CISA sorts insider threats into unintentional ones (negligent or accidental), intentional ones (often called malicious), and two more kinds: collusive threats and third-party threats. This lesson uses three working kinds, the same three the survey below counts, because each needs a different response:

- A **malicious insider** deliberately misuses access: stealing data to sell or take to a competitor, sabotaging systems after a dispute, or helping outsiders. The Tesla case is this kind.
- A **negligent insider** causes harm by mistake or carelessness (CISA calls the first accidental and the second negligent): emailing a spreadsheet to the wrong person, sharing a link to "anyone with the link," falling for phishing, or keeping data on a personal device. This is the most common kind. In the 2026 Cost of Insider Risks study, a survey of 354 organizations run by the Ponemon Institute and sponsored by DTEX, an insider-risk software vendor, the average number of negligent-insider incidents was 13.8, against 6.3 for malicious insiders and 5.3 for credential theft. It counts what organizations reported, not every incident.
- A **compromised insider** is a legitimate account controlled by an outside attacker, through stolen credentials or malware. To your logs it looks like an insider. Every account in the previous three lessons that an attacker took over became one. CISA's list has no separate type for this, because the person doing the harm is an outsider using an insider's access, so you handle it as an account compromise.

Collusive threats, where one or more insiders work with an outside attacker, are a kind of malicious insider. Third parties get their own section below.

### Signals, not suspicion

Insider detection uses the same logs as any other detection, but asks a different question: is this person's activity unusual *for them*? Common signals include:

- **Volume:** far more downloads, prints or emails than the person's own normal.
- **Scope:** access outside their role or projects.
- **Timing:** activity at hours they never work, especially close to a departure.
- **Destination:** uploads to personal cloud storage, email to personal addresses, USB copies.
- **Context:** a resignation, a negative review, a contract ending. HR context matters, which is why insider programs involve HR and legal from the start.

No single signal proves anything. People work late before deadlines and download a lot when a project starts. The goal is to notice a combination worth a careful, private review by the right people, not to accuse.

### Third-party access

Organizations give outsiders access all the time: an equipment vendor maintains instruments, a support company handles tickets, a consultant analyzes data, a building contractor manages heating and cooling. **Third-party access** is access to an organization's systems or data granted to people who work for another organization. Every such account is an insider account whose user you didn't hire, train or manage, protected by security you don't control.

The usual weaknesses repeat across incidents:

- **Shared accounts.** A **shared account** is one login used by several people. Nobody can tell who did what, and the password lives on in the heads of people who have left the vendor.
- **No MFA,** because "the vendor's tool doesn't support it."
- **Standing, broad access** when the vendor needs a narrow slice a few hours a month.
- **Forgotten accounts** that outlive the contract.
- **Indirect paths:** the vendor's own laptop or network, like the Sitel workstation in the Okta case, becomes a route in.

### Controls that limit insider damage

The controls are mostly ones you already know, applied with insiders in mind:

- **Least privilege and need-to-know,** reviewed regularly, so a departing scientist can only reach her own project.
- **Separation of duties** for sensitive actions, so one person can't both do something and hide it.
- **Fast, complete offboarding,** including sessions, tokens and shared secrets, as you practiced in Mission 10.
- **Named, MFA-protected, time-limited vendor accounts,** with just-in-time access approved per job and sessions recorded where the risk justifies it.
- **Data controls** such as blocking uploads to personal storage. You'll study data loss prevention in a later module.
- **Logging that people know about.** Clear policies and visible monitoring deter, and they keep monitoring lawful and fair. Monitoring staff is regulated: the UK's data protection regulator, for example, says employers must tell workers about monitoring, check that it's necessary for the purpose they've identified and choose the least intrusive means. Check what applies where you work with legal and privacy staff.
- **A culture where people report concerns** and where mistakes are reported rather than hidden.

### Worked example: a departing scientist's downloads

Northstar's research portal logs every file download as one JSON object per line. The user `tkaur`, a scientist on the `tundra` project, resigned on October 28 and works until November 7. The security team, with HR and legal involved as Northstar's insider-threat policy requires, reviews the last two weeks for everyone in her group. Northstar's real logs aren't available, so a short script generates made-up events in the same shape. It's seeded, so you get the same file:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m12lab/insider-threats && cd ~/m12lab/insider-threats
# Write gen_access.py: generates made-up portal file-access events, one JSON object per line
cat > gen_access.py <<'EOF'
#!/usr/bin/env python3
"""Generate made-up portal file-access events (one JSON object per line)."""
import json, random, datetime
random.seed(12)
projects = {'dana': ['arctic', 'glacier'], 'jlee': ['glacier'], 'tkaur': ['tundra']}
everything = ['arctic', 'glacier', 'tundra', 'permafrost', 'grants']
start = datetime.date(2026, 10, 20)
for d in range(15):
    day = start + datetime.timedelta(days=d)
    for user, mine in projects.items():
        leaving = user == 'tkaur' and day >= datetime.date(2026, 10, 29)
        if day.weekday() >= 5 and not leaving:
            continue
        n = random.randint(150, 220) if leaving else random.randint(8, 15)
        for i in range(n):
            hour = random.randint(20, 23) if leaving and i % 3 == 0 else random.randint(8, 17)
            proj = random.choice(everything if leaving else mine)
            t = '%sT%02d:%02d:00Z' % (day, hour, random.randint(0, 59))
            print(json.dumps({'time': t, 'user': user, 'action': 'download',
                              'path': '/projects/%s/file%03d.csv' % (proj, random.randint(1, 400))}))
        if leaving and day.weekday() in (2, 5):
            print(json.dumps({'time': '%sT23:10:00Z' % day, 'user': user, 'action': 'upload',
                              'dest': 'https://personal-drive.example/u/tk'}))
EOF
# Generate the events into access.jsonl
python3 gen_access.py > access.jsonl
# Count them
wc -l access.jsonl
# Write members.json: which projects each user belongs to (sample data)
cat > members.json <<'EOF'
{"dana": ["arctic", "glacier"], "jlee": ["glacier"], "tkaur": ["tundra"]}
EOF
```

```text
1415 access.jsonl
```

`members.json` records which projects each person works on, taken from the portal's group memberships. Now summarize each user: how many days they downloaded anything, their median and busiest day, downloads outside their projects, downloads after 20:00 UTC, and uploads anywhere.

**Linux**

```bash
# Per user: download days, median and maximum downloads per day, downloads outside their projects, downloads after 20:00, uploads
# (-s reads all lines as one array, --slurpfile loads members.json as $m)
jq -s -r --slurpfile m members.json 'group_by(.user)[] | .[0].user as $u | (map(select(.action=="download"))) as $dl | ($dl|map(.time[0:10])|group_by(.)|map(length)|sort) as $daily | "\($u): days=\($daily|length) median/day=\($daily[($daily|length)/2|floor]) max/day=\($daily|max) outside_projects=\($dl|map(select(.path|split("/")[2] as $p | $m[0][$u]|index($p)|not))|length) after_20h=\($dl|map(select(.time[11:13]|tonumber>=20))|length) uploads=\(map(select(.action=="upload"))|length)"' access.jsonl
```

```text
dana: days=11 median/day=11 max/day=15 outside_projects=0 after_20h=0 uploads=0
jlee: days=11 median/day=12 max/day=15 outside_projects=0 after_20h=0 uploads=0
tkaur: days=13 median/day=15 max/day=217 outside_projects=859 after_20h=361 uploads=1
```

Here's how the filter works, piece by piece:

- `-s` (slurp) reads every line of `access.jsonl` into one big array, so the filter can group events from different lines. `-r` prints strings without quotes.
- `--slurpfile m members.json` reads `members.json` into the variable `$m`. It always makes an array of every JSON value in the file, so the one object in it is `$m[0]`, and `$m[0]["tkaur"]` is `["tundra"]`.
- `group_by(.user)` sorts the events by user and splits them into one array per user, and the `[]` after it handles each user's array in turn.
- `.[0].user as $u` saves the first event's user name in `$u` for later. `as $name` stores a value without changing what flows through the pipe. `$dl` and `$daily` are saved the same way.
- `map(select(.action=="download"))` keeps only the download events: `map` runs the expression on every element, and `select` keeps an element only when its test is true.
- `.time[0:10]` slices the first ten characters of the timestamp, the date. `.time[11:13]` takes the two hour digits, and `tonumber` turns them into a number you can compare with 20.
- `group_by(.)|map(length)|sort` turns the list of dates into a sorted list of downloads per day, saved as `$daily`. The length of that list is the number of days with any downloads.
- The median is the middle value of a sorted list: half the days are at or below it and half at or above. `$daily[($daily|length)/2|floor]` picks that middle element (position 6 of 13 for tkaur, counting from 0), and `floor` rounds down. With an even number of days it picks the upper of the two middle values, which is fine for a rough summary.
- For each download, `.path|split("/")[2]` cuts `/projects/tundra/file017.csv` at each `/` and takes the third piece, `tundra`. `index($p)` gives that project's position in the user's list from `members.json`, or `null` if it isn't there, and `not` turns `null` into `true`. In jq only `false` and `null` count as false, so a position of 0 still counts as found.
- Inside the string, `\(...)` inserts the value of the expression in brackets, the same idea as a Python f-string.

Read it carefully, because the first number is a trap:

- **The median doesn't flag tkaur.** Her median day is 15 downloads, close to her colleagues'. A rule like "alert if a user's median is high" would miss her, because six unusual days are mixed in with seven normal ones. Compare each day against the person's own earlier baseline instead: their normal range of activity before the period you're checking. A day far above that range is a spike, and a spike is a reason to look closer, not a conclusion.
- **The busiest day does:** 217 downloads, against at most 15 on any of her own days before she resigned (the daily listing below shows them). Dana (`dana`) and Jordan Lee (`jlee`) also top out at 15, which supports the reading, but tkaur's own history is the real test.
- **Scope is the strongest signal:** 859 downloads from projects she isn't a member of. Everyone else has zero.
- **Timing and destination add context:** 361 downloads after 20:00 UTC, which nobody else has, and one upload to `personal-drive.example`.

Now look at her days in order:

**Linux**

```bash
# tkaur's actions per day: date, action, count
jq -r 'select(.user=="tkaur") | "\(.time[0:10]) \(.action)"' access.jsonl | sort | uniq -c | awk '{print $2, $3, $1}'
```

```text
2026-10-20 download 11
2026-10-21 download 9
2026-10-22 download 12
2026-10-23 download 14
2026-10-26 download 15
2026-10-27 download 10
2026-10-28 download 15
2026-10-29 download 159
2026-10-30 download 217
2026-10-31 download 207
2026-10-31 upload 1
2026-11-01 download 151
2026-11-02 download 173
2026-11-03 download 170
```

The `jq` part prints one `date action` line per event. `sort` puts identical lines next to each other, `uniq -c` collapses each run of identical lines into one line with a count in front, and `awk '{print $2, $3, $1}'` moves that count from the first field to the end, so each line reads date, action, count.

Her baseline is 9 to 15 a day on weekdays only. The day after she resigned, it jumped tenfold and stayed there, including a weekend she never used to work, with an upload to personal storage on Saturday night.

What happens next isn't the analyst's call alone. The findings go to the insider-threat group (security, HR, legal, her manager). Typical actions: remove her access to projects outside `tundra` immediately, block uploads to personal storage, preserve the logs as evidence, and have HR and legal speak with her. There may be an innocent explanation, such as a handover requested by a manager, and the review's job is to find out. If there isn't one, the evidence was collected properly.

This is a teaching model, and it's deliberately loud. Real activity is rarely this tidy, and two weeks give you a thin baseline. Tools that do this at scale, usually called user and entity behavior analytics (UEBA), learn each account's normal activity over a longer period and also compare it with a peer group, for example people in the same security groups; Module 14 covers security operations tools. The times here are also UTC: before you call 20:00 after hours, convert to the person's own time zone, as [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6) showed.

The picture plots tkaur's daily listing above, so her own baseline and the jump after her resignation are easy to compare.

![tkaur's downloads per day from the lesson's daily listing. From October 20 to 28 she downloads 9 to 15 files on each working day. From October 29, the day after she resigned, she downloads 159, 217, 207, 151, 173 and 170 files a day, including the weekend of October 31 and November 1, with one upload to personal storage on October 31.](assets/12-04-tkaur-daily.svg)

### Worked example: reviewing vendor accounts

Northstar keeps a list of every third-party account. Here it is, made up for this lesson, with a `jq` review that flags the weaknesses from this lesson: shared use, no MFA, standing access to admin or network scopes, ended contracts and accounts unused for more than 90 days.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/insider-threats
# Write vendors.json: made-up vendor accounts (sample data)
cat > vendors.json <<'EOF'
[
{"account":"kestrel-support","vendor":"Kestrel Lab Services","people":4,"mfa":false,"access":"standing","scope":"portal-admin","contract_end":"2027-06-30","last_used":"2026-06-02"},
{"account":"kestrel-asmith","vendor":"Kestrel Lab Services","people":1,"mfa":true,"access":"jit","scope":"instrument-hosts","contract_end":"2027-06-30","last_used":"2026-11-02"},
{"account":"coolair-remote","vendor":"CoolAir HVAC","people":1,"mfa":false,"access":"standing","scope":"building-network","contract_end":"2025-12-31","last_used":"2025-11-14"},
{"account":"stats-consult","vendor":"Birch Statistics","people":1,"mfa":true,"access":"standing","scope":"projects/arctic:read","contract_end":"2026-12-31","last_used":"2026-10-30"}
]
EOF
# Review each vendor account as of 2026-11-05: shared, no MFA, standing admin or network access, contract ended, unused 90 days
jq -r --arg today 2026-11-05 '.[] | [ (if .people>1 then "shared by \(.people) people" else empty end), (if .mfa|not then "no MFA" else empty end), (if .access=="standing" and (.scope|test("admin|network")) then "standing \(.scope) access" else empty end), (if .contract_end < $today then "contract ended \(.contract_end)" else empty end), (if (($today|strptime("%Y-%m-%d")|mktime) - (.last_used|strptime("%Y-%m-%d")|mktime)) > 90*86400 then "unused since \(.last_used)" else empty end) ] as $f | "\(.account) (\(.vendor)): \(if ($f|length)==0 then "ok" else ($f|join("; ")) end)"' vendors.json
```

```text
kestrel-support (Kestrel Lab Services): shared by 4 people; no MFA; standing portal-admin access; unused since 2026-06-02
kestrel-asmith (Kestrel Lab Services): ok
coolair-remote (CoolAir HVAC): no MFA; standing building-network access; contract ended 2025-12-31; unused since 2025-11-14
stats-consult (Birch Statistics): ok
```

The filter builds a list of findings per account and prints them, or `ok` if there are none. Piece by piece:

- `--arg today 2026-11-05` sets the variable `$today` to that string. The review date is passed in rather than read from the clock, so the output is the same whenever you run it.
- `.[]` goes through the accounts one at a time.
- Each `(if ... then "..." else empty end)` produces one finding or nothing at all. `empty` outputs nothing, so a passing check leaves no gap. The surrounding `[ ... ]` collects whatever was produced into an array, saved `as $f`.
- `test("admin|network")` is a regular-expression match: true if the scope contains `admin` or `network`.
- Dates in `YYYY-MM-DD` form compare correctly as plain strings, which is how `.contract_end < $today` works.
- `strptime("%Y-%m-%d")` reads a date and `mktime` turns it into seconds since 1970, so subtracting two dates gives seconds. A day has 86400 seconds, so `90*86400` is 90 days.
- `$f|join("; ")` joins the findings into one string with semicolons between them.

- **`kestrel-support`** has four of the five weaknesses at once (only its contract is still current): four people share it, no MFA, standing admin access to the portal, and nobody has used it in five months. Kestrel already has a better pattern in `kestrel-asmith`. Disable the shared account and give each Kestrel engineer who needs access a named, just-in-time account like that one.
- **`coolair-remote`** belongs to a contract that ended in December 2025 and still reaches the building network with no MFA. It echoes the 2013 Target breach, which began with credentials stolen from an HVAC and refrigeration contractor. Those credentials were for Target's vendor billing and project systems, not the heating equipment, and the Senate report suggested that Target hadn't properly isolated its most sensitive systems from that part of the network. A vendor account with network reach is a path in, whatever its official purpose. Disable it today.
- **`kestrel-asmith`** is the model: one person, MFA, just-in-time, recently used for real work.
- **`stats-consult`** passes the script, but "ok" means only that the script found nothing. A consultant with standing read access to a whole project should still be reviewed when the contract ends on December 31.

### Check your understanding

1. A Northstar administrator's account is used at 3 a.m. to export the HR database, from an address in another country, while the administrator is asleep at home. Is this an insider threat, and which kind?
2. In the download summary, why would a rule based on each user's median downloads per day have missed tkaur, and which two measures caught her instead?
3. Give three changes that would turn `kestrel-support` into an acceptable vendor account.

## Common mistakes

**Looking only outward.** Perimeter controls do nothing about someone who already has a valid login. Include insiders and vendors in your threat models and your monitoring.

**Comparing people to the crowd instead of to themselves.** A data scientist always downloads more than an administrator. Compare each person's activity to their own baseline first, then to peers in the same role, and only last to the whole organization. Behavior-analytics products do all three.

**Investigating alone.** Insider cases touch employment law, privacy and people's reputations. Follow the organization's insider-threat process with HR and legal, keep findings confidential, and preserve evidence properly.

**Trusting the vendor's security instead of checking it.** A vendor account is your account. Require named users, MFA, narrow scope and an end date, and review it yourself.

**Treating "no findings" as "safe."** A script only checks what you told it to. Read the passing accounts too, and review all third-party access when contracts change.

## Try it

This exercise takes about 40 minutes. Work in `~/m12lab/insider-threats`. Parts 1, 2 and 5 need `access.jsonl` and `members.json`; Part 3 needs `vendors.json`. If `ls` doesn't show them, rerun the first block of each worked example: the generator is seeded, so `wc -l access.jsonl` prints `1415 access.jsonl` again.

If `jq` prints `command not found`, install it. This changes the system; run it in WSL2 or the lab guest only:

**Linux**
```
# Install jq
sudo apt install jq
```

If you can't install software, answer each part from the worked examples' captured outputs and the answers below.

**Part 1: Test an innocent explanation**

Purpose: check whether a handover could explain tkaur's out-of-project downloads.

Do: suppose her manager had added her to the `permafrost` project for a handover. Create `members2.json` with that change (other users unchanged) and count outside-project downloads again:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/insider-threats
# Write members2.json: a changed project membership list
cat > members2.json <<'EOF'
{"dana": ["arctic", "glacier"], "jlee": ["glacier"], "tkaur": ["tundra", "permafrost"]}
EOF
# Per user: downloads outside their projects, with the new membership
jq -s -r --slurpfile m members2.json 'group_by(.user)[] | .[0].user as $u | "\($u): outside_projects=\(map(select(.action=="download" and (.path|split("/")[2] as $p | $m[0][$u]|index($p)|not)))|length)"' access.jsonl
```

```text
dana: outside_projects=0
jlee: outside_projects=0
tkaur: outside_projects=651
```

Expected: three lines. Dana and Jordan stay at 0, and tkaur's count drops below 859 but not to zero. How many outside-project downloads remain, and does the handover explain her activity?

If it differs: if tkaur still shows 859, run `cat members2.json` and check that `permafrost` is spelled exactly as in the paths. If jq complains about `$m`, check that you typed `--slurpfile m members2.json`.

**Part 2: Line up timing with the resignation**

Purpose: see when the late-night downloads start and why the filter has to say which action it counts.

Do: count tkaur's downloads after 20:00 UTC per day, then run the same count without the download test:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/insider-threats
# Count tkaur's downloads after 20:00 per day
jq -r 'select(.user=="tkaur" and .action=="download" and (.time[11:13]|tonumber)>=20) | .time[0:10]' access.jsonl | sort | uniq -c
# Count all of tkaur's actions after 20:00 per day
jq -r 'select(.user=="tkaur" and (.time[11:13]|tonumber)>=20) | .time[0:10]' access.jsonl | sort | uniq -c
```

```text
     53 2026-10-29
     73 2026-10-30
     69 2026-10-31
     51 2026-11-01
     58 2026-11-02
     57 2026-11-03
     53 2026-10-29
     73 2026-10-30
     70 2026-10-31
     51 2026-11-01
     58 2026-11-02
     57 2026-11-03
```

Expected: each command prints one line per date, count first. On which date do they start, and how does that line up with her resignation on October 28? Which date changes in the second listing, and why?

If it differs: if you get no lines, check the quotes: the whole filter sits inside one pair of single quotes, and `"tkaur"` uses double quotes inside them.

**Part 3: Review a new vendor account**

Purpose: practice reading the vendor review, including what it can't see.

Do: this block adds a fifth made-up account to a copy of the list, `vendors2.json`: one Pinecrest engineer with MFA and just-in-time admin access to the portal, last used on July 1. It then saves the worked example's review filter in a file, `review.jq`, so you don't have to retype it, and runs it on both lists. Predict what it prints for the new account before you run it.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/insider-threats
# Make vendors2.json: the vendor list plus one new account
jq '. + [{"account":"pinecrest-mlopez","vendor":"Pinecrest Freezer Service","people":1,"mfa":true,"access":"jit","scope":"portal-admin","contract_end":"2027-03-31","last_used":"2026-07-01"}]' vendors.json > vendors2.json
# Write review.jq: the vendor review as a jq program file
cat > review.jq <<'EOF'
.[] | [ (if .people>1 then "shared by \(.people) people" else empty end), (if .mfa|not then "no MFA" else empty end), (if .access=="standing" and (.scope|test("admin|network")) then "standing \(.scope) access" else empty end), (if .contract_end < $today then "contract ended \(.contract_end)" else empty end), (if (($today|strptime("%Y-%m-%d")|mktime) - (.last_used|strptime("%Y-%m-%d")|mktime)) > 90*86400 then "unused since \(.last_used)" else empty end) ] as $f | "\(.account) (\(.vendor)): \(if ($f|length)==0 then "ok" else ($f|join("; ")) end)"
EOF
# Run the review on vendors.json
jq -r --arg today 2026-11-05 -f review.jq vendors.json
# Run it on vendors2.json
jq -r --arg today 2026-11-05 -f review.jq vendors2.json
```

```text
kestrel-support (Kestrel Lab Services): shared by 4 people; no MFA; standing portal-admin access; unused since 2026-06-02
kestrel-asmith (Kestrel Lab Services): ok
coolair-remote (CoolAir HVAC): no MFA; standing building-network access; contract ended 2025-12-31; unused since 2025-11-14
stats-consult (Birch Statistics): ok
kestrel-support (Kestrel Lab Services): shared by 4 people; no MFA; standing portal-admin access; unused since 2026-06-02
kestrel-asmith (Kestrel Lab Services): ok
coolair-remote (CoolAir HVAC): no MFA; standing building-network access; contract ended 2025-12-31; unused since 2025-11-14
stats-consult (Birch Statistics): ok
pinecrest-mlopez (Pinecrest Freezer Service): unused since 2026-07-01
```

Expected: the first run prints the same four lines as the worked example, which shows the filter file is right. The second prints five lines. What does it flag for `pinecrest-mlopez`, what doesn't it flag, and why? Then write down one risk the script can't see for `stats-consult`, and how you'd find out.

If it differs: if the first run doesn't match the worked example, compare `review.jq` with the worked example's filter. If jq says `$today` is not defined, you left out `--arg today 2026-11-05`.

**Part 4: Classify insiders**

Purpose: practice the three working kinds.

Do: classify each as malicious, negligent or compromised insider: (a) Jordan shares a project folder with "anyone with the link" to help a collaborator; (b) a former contractor's still-active account logs in from a botnet; (c) an engineer copies source code to a USB stick the week before joining a competitor.

Expected: one kind per case, with a one-line reason.

If it differs: if you're unsure, ask two questions: who is actually acting, and did they mean harm?

**Part 5: Make the defender's call**

Purpose: decide what a single signal is worth, and which controls would have limited tkaur's case.

Do: this block writes 40 made-up downloads by Jordan on November 4, all from their own `glacier` project during the working day, adds them to a copy of the log, `access2.jsonl`, and lists her activity per day:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/insider-threats
# Write gen_extra.py: generates extra events for jlee
cat > gen_extra.py <<'EOF'
import json
for i in range(40):
    t = '2026-11-04T%02d:%02d:00Z' % (9 + i // 6, (i * 7) % 60)
    print(json.dumps({'time': t, 'user': 'jlee', 'action': 'download',
                      'path': '/projects/glacier/file%03d.csv' % (i + 1)}))
EOF
# Generate them into extra.jsonl
python3 gen_extra.py > extra.jsonl
# Join both event files into access2.jsonl
cat access.jsonl extra.jsonl > access2.jsonl
# jlee's actions per day: date, action, count
jq -r 'select(.user=="jlee") | "\(.time[0:10]) \(.action)"' access2.jsonl | sort | uniq -c | awk '{print $2, $3, $1}'
```

```text
2026-10-20 download 8
2026-10-21 download 11
2026-10-22 download 12
2026-10-23 download 8
2026-10-26 download 14
2026-10-27 download 13
2026-10-28 download 12
2026-10-29 download 8
2026-10-30 download 15
2026-11-02 download 14
2026-11-03 download 13
2026-11-04 download 40
```

Expected: one line per working day, ending with `2026-11-04 download 40`. Then answer: (a) Which of the five signals (volume, scope, timing, destination, context) does November 4 show, and which are missing? (b) Do you send it to the insider-threat group? (c) Looking back at tkaur, which control from this lesson would have stopped most of her downloads, and which number in the summary shows how many? Which control stops the upload, and which line in her log shows the attempt?

If it differs: if there's no November 4 line, run `wc -l extra.jsonl` (it should print 40) and check that the last command reads `access2.jsonl`, not `access.jsonl`.

## Summary

- An insider is anyone with authorized access, including contractors, vendors and former staff whose access remains; insider threats can be malicious, negligent or compromised.
- Insider detection compares a person's activity with their own baseline and role: volume, scope, timing, destination and context together, never one signal alone.
- Averages and medians can hide a short burst; look at daily activity, out-of-scope access and destinations.
- Third-party access is insider access you don't manage: shared accounts, missing MFA, standing broad scope and forgotten accounts are the usual weaknesses.
- Named, MFA-protected, just-in-time vendor accounts with end dates, plus least privilege, separation of duties and fast offboarding, limit insider damage.
- Insider investigations involve HR and legal, protect privacy and preserve evidence.

### Key terms

- **Insider:** Anyone who has or had authorized access to or knowledge of an organization's resources: people, facilities, information, equipment, networks or systems.
- **Insider threat:** The potential for an insider to use their authorized access or understanding of an organization to harm it, intentionally or not.
- **Malicious insider:** An insider who deliberately misuses their access.
- **Negligent insider:** An insider who causes harm through mistakes or carelessness.
- **Compromised insider:** A legitimate account controlled by an outside attacker.
- **Third-party access:** Access to an organization's systems or data granted to people who work for another organization.
- **Shared account:** One login used by several people, so actions can't be tied to a person.

## Check your answers

1. **Yes, a compromised insider** in this lesson's working kinds. The account is legitimate and authorized, which is why it looks like an insider in your logs, but an outside attacker is using it, so under CISA's definitions the person acting is an outsider. Treat it as an account compromise: disable it, revoke sessions and investigate how the credentials were stolen.
2. **Her median was 15, because seven normal days were mixed with six unusual ones,** which put the middle value among her normal days. Her **busiest day (217)** and her **downloads outside her projects (859)** caught her; after-hours activity and the upload added context.
3. Any three of: **one named account per engineer instead of a shared one**, **MFA on every account**, **just-in-time access approved per job instead of standing access**, **a narrower scope than full portal admin**, and **disabling it now, since it's been unused for five months**.

**Try it answers.**

1. **651 remain** (the real run printed `tkaur: outside_projects=651`, down from 859). The handover explains the `permafrost` downloads but not the `arctic`, `glacier` and `grants` ones, the night-time activity or the upload to personal storage.
2. They start on **2026-10-29**, the day after her resignation, with 53 that day, and continue every day through November 3 (73, 69, 51, 58, 57). Before that she had none. The six days add up to 361, the summary's `after_20h` count. Without `.action=="download"` the filter also counts Saturday's 23:10 upload, so October 31 shows 70: the question asked about downloads, so the filter has to say so.
3. The first run matches the worked example. In the second, the new line is **`pinecrest-mlopez (Pinecrest Freezer Service): unused since 2026-07-01`**, and the other four lines don't change. July 1 is 127 days before the review date, past the 90-day limit. The admin scope isn't flagged, because the standing-access check only looks at standing accounts and this one is just-in-time. The account has the right shape, but one nobody has used for four months should still be disabled until a job needs it. For `stats-consult`, many answers work. For example: the script can't tell whether the consultant still needs the whole `arctic` project or whether the consultant's own laptop is secure. Ask the project lead what the consultant needs, narrow the scope, and set a reminder to review on December 31.
4. (a) **Negligent**: no intent to harm. (b) **Compromised**: a legitimate account under outside control. (c) **Malicious**: deliberate misuse of authorized access.
5. (a) **Volume only**: 40 downloads against Jordan's usual 8 to 15 (the summary's `max/day=15`). Scope is normal (their own `glacier` project), timing is normal (all between 09:00 and 16:00 UTC), there's no upload, and you know of no departure or dispute. (b) **No.** One in-scope spike during working hours is the kind of thing a project start explains. Note what you checked and close it; if it comes back with other signals, raise it through the insider-threat process. Don't ask Jordan or their manager about it yourself. (c) **Least privilege on project folders**: the summary's `outside_projects=859` is the number of tkaur's downloads that need-to-know access would have refused. **Blocking uploads to personal storage** stops the upload, and the `upload` line to `personal-drive.example` at 23:10 on October 31 is the attempt; with the block in place, that attempt would show as a refused upload in whatever enforces it.

## Sources and further reading

Sources and facts checked as of November 5, 2026.

- CISA, [Defining Insider Threats](https://www.cisa.gov/topics/physical-security/insider-threat-mitigation/defining-insider-threats): the definition of insider and insider threat, and the unintentional, intentional, collusive and third-party types.
- CISA, [Insider Threat Mitigation Guide](https://www.cisa.gov/resources-tools/resources/insider-threat-mitigation-guide): building a program with HR, legal and privacy staff, detection and response, and handling departures.
- Ponemon Institute, [Lessons Learned from the 2026 Global Cost of Insider Risks](https://ponemon.org/news-updates/blog/security/lessons-learned-from-the-2026-global-cost-of-insider-risks.html) (May 11, 2026): the 2026 Cost of Insider Risks study, sponsored by DTEX, 354 organizations, and the average numbers of negligent-insider (13.8), malicious-insider (6.3) and credential-theft (5.3) incidents. It's a vendor-sponsored survey of what organizations reported, not a count of all incidents.
- Infosecurity Magazine, [Tesla: Insiders Responsible For Major Data Breach](https://www.infosecurity-magazine.com/news/tesla-insiders-responsible-for/) (August 2023), reporting Tesla's breach notice on the Maine Attorney General's website: Handelsblatt's notification on May 10, 2023, two former employees, 75,735 people affected and the data types. The Maine notice itself was not fetched for this lesson.
- Okta, [Okta Concludes its Investigation Into the January 2022 Compromise](https://www.okta.com/blog/2022/04/okta-concludes-its-investigation-into-the-january-2022-compromise/) (April 20, 2022): the Sitel support engineer's workstation, 25 minutes of control on January 21, 2022, and two customer tenants accessed in the SuperUser application.
- U.S. Senate Committee on Commerce, Science and Transportation, [A "Kill Chain" Analysis of the 2013 Target Data Breach](https://www.commerce.senate.gov/services/files/24d3c229-4f2f-405d-b8db-a3a67f183883) (March 26, 2014): credentials stolen from a refrigeration and HVAC vendor as the entry point.
- Information Commissioner's Office (UK), [Data protection and monitoring workers](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/employment/monitoring-workers/data-protection-and-monitoring-workers/): employers must tell workers about monitoring, check it's necessary and choose the least intrusive means.
- Microsoft Learn, [Advanced threat detection with User and Entity Behavior Analytics (UEBA) in Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/identify-threats-with-entity-behavior-analytics): behavior analytics compares activity with the entity's own history, with peer groups and with organization-wide patterns.
- Further reading: Carnegie Mellon SEI, [Common Sense Guide to Mitigating Insider Threats, Seventh Edition](https://insights.sei.cmu.edu/library/common-sense-guide-to-mitigating-insider-threats-seventh-edition/) (2022).

---

Previous: [Session theft and network interception](12-03_session-theft.md) (Lesson 12.3)

[Module 12 overview](00_Module_overview.md)

Next: [Malware types](12-05_malware-types.md) (Lesson 12.5)

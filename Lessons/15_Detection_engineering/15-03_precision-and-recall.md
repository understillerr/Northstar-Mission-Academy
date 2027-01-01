# Lesson 15.3: Measuring a detection: precision and recall

Module 15: Detection engineering · about 90 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

In 2013, attackers stole payment card data from the luxury retailer Neiman Marcus for months. According to Bloomberg Businessweek's report on the company's internal investigation, their card-stealing software set off alerts on the company's security systems about 60,000 times along the way, because it had to be reinstalled on the registers every day. The systems flagged the behavior as suspicious but didn't recognize the software as malicious, and the attackers had given it a name almost identical to the company's own payment software. Nobody acted on the alerts. The company's spokeswoman explained why: those 60,000 entries, spread over about three and a half months, would have been on average around 1% or less of the daily entries in endpoint protection logs that held tens of thousands of entries every day. That's roughly 570 alert entries a day (60,000 divided by about 105 days) inside a much bigger daily stream.

The detection didn't fail to fire. Measured on its own, it was arguably precise: its alerts pointed at real attacker activity. What failed was everything around it. Each alert was a small slice of a busy log, it described a program that looked like the company's own software, and nobody was working that log as a queue of alerts to investigate. Nobody had measured how often those entries were worth acting on, or whether their volume fit what anyone could review, so in practice they did no more good than no detection at all. "Does the rule catch the attack?" is only half the question. The other half is "when it fires, how often is it right?", and the two pull against each other. This lesson gives you the numbers to measure both, and to choose between them on purpose.

## Before you start

This lesson builds on these:

- True and false positives and negatives, tuning and alert fatigue, from [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6).
- Alert dispositions, from [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4).
- Thresholds and windows, from [Searching and correlating events](15-01_event-search.md) (Lesson 15.1).
- Percentiles and firing rates, from [Baselines, anomalies and measurement](15-02_baselines.md) (Lesson 15.2).

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Build a confusion matrix for a detection from labeled data.
- Calculate precision, recall and the F1 score, and explain what each one tells you.
- Show how raising or lowering a threshold trades recall for precision.
- Explain why a rare attack makes even an accurate detection mostly false positives.
- Explain how honeypots, honeynets, honeyfiles, honeytokens and canary accounts buy high precision at the cost of recall.

## Precision and recall

### The problem

You've written a rule for password guessing. It caught the attack in your test. Is it good? You can't tell from one example. You need to know how many real attacks it would catch out of all the attacks that happen, and how many of its alerts would be real out of all the alerts it raises. Those are two different questions, and a rule can score well on one and badly on the other.

### The confusion matrix

To measure a detection you need **labeled** data: past events or time windows where you know the truth, either because they were investigated or because you planted the attacks yourself ([Testing detections with adversary emulation](15-05_adversary-emulation.md) (Lesson 15.5) covers planting them). [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4)'s dispositions label the alerts that fired, so they give you true positives and false positives. They can't show the attacks a rule never alerted on, so to measure recall you also need attacks found another way, such as an incident investigation, a hunt through old logs or a planted test. Run the rule over the labeled data and sort every case into one of four cells, the outcomes you met in [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6):

| | Rule fired | Rule silent |
| --- | --- | --- |
| **Really an attack** | true positive (TP) | false negative (FN) |
| **Really benign** | false positive (FP) | true negative (TN) |

That table is a **confusion matrix**: a table that counts a detection's true positives, false positives, false negatives and true negatives against labeled data. Every measure below is built from its four numbers.

A benign true positive from [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4) needs a decision. The rule fired on real activity that matched its logic, but the activity was authorized, such as an approved penetration test. In this lesson the label asks one question: is this an attack someone has to respond to? A benign true positive isn't, so it goes in the **Really benign** row and counts as a false positive. Keep a separate count of them too, because the fix is different: an exclusion for the authorized source, not a higher threshold.

### Precision, recall and F1

- **Precision** is the fraction of a detection's alerts that are real attacks: TP divided by (TP + FP). It answers "when it fires, how often is it right?" Low precision means alert fatigue: analysts learn to ignore a rule that's usually wrong, and then miss the time it's right.
- **Recall** is the fraction of real attacks that a detection alerts on: TP divided by (TP + FN). It answers "of the attacks that happened, how many did it catch?" Low recall means missed intrusions. (Recall is also called the true positive rate or detection rate.)
- The **F1 score** is a single number that balances precision and recall: 2 x precision x recall divided by (precision + recall). It's high only when both are high. It's handy for comparing rules, but it hides which one is weak, so always report precision and recall too.

Notice that true negatives appear in neither precision nor recall. In security they're usually enormous (almost everything is benign) and would make any rule look accurate. Accuracy, the number vendors like to quote, is the fraction of all cases a detection got right: (TP + TN) divided by all cases. Because TN is in it, "99% accurate" means little when 99.9% of cases are benign: a rule that never fires scores 99.9%.

### The trade-off

For a threshold rule, the threshold is a dial between the two. Lower it and the rule catches more attacks (recall rises) but also more innocent activity (precision falls). Raise it and the opposite happens. There's no setting that's right in general; the right setting depends on what a miss costs compared with what an analyst's wasted time costs. A rule on domain admin accounts may justify low precision, because missing one attack is catastrophic. A rule across 5,000 laptops at the same precision would bury the SOC. [Automation and SOAR](../14_Logging_SIEM_and_security_operations/14-06_soar.md) (Lesson 14.6)'s automation changes the balance too: a false positive that a playbook closes in seconds with enrichment costs less than one an analyst works by hand.

A practical way to choose is to start from capacity. If two analysts can properly investigate about 20 alerts a day across all rules, and this rule is one of 15, its fair share is about 1.3 alerts a day (20 divided by 15), true and false together. Work out the alerts per day (true plus false) at each threshold, pick the lowest threshold that fits the budget, and write down the recall you're accepting. That written trade-off is what you revisit when the environment changes.

### Base rates

The **base rate** is how common the thing you're detecting is among all the cases a detection examines. A detection's false positive rate is the fraction of benign cases it wrongly fires on: FP divided by (FP + TN). In security, real attacks are rare, and that has a consequence people consistently underestimate: when the base rate is low, even a detection with excellent recall and a tiny false positive rate produces mostly false alarms, simply because there are so many more benign cases for it to be wrong about. Judging a detection by its rates alone and forgetting how rare the attacks are is called the base-rate fallacy. The second worked example shows the numbers.

### Worked example: a threshold sweep

Northstar's SOC labeled a month of 10-minute windows of sign-in activity per user, recording how many failed sign-ins each window held and whether it was investigated as an attack. The counts are made up for this lesson: 4,013 windows, 14 of them attacks. A teaching tool scores the rule "alert when a user has at least N failures in 10 minutes" at several thresholds:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m15lab/precision && cd ~/m15lab/precision
# Write windows.csv: 30 days of 10-minute user windows, counted by number of failed sign-ins, split into benign and attack (sample data)
cat > windows.csv <<'EOF'
failures,benign,attack
1,3100,0
2,520,0
3,180,0
4,95,1
5,44,1
6,25,2
7,12,1
8,8,2
9,5,1
10,4,1
12,3,1
15,2,1
20,1,1
30,0,1
40,0,1
EOF
# Write measure.py: scores a "this many failures or more" rule at each threshold: TP, FP, FN, TN, precision, recall, F1, false alerts a day
cat > measure.py <<'EOF'
#!/usr/bin/env python3
"""Score a threshold rule against labeled data (teaching tool).
windows.csv counts 10-minute user windows by number of failed sign-ins, split by label.
Usage: measure.py windows.csv DAYS THRESHOLD [THRESHOLD ...]"""
import csv, sys

rows = [{k: int(v) for k, v in r.items()} for r in csv.DictReader(open(sys.argv[1]))]
days = int(sys.argv[2])
print('threshold  TP  FP  FN    TN  precision  recall    F1  false alerts/day')
for t in map(int, sys.argv[3:]):
    tp = sum(r['attack'] for r in rows if r['failures'] >= t)
    fp = sum(r['benign'] for r in rows if r['failures'] >= t)
    fn = sum(r['attack'] for r in rows if r['failures'] < t)
    tn = sum(r['benign'] for r in rows if r['failures'] < t)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    print('%9d %3d %3d %3d %5d  %9.3f %7.3f %5.3f  %16.1f' % (
        t, tp, fp, fn, tn, precision, recall, f1, fp / days))
EOF
# Score thresholds 3, 5, 8 and 12 over the 30 days
python3 measure.py windows.csv 30 3 5 8 12
```

```text
threshold  TP  FP  FN    TN  precision  recall    F1  false alerts/day
        3  14 379   0  3620      0.036   1.000 0.069              12.6
        5  13 104   1  3895      0.111   0.929 0.198               3.5
        8   9  23   5  3976      0.281   0.643 0.391               0.8
       12   5   6   9  3993      0.455   0.357 0.400               0.2
```

How measure.py works: `csv.DictReader` ([Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3)) reads each line of windows.csv as a dictionary keyed by the header row, and the dictionary comprehension `{k: int(v) for k, v in r.items()}` builds a new dictionary with every value turned from text into an integer, so the counts can be added. `map(int, sys.argv[3:])` turns each threshold you typed after the number of days into an integer. Each `sum(... for r in rows if ...)` adds up one column over the rows that meet a condition: TP adds the attack counts of every row with at least t failures. A line such as `tp / (tp + fp) if tp + fp else 0.0` is a conditional expression: it divides only when the bottom isn't zero (a threshold above every count raises no alerts at all) and gives 0.0 otherwise, instead of crashing. In the format string, `%9.3f` prints a float 9 characters wide with 3 decimals and `%5d` prints an integer 5 characters wide, which keeps the columns lined up.

Two teaching shortcuts to know about. The tool treats every window that meets the threshold as exactly one alert, so false alerts per day is simply FP divided by the number of days. A real SIEM rule over a sliding window can fire several times for one burst unless you group or suppress repeats, so count alerts the way your SIEM actually raises them. And these labels are made up and complete; real labels come from investigations and are never perfect.

The picture sets out threshold 8's row as a confusion matrix, with precision and recall worked out from its cells.

![The confusion matrix for the rule at threshold 8 on Northstar's 4,013 labeled windows. Rule fired on a real attack: 9 true positives. Rule silent on a real attack: 5 false negatives. Rule fired on benign activity: 23 false positives. Rule silent on benign activity: 3,976 true negatives. Precision is 9 divided by 9 plus 23, 0.281; recall is 9 divided by 9 plus 5, 0.643. The true negatives appear in neither.](assets/15-03-confusion-8.svg)

Read it as a set of choices, not a right answer:

- **Threshold 3** catches all 14 attacks, but only 3.6% of its alerts are real: about 13 false alerts a day for a two-person SOC. At that volume analysts stop reading this rule's alerts, and that's how a real one gets missed.
- **Threshold 5** misses one attack and raises 3.5 false alerts a day. One alert in nine is real.
- **Threshold 8** cuts false alerts to under one a day, at the cost of missing 5 of 14 attacks.
- **Threshold 12** is the most precise, and the F1 score barely changes from threshold 8, but it misses most attacks. The F1 score alone would hide that.

No threshold gives both high precision and high recall, because failure counts alone can't separate attacks from people who mistype their password. Changing the threshold only slides along the trade-off. To get better on both at once you need a better signal, such as [Searching and correlating events](15-01_event-search.md) (Lesson 15.1)'s failures followed by a success from the same source. That's what Mission 15 asks you to build and measure.

### Worked example: the base rate

Suppose a much better detection: it catches 90% of attacks and fires wrongly on only 1% of benign windows. Here it is applied where attacks are rare (10 in 10,000 windows) and where they're common (1,000 in 10,000):

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/precision
# Run the Python below: the same detector where attacks are rare and where they are common, and the precision of each
python3 - <<'EOF'
# The same detector quality, applied where attacks are rare and where they are common.
recall, false_positive_rate = 0.90, 0.01
for windows, attacks in [(10000, 10), (10000, 1000)]:
    benign = windows - attacks
    tp = recall * attacks
    fp = false_positive_rate * benign
    print('%5d attacks in %d windows: %6.1f true alerts, %6.1f false alerts, precision %.3f' % (
        attacks, windows, tp, fp, tp / (tp + fp)))
EOF
```

```text
   10 attacks in 10000 windows:    9.0 true alerts,   99.9 false alerts, precision 0.083
 1000 attacks in 10000 windows:  900.0 true alerts,   90.0 false alerts, precision 0.909
```

Same detector, same 1% false positive rate. Where attacks are common, 91% of its alerts are real. Where they're rare, which is the normal case in security, only 8% are: about 11 false alerts for every true one. Nothing about the rule changed; only the base rate did. This is why a vendor's "99% accurate" claim tells you almost nothing until you know how rare the thing it detects is in your environment, and why the false positive rate has to be tiny for rare-event detections to be usable.

### Deception: watch where nobody should be

The base rate is why most detections fight false positives: they watch places full of legitimate activity. Deception turns that around. NIST SP 800-53 control SC-26, Decoys, describes components placed in a system specifically to be the target of attacks, so that the organization can detect, deflect and analyze them. Because nothing legitimate is supposed to touch a decoy, almost every touch is worth an alert.

- A **honeypot** is, in the definition NIST's glossary takes from RFC 4949, a system or system resource designed to be attractive to intruders: for example, a file server that no business process uses.
- A **honeynet** is a network of decoys: several hosts that look like a real environment. SC-26 lists honeypots and honeynets as decoys, and MITRE D3FEND calls the idea a decoy environment, hosts and networks for deceiving an attacker. NIST SP 800-160 Vol. 2 warns that a deception network takes ongoing effort to keep current.
- A **honeyfile** is a decoy file, such as `passwords-2026.xlsx` on a file share, that nobody has a reason to open, so any read of it is worth an alert. D3FEND's name for it is a decoy file: a file created to deceive an adversary.
- A **honeytoken** is a decoy piece of data rather than a whole system: a credential, an API key or a record that no real process uses, so any use of it means someone found it where they shouldn't have. SP 800-160 Vol. 2 lists false ("canary") credentials and tokens, such as honeytokens, among its ways to deceive an adversary.
- A **canary account** is a decoy user account that no person or service signs in with. Microsoft Defender for Identity calls these honeytoken accounts: decoy accounts left unused but given an attractive name, such as SQL-Admin, so that any authentication from one raises an alert.

In confusion-matrix terms, a decoy keeps the false positive cell close to zero, so its precision is very high. Its recall is low: it catches only the attackers who happen to touch it, and says nothing about the ones who don't. A decoy adds a high-confidence signal next to the detections on real systems; it never replaces them.

Close to zero is not zero. Microsoft's alert list includes "Honeytoken was queried via LDAP", and Microsoft notes that LDAP is used for both legitimate and malicious purposes to query Active Directory, so an inventory or audit tool that reads every account can touch the canary account too. Treat that the way the confusion matrix section treated a benign true positive: label it, and add a narrow, recorded exclusion for the known tool, not a blanket one. An authorized penetration test that finds the decoy is a benign true positive as well. SC-26 adds two cautions. A decoy that attracts malicious code needs isolation, so that the code can't spread to real systems, and some uses of decoys may need advice from the organization's legal counsel before they are deployed.

### Check your understanding

1. A rule raised 40 alerts last month. Investigation found 8 were real attacks, and a later review found 2 more attacks it didn't alert on. Calculate its precision and recall.
2. Why don't true negatives appear in precision or recall, and why is that useful in security?
3. Your detection's false positive rate is 0.5%, it watches 200,000 events a day, and about 2 a day are attacks. Roughly what will its precision be, and what does that mean for the SOC?

## Common mistakes

**Reporting accuracy.** When almost everything is benign, a rule that never fires is "99.9% accurate". Report precision and recall.

**Testing only on attacks.** A rule that catches your test attack has shown recall on one case and nothing about precision. Run it over benign data too, ideally a full week or month of real events.

**Tuning only for fewer alerts.** Raising a threshold always reduces alerts. Check what it does to recall before you celebrate. [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6) defined tuning as reducing false positives without creating false negatives, and only measurement shows whether you did.

**Trusting unlabeled data.** Precision and recall are only as good as the labels. If past alerts were closed without investigation, your "benign" column may hide attacks. Use investigated dispositions, or planted attacks with known answers.

**Ignoring the base rate.** A false positive rate that sounds small multiplied by millions of benign events is still a flood. Always convert rates into alerts per day.

## Try it

This exercise takes about 35 minutes. Every part runs in `~/m15lab/precision` as your ordinary user and needs `windows.csv` and `measure.py` from the first worked example. If either is missing (for example in a fresh lab guest), run that worked example's whole block again: it recreates the folder and both files. Nothing here needs sudo, an install or the internet.

**Part 1: Score the in-between thresholds**

Purpose: see the trade-off at the thresholds the worked example skipped.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/precision
# Score thresholds 4, 6, 7 and 10
python3 measure.py windows.csv 30 4 6 7 10
```

Expected: the same columns as the worked example, one row each for thresholds 4, 6, 7 and 10. Precision rises and recall falls as the threshold goes up. Then answer: which threshold would you choose for Northstar's two-person SOC, and what would you tell Pat Walsh (`pwalsh`), the security lead, you're giving up?

If it differs: `No such file or directory` means you're in the wrong folder or the files are missing; recreate them as described above. `ValueError: invalid literal for int` means windows.csv was changed by hand (a stray space or a blank line); recreate it.

**Part 2: Ten times the benign traffic**

Purpose: see what a lower base rate does to the same rule, with the same attacks.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/precision
# Copy the data with ten times as many benign windows (header kept), then score thresholds 5, 8 and 12 on it
awk -F, 'NR == 1 {print; next} {print $1 "," $2 * 10 "," $3}' windows.csv > windows-10x.csv && python3 measure.py windows-10x.csv 30 5 8 12
```

What the awk program does, piece by piece. `-F,` tells awk the fields on each line are separated by commas, so `$1`, `$2` and `$3` are the failures, benign and attack columns. `NR` is the number of the line awk is reading, so `NR == 1 {print; next}` prints the header line unchanged and `next` skips straight to the following line. Every other line reaches `{print $1 "," $2 * 10 "," $3}`, which prints the failures, a comma, the benign count times ten, a comma and the attack count: awk joins items written side by side into one piece of text, and does the multiplication first. `>` saves the result in windows-10x.csv, and `&&` runs measure.py only if awk succeeded. On Ubuntu 24.04, which program answers to `awk` depends on the image. WSL2 and the server image install both GNU Awk and mawk, and `awk` runs GNU Awk. The desktop image installs only mawk. Both print the same file for this program (checked with mawk 1.3.4 and GNU Awk 5.2.1).

Expected: three rows. TP, FN and recall match the worked example at thresholds 5, 8 and 12; FP, TN and false alerts per day are ten times bigger. Then answer: what happens to precision and to false alerts per day?

If it differs: `awk: syntax error` usually means a quote was lost when copying; the whole awk program must sit inside one pair of single quotes. If measure.py reports `ValueError`, look at the first lines of windows-10x.csv with `head -3 windows-10x.csv`; the header must still read `failures,benign,attack`.

**Part 3: The vendor's "99% accurate"**

Purpose: see why accuracy is the wrong number to buy a detection on.

A vendor says its detection is "99% accurate": it catches 95% of attacks and fires wrongly on 0.5% of benign windows. Apply those rates to Northstar's month from the first worked example (4,013 windows, 14 of them attacks, 30 days).

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/precision
# Run the Python below: true and false alerts, precision, accuracy and false alerts a day for a vendor's claimed detector
python3 - <<'EOF'
recall, false_positive_rate = 0.95, 0.005
windows, attacks, days = 4013, 14, 30
benign = windows - attacks
tp = recall * attacks
fp = false_positive_rate * benign
print('%.1f true alerts, %.1f false alerts, precision %.3f, accuracy %.3f, %.2f false alerts/day' % (
    tp, fp, tp / (tp + fp), (tp + benign - fp) / windows, fp / days))
EOF
```

The accuracy line uses the definition from the precision section: true negatives are the benign windows it didn't fire on, `benign - fp`, so `(tp + benign - fp) / windows` is (TP + TN) divided by all windows.

Expected: one line giving true alerts, false alerts, precision, accuracy and false alerts per day. Then explain to a manager, in two sentences, why "99% accurate" isn't enough to decide whether to buy it, and which two numbers you'd ask for instead.

If it differs: `IndentationError` means the Python lines were pasted with spaces in front of them; every line between the two `EOF` markers must start at the left edge.

**Part 4: Make the call: which threshold ships**

Purpose: practice the decision a detection engineer actually makes, using the capacity budget from the trade-off section: about 1.3 alerts a day for this rule (20 a day shared by 15 rules), true and false together.

Do: this short script prints the total alerts per day at every threshold from 4 to 12, whether that fits the budget, and how many of the 14 attacks each threshold misses. `range(4, 13)` gives the whole numbers 4 to 12, `'yes' if per_day <= budget else 'no'` is a conditional expression like the ones in measure.py, and `%11s` prints text 11 characters wide.

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/precision
# Run the Python below: for thresholds 4 to 12, alerts a day against the team's alert budget, and attacks missed
python3 - <<'EOF'
import csv
rows = [{k: int(v) for k, v in r.items()} for r in csv.DictReader(open('windows.csv'))]
days, budget = 30, 20 / 15
total_attacks = sum(r['attack'] for r in rows)
print('threshold  alerts/day  fits budget  attacks missed')
for t in range(4, 13):
    tp = sum(r['attack'] for r in rows if r['failures'] >= t)
    fp = sum(r['benign'] for r in rows if r['failures'] >= t)
    per_day = (tp + fp) / days
    fits = 'yes' if per_day <= budget else 'no'
    print('%9d  %10.2f  %11s  %14d' % (t, per_day, fits, total_attacks - tp))
EOF
```

```text
threshold  alerts/day  fits budget  attacks missed
        4        7.10           no               0
        5        3.90           no               1
        6        2.40           no               2
        7        1.50           no               4
        8        1.07          yes               5
        9        0.73          yes               7
       10        0.53          yes               8
       11        0.37          yes               9
       12        0.37          yes               9
```

Expected: nine rows, with alerts per day falling as the threshold rises, and "no" in the fits column for the low thresholds. Find the lowest threshold marked "yes". Then write a three-sentence decision note to the SOC lead: the threshold you'll ship, the recall you're accepting (how many of last month's 14 attacks it would have missed), and what would make you measure the rule again.

If it differs: if every row says "no" or every row says "yes", check that windows.csv is the original file from the first worked example, not windows-10x.csv.

**Part 5: Where a benign true positive goes**

Purpose: label a benign true positive and see what it does to the numbers.

During the month, Northstar's authorized penetration test ran password guessing against a test account. Two of its 10-minute windows held 15 failures each, the rule fired on both, and triage closed both as benign true positives. Those two windows aren't in windows.csv yet. This `sed` command copies windows.csv to a new file and changes the 15-failure row from 2 benign windows to 4 (`s/old/new/` replaces text, and `^` and `$` anchor the pattern to the whole line). `grep` then shows the changed row, and measure.py scores the new file.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m15lab/precision
# Copy the data with the row for 15 failures changed from 2 benign to 4 benign windows
sed 's/^15,2,1$/15,4,1/' windows.csv > windows-btp.csv
# Show the changed row
grep '^15,' windows-btp.csv
# Score thresholds 8 and 12 on the changed data
python3 measure.py windows-btp.csv 30 8 12
```

```text
15,4,1
threshold  TP  FP  FN    TN  precision  recall    F1  false alerts/day
        8   9  25   5  3976      0.265   0.643 0.375               0.8
       12   5   8   9  3993      0.385   0.357 0.370               0.3
```

Expected: `grep` shows the 15-failure row with 4 in the benign column. Compared with the worked example, FP is 2 higher at thresholds 8 and 12, and TP and recall don't change. Then answer: which row of the confusion matrix do the two test windows belong in, and what's the right fix: a higher threshold or something else?

If it differs: if `grep` still shows `15,2,1`, the pattern didn't match, usually because windows.csv was saved with Windows line endings by an editor; recreate it with the first worked example's block and run this part again.

## Summary

- Measuring a detection needs labeled data: investigated dispositions or planted attacks.
- A confusion matrix counts true positives, false positives, false negatives and true negatives.
- Precision is how often an alert is real; recall is how many real attacks are caught; F1 balances the two but hides which is weak.
- A threshold trades recall for precision. Getting better at both needs a better signal, not a different threshold.
- When attacks are rare (a low base rate), even an accurate detection produces mostly false positives. Convert rates into alerts per day.
- Decoys (honeypots, honeynets, honeyfiles, honeytokens and canary accounts) watch where nothing legitimate should happen: very high precision, low recall, and a known tool or test still needs a recorded exclusion.

### Key terms

- **Confusion matrix:** A table that counts a detection's true positives, false positives, false negatives and true negatives against labeled data.
- **Precision:** The fraction of a detection's alerts that are real attacks: TP / (TP + FP).
- **Recall:** The fraction of real attacks that a detection alerts on: TP / (TP + FN).
- **F1 score:** A single measure combining precision and recall: 2 x precision x recall / (precision + recall).
- **Base rate:** How common the thing being detected is among all the cases a detection examines.
- **Honeypot:** A system or system resource designed to be attractive to intruders, so that any use of it can be detected and studied.
- **Honeynet:** A network of decoy hosts that looks like a real environment.
- **Honeyfile:** A decoy file that no legitimate user or process opens, so any read of it is an alert.
- **Honeytoken:** A decoy piece of data, such as a credential, key or record, that no real process uses, so any use of it is an alert.
- **Canary account:** A decoy user account that nobody signs in with, so any authentication or query against it is an alert.

## Check your answers

1. TP = 8, FP = 40 - 8 = 32, FN = 2. **Precision = 8 / 40 = 0.20; recall = 8 / (8 + 2) = 0.80.** It catches most attacks, but four of every five alerts are false.
2. **Because true negatives are almost everything in security,** benign events vastly outnumber attacks. Including them would make any rule look nearly perfect. Precision and recall look only at the alerts and the real attacks, which is what an analyst experiences.
3. **About 0.5% of 200,000 is 1,000 false alerts a day against at most 2 true ones, so precision is about 0.2%.** The SOC would see roughly 500 false alerts for every real one: an unusable detection unless something else narrows it.

**Try it answers.**

1. The real run printed: threshold 4, precision 0.066 and recall 1.000 with 6.6 false alerts a day; 6, 0.167 and 0.857 with 2.0 a day; 7, 0.222 and 0.714 with 1.2 a day; 10, 0.375 and 0.429 with 0.3 a day. Against the budget from the trade-off section (about 1.3 alerts a day for this rule, true and false together), 6 is well over and 7 is just over: 1.2 false alerts plus about 0.3 true ones (10 true positives over 30 days). Part 4 finishes the choice. The honest message to Pat: **"the lowest threshold that fits our analysts' time, 8, would have missed 5 of the 14 attacks we saw last month, so we also need a better signal (failures then success) rather than only a threshold."**
2. The real run printed: threshold 5, precision 0.012 with 34.7 false alerts a day; 8, 0.038 with 7.7; 12, 0.077 with 2.0. **Recall is unchanged (same attacks), false alerts per day rise exactly tenfold, and precision falls sharply: about ninefold at threshold 5 (0.111 to 0.012), sevenfold at 8 and sixfold at 12.** Precision falls by less than ten because only the false positives grew; the true positives stayed the same. The same rule that was tolerable at Northstar's size would be unusable at ten times the size: the base rate fell.
3. The real run printed `13.3 true alerts, 20.0 false alerts, precision 0.399, accuracy 0.995, 0.67 false alerts/day`. **The vendor's rates really are "99% accurate" here (0.995), yet three of every five alerts would be false,** about one every day and a half on top of the existing load, because 14 attacks hide among 3,999 benign windows. A good two-sentence answer: "Almost everything a detection looks at is harmless, so a rule that never fires is already 99% 'accurate'. What we need is how many real attacks it catches (recall) and how many of its alerts would be real in our environment (precision), tested on our own data and converted into alerts per day."
4. Working it by hand from windows.csv: threshold 7 gives 45 alerts in 30 days (1.50 a day), over the budget of about 1.33; threshold 8 gives 32 (1.07 a day) and is the lowest that fits, missing 5 attacks; 9 gives 0.73 a day and misses 7; 10 gives 0.53 and misses 8; 11 and 12 both give 0.37 and miss 9 (no window has exactly 11 failures). The real run printed the same table. **Ship threshold 8 and write down the recall you're accepting: 9 of 14, 0.643.** A good note: "We're shipping the password-guessing rule at 8 failures in 10 minutes, about one alert a day. Last month it would have missed 5 of 14 attacks, so we're building the failures-then-success correlation next. We'll measure it again if sign-in volume or the number of analysts changes."
5. Working it by hand: at threshold 8, TP 9 and FP 25 (23 plus the 2 test windows), precision 9 / 34 = 0.265; at threshold 12, TP 5 and FP 8, precision 5 / 13 = 0.385. Recall doesn't change, because no attack was added. The real run printed the same numbers. **The two windows are benign true positives: the rule did its job, but nobody has to respond, so they go in the Really benign row and count as false positives.** The fix isn't a higher threshold, which would cost recall; it's an exclusion for the authorized test's source while the test runs, recorded so that it's removed afterward.

## Sources and further reading

Sources and facts checked as of November 5, 2026. The deception sources (SP 800-53 SC-26, SP 800-160 Vol. 2, the NIST glossary, MITRE D3FEND and Microsoft Defender for Identity) were added and checked on November 28, 2026.

- ESET WeLiveSecurity, [Neiman Marcus attackers set off 60,000 alerts, but went unnoticed](https://www.welivesecurity.com/2014/02/23/neiman-marcus-attackers-set-off-60000-alerts-but-went-unnoticed) (February 23, 2014), reporting Bloomberg Businessweek's account of the internal investigation and the spokeswoman's "1% or less" statement. The original, Bloomberg Businessweek, [Neiman Marcus Hackers Set Off 60,000 Alerts While Bagging Credit Card Data](https://www.bloomberg.com/bw/articles/2014-02-21/neiman-marcus-hackers-set-off-60-000-alerts-while-bagging-credit-card-data) (February 21, 2014), is for subscribers.
- NIST, [SP 800-53 Rev. 5 control catalog](https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json) (the OSCAL catalog, read November 28, 2026): SC-26 Decoys, its statement (components designed to be the target of attacks for detecting, deflecting and analyzing them) and guidance (honeypots, honeynets or deception nets; isolation; consulting the general counsel).
- NIST, [SP 800-160 Vol. 2 Rev. 1, Developing Cyber-Resilient Systems](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-160v2r1.pdf) (December 2021): the Deception technique, Disinformation (false "canary" credentials and tokens such as honeytokens; decoy accounts and credentials) and Misdirection (honeypots, honeynets or decoy files; a deception network needs ongoing effort to keep current).
- NIST CSRC glossary, [honeypot](https://csrc.nist.gov/glossary/term/honeypot): the definition from CNSSI 4009-2022, taken from RFC 4949.
- MITRE D3FEND, [Decoy File (D3-DF)](https://d3fend.mitre.org/technique/d3f:DecoyFile/), [Decoy User Credential (D3-DUC)](https://d3fend.mitre.org/technique/d3f:DecoyUserCredential/) and [Decoy Environment (D3-DE)](https://d3fend.mitre.org/technique/d3f:DecoyEnvironment/) (definitions read from the D3FEND API on November 28, 2026).
- Microsoft Learn, [Entity tags in Microsoft Defender for Identity](https://learn.microsoft.com/en-us/defender-for-identity/entity-tags) (page dated July 2, 2026): honeytoken accounts as traps, and any sign-in from one triggers an alert; [Microsoft Defender for Identity classic alerts](https://learn.microsoft.com/en-us/defender-for-identity/alerts-mdi-classic) (page dated November 16, 2026): "Honeytoken authentication activity" (decoy accounts left unused with an attractive name, for example SQL-Admin) and "Honeytoken was queried via LDAP" (LDAP used for both legitimate and malicious purposes).
- Google, [Machine Learning Crash Course: Classification: accuracy, recall, precision, and related metrics](https://developers.google.com/machine-learning/crash-course/classification/accuracy-precision-recall): the definitions of accuracy, recall (true positive rate), false positive rate and precision, and why accuracy misleads on imbalanced data.

---

Previous: [Baselines, anomalies and measurement](15-02_baselines.md) (Lesson 15.2)

[Module 15 overview](00_Module_overview.md)

Next: [Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4)

# Lesson 28.4: Assessing your own competence

Module 28: Professional practice and portfolio · about 85 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

In June 2023, NIST published NIST IR 8355, "NICE Framework Competency Areas: Preparing a Job-Ready Cybersecurity Workforce." It describes groups of related knowledge and skill statements that describe capability in one domain of security work. The point for this lesson is how those groups are used: they "provide a means of assessing or demonstrating a learner's capabilities in the domain," and NIST describes them as supporting an "assessment-based approach to determine capabilities." The report planned a proficiency scale for later. In January 2026 NIST published a page that maps the NICE Framework's work roles to the seven SFIA Levels of Responsibility. SFIA judges a level by the impact a person has at work, and it stresses practical skills and work experience over academic knowledge or time in the field alone.

So the field's own vocabulary treats competence as something shown and checked, not something declared. That matters because people are not reliable judges of their own skill. A 2004 review in Psychological Science in the Public Interest found that the correlation between self-ratings of skill and actual performance is "moderate to meager" in many domains, and that employees tend to overestimate their skill. A correlation is a number that says how closely two measurements rise and fall together: near 1, people who rate themselves higher reliably perform better; near 0, a self-rating tells you almost nothing about performance. "Moderate to meager" sits in between, closer to the bottom.

Sam Example (FAKE) has finished this course and believes they are good at log triage. This lesson turns that belief into evidence, scores it against a rubric, has two other people score it, and ranks the gaps into a short plan.

## Before you start

- Recall the NICE Framework, Work roles and the job families from [Security roles and career paths](../01_Security_orientation/01-02_careers.md) (Lesson 1.2). This lesson uses the SOC analyst and GRC analyst families as targets and does not repeat that lesson's job-market figures.
- Recall Evidence, Observation and Reproducibility from [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5), and the write-up habits from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6).
- Recall the organizational sense of Self-assessment from [Security frameworks](../27_Governance_risk_and_compliance/27-04_security-frameworks.md) (Lesson 27.4): an organization grading itself is a claim, not proof. The same holds for a person.
- The skill Sam assesses is from [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4); the evidence items are the kind you collected in [Building a portfolio](28-03_portfolio.md) (Lesson 28.3).
- Work as an ordinary user with Python 3 only. Any Ubuntu 24.04 works: WSL2, a VM or a native install. Tested on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1) with Python 3.12.3; every output below was confirmed there on November 13, 2026. No installs, no network, no git.

Every learner, reviewer, score, evidence item and target profile here is made up and labeled FAKE. The NIST, OPM and research sources are real. The scripts are teaching models, not a validated test.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

**If you have not read one of these, this is enough to start:**

- [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4): Triage is the quick first assessment of an alert: is it real, what does it affect, how urgent is it, and what happens next? You close it with a recorded reason, keep investigating, or escalate it.

## What you'll be able to do

- Sort the evidence for one skill into explain, perform, debug and document, and name what is missing.
- Write a rubric whose every level names something a reviewer can check, and show why a vague one fails.
- Compare two independent reviewers' scores with your own, and say what the agreement numbers do and do not prove.
- Rank skill gaps for a target role into a short list of learning priorities, each with the next piece of evidence it should produce.

## Explain, perform, debug and document

### The problem

Sam's notes say "log triage: strong." Asked why, Sam lists a lab, a webinar and a feeling of being comfortable with SIEM searches. None of that tells a reviewer what Sam can actually do, and it does not tell Sam what to practice next.

### Four kinds of evidence

NIST IR 8355 defines a **competency area** as "a cluster of related Knowledge and Skill statements that correlates with one's capability to perform Tasks in a particular domain." This course uses smaller skills such as log triage, which would sit inside one of NICE's Competency Areas. The idea carries over: ask what showing the capability would look like.

For any security skill, four kinds of evidence answer different questions:

- Explain: can you say why, in your own words, and answer follow-up questions? That shows the model in your head, not that you can do the work under pressure.
- Perform: can you do the task on a realistic input, within a time limit, more than once? One success can be luck, so the course asks for two.
- Debug: can you find and fix it when it goes wrong? A triage query that silently misses events tests whether you understand how the thing works, not only the happy path. Labs that work on the first try never ask for this, so it is easy to lack.
- Document: can you leave a record someone else can check and reproduce? This is Reproducibility from [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5) applied to your own skill.

The kinds do not substitute for each other.

### What counts as evidence

[Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5) defined evidence as information that makes a hypothesis more or less likely. Here the hypothesis is "Sam can triage alerts," and the test is whether someone else can check the item. A decisions file scored against an answer key counts. A closure note a reviewer can read counts. "Watched a webinar" is an activity: it may have helped, but it shows nothing about what Sam can now do. "Comfortable with SIEM queries" is a self-report, the very thing being tested.

The course's advice: keep a dated evidence log per skill, with the artifact's location and whether another person could check it. List activities and self-reports too, so you can see how much of your confidence rests on them, but do not count them. A missing kind is an evidence gap: an unknown to test, not proof you cannot do it.

### Worked example: sort Sam's evidence

`evidence-sam-FAKE.csv` holds six FAKE entries for log triage, dated March 2 to 10, 2027. `evidence.py` sorts them by kind, counts only items marked checkable by others, compares each count with the minimum (two for perform, one for the rest) and prints the gaps.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m28lab/self-assessment if it is not there yet and work in it
mkdir -p ~/m28lab/self-assessment && cd ~/m28lab/self-assessment
# Write Sam's FAKE evidence log: date, skill, dimension, what was done, and whether someone else can check it
cat > evidence-sam-FAKE.csv <<'EOF'
id,date,learner,skill,kind,artifact,checkable_by_others
E-01,2027-03-02,Sam Example (FAKE),log-triage,explain,Explained the four triage questions to a peer and answered 3 follow-up questions; peer feedback in ev/E-01.txt,yes
E-02,2027-03-03,Sam Example (FAKE),log-triage,perform,Triaged 12 FAKE alerts from the Module 14 lab queue; decision and evidence per alert in ev/E-02.csv,yes
E-03,2027-03-05,Sam Example (FAKE),log-triage,perform,Timed run: 20 FAKE alerts in 30 minutes; 18 of 20 matched the answer key (ev/E-03.csv),yes
E-04,2027-03-06,Sam Example (FAKE),log-triage,explain,Watched a vendor webinar on SIEM searches,no
E-05,2027-03-08,Sam Example (FAKE),log-triage,document,Closure note for FAKE alert A-17 (ev/E-05.md),yes
E-06,2027-03-10,Sam Example (FAKE),log-triage,perform,Self-report: comfortable writing SIEM queries,no
EOF
# Write evidence.py: sorts one skill's evidence into explain, perform, debug and document and prints the gaps
cat > evidence.py <<'EOF'
"""Sort one skill's FAKE evidence log into explain, perform, debug and document, and print the gaps.
Only evidence someone else can check counts; activities and self-reports are listed but not counted."""
import csv, sys
KINDS = ['explain', 'perform', 'debug', 'document']
NEED = {'explain': 1, 'perform': 2, 'debug': 1, 'document': 1}  # perform twice: one success can be luck
rows = sorted(csv.DictReader(open(sys.argv[1], newline='')), key=lambda r: r['id'])
print('Evidence log: %s, skill %s, as of 2027-03-15' % (rows[0]['learner'], rows[0]['skill']))
gaps = []
for k in KINDS:
    ok = [r['id'] for r in rows if r['kind'] == k and r['checkable_by_others'] == 'yes']
    other = [r['id'] for r in rows if r['kind'] == k and r['checkable_by_others'] != 'yes']
    line = '%-9s %d checkable (need %d)' % (k, len(ok), NEED[k])
    if ok:
        line += '  ' + ' '.join(ok)
    if len(ok) < NEED[k]:
        line += '  GAP'
        gaps.append(k)
    if other:
        line += '  | not counted: ' + ' '.join(other)
    print(line)
for r in rows:
    if r['kind'] not in KINDS:
        print('unknown kind %r in %s' % (r['kind'], r['id']))
print('gaps:', ', '.join(gaps) if gaps else 'none')
EOF
# Sort Sam's evidence and print the gaps
python3 evidence.py evidence-sam-FAKE.csv
)
```
```text
Evidence log: Sam Example (FAKE), skill log-triage, as of 2027-03-15
explain   1 checkable (need 1)  E-01  | not counted: E-04
perform   2 checkable (need 2)  E-02 E-03  | not counted: E-06
debug     0 checkable (need 1)  GAP
document  1 checkable (need 1)  E-05
gaps: debug
```

Explain and document are covered by one item each, and perform by two, E-02 and E-03 (the timed run scored 18 of 20 against the key). Two items were set aside: E-04, the webinar, and E-06, the self-report. Debug has nothing at all, which is why the script printed `GAP` and `gaps: debug`. Sam has never shown what happens when triage goes wrong, and "log triage: strong" hid that.

### Check your understanding

1. Sam asks why E-06, "comfortable writing SIEM queries," is listed but marked `no` and not counted. Explain both to them.
2. Sam explains triage clearly and fluently in a mock interview. Explain to them which question that answers and which it leaves open.

## Evidence-based rubrics

### The problem

Sam's evidence log shows what exists, not how good it is: twenty alerts at 90 percent beats five alerts with no key. To compare evidence or learners, you need defined levels.

### Rubrics and levels

A **proficiency level** is a named step on a scale that describes how well someone can do something. NIST's SFIA-based scale describes workplace impact for whole roles. OPM's structured-interview guide (2008), written for interview rating scales, asks for at least three proficiency levels, aiming for five to seven, each with example behaviors that "clearly differentiate between proficiency levels."

A **rubric** is a scoring guide that lists the dimensions being judged and describes every level of each dimension. Here the dimensions are explain, perform, debug and document, and the levels run from 0 (no checkable evidence) to 3. That is the course's choice for one narrow skill: three named levels meet OPM's minimum, and a finer scale only helps if reviewers can actually tell the extra levels apart.

The weak point of most rubrics is the level text. "Good understanding" and "strong understanding" describe how the scorer feels, so two scorers can read the same work and pick different levels, and every learner can honestly rate themselves at the top. An **evidence-based rubric** is a rubric whose every level names observable evidence a reviewer can check: a count, a time limit, an accuracy against a key, a second data set, a note someone else reproduced. Judgment does not disappear; it moves into the thresholds, where it is written down and can be argued with.

Each level should name something observable, with a number when one fits (15 alerts, 80 percent, 2 faults), and include the level below it. If nobody could tell two levels apart on the same evidence, merge them.

### Worked example: score two learners

`rubric-triage-FAKE.json` is the course's evidence-based rubric for log triage. `observations-FAKE.json` holds FAKE counts for Sam, taken from the evidence log, and for a second FAKE learner, Kai Example (FAKE). Both rate themselves 3 in every dimension. `score.py` awards a level only when every requirement of that level, and of every level below it, is met: it stops at the first level it cannot award and prints what that level needs.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the self-assessment lab folder ~/m28lab/self-assessment
cd ~/m28lab/self-assessment
# Write the FAKE triage rubric: what each level requires, for each dimension
cat > rubric-triage-FAKE.json <<'EOF'
{
 "about": "Course rubric (FAKE) for log triage, evidence-based: every level names something a reviewer can check",
 "dimensions": {
  "explain": [
   {"level": 1, "text": "explained the triage steps to a reviewer", "requires": {"explained_to_reviewer": 1}},
   {"level": 2, "text": "and answered 2 follow-up questions correctly", "requires": {"explained_to_reviewer": 1, "followups_correct": 2}},
   {"level": 3, "text": "and explained when the usual rule does not apply", "requires": {"explained_to_reviewer": 1, "followups_correct": 2, "explained_exception": 1}}
  ],
  "perform": [
   {"level": 1, "text": "triaged 5 alerts with a decision per alert", "requires": {"alerts_triaged": 5}},
   {"level": 2, "text": "15 or more alerts, timed, 80 percent or better against a key", "requires": {"alerts_triaged": 15, "timed_runs": 1, "accuracy_pct": 80}},
   {"level": 3, "text": "level 2 again on a second, different data set", "requires": {"alerts_triaged": 15, "timed_runs": 1, "accuracy_pct": 80, "datasets": 2}}
  ],
  "debug": [
   {"level": 1, "text": "fixed a broken triage query or script", "requires": {"faults_fixed": 1}},
   {"level": 2, "text": "fixed 2 faults and wrote the root cause", "requires": {"faults_fixed": 2, "root_causes_written": 1}},
   {"level": 3, "text": "found a fault nobody pointed out", "requires": {"faults_fixed": 2, "root_causes_written": 1, "faults_found_unaided": 1}}
  ],
  "document": [
   {"level": 1, "text": "wrote a closure note", "requires": {"notes_written": 1}},
   {"level": 2, "text": "a reviewer checked a note against the evidence", "requires": {"notes_written": 1, "notes_reviewed": 1}},
   {"level": 3, "text": "someone else reproduced the result from a note alone", "requires": {"notes_written": 1, "notes_reviewed": 1, "notes_reproduced": 1}}
  ]
 }
}
EOF
# Write the FAKE observations of two learners
cat > observations-FAKE.json <<'EOF'
{
 "note": "FAKE learners and FAKE counts taken from their evidence logs, as of 2027-03-15",
 "learners": {
  "Sam Example (FAKE)": {"self_rating": 3, "facts": {
    "explained_to_reviewer": 1, "followups_correct": 3, "explained_exception": 0,
    "alerts_triaged": 32, "timed_runs": 1, "accuracy_pct": 90, "datasets": 1,
    "faults_fixed": 0, "root_causes_written": 0, "faults_found_unaided": 0,
    "notes_written": 1, "notes_reviewed": 0, "notes_reproduced": 0}},
  "Kai Example (FAKE)": {"self_rating": 3, "facts": {
    "explained_to_reviewer": 0, "followups_correct": 0, "explained_exception": 0,
    "alerts_triaged": 8, "timed_runs": 0, "accuracy_pct": 0, "datasets": 1,
    "faults_fixed": 3, "root_causes_written": 2, "faults_found_unaided": 1,
    "notes_written": 4, "notes_reviewed": 2, "notes_reproduced": 1}}
 }
}
EOF
# Write score.py: scores each learner; a level counts only when every requirement of it is met
cat > score.py <<'EOF'
"""Score each FAKE learner against a rubric. A level counts only when every requirement of it
(and so of every lower level) is met. A level that names nothing observable cannot be checked:
the script says so and falls back to the learner's self-rating for that dimension."""
import json, sys
DIMS = ['explain', 'perform', 'debug', 'document']
rubric = json.load(open(sys.argv[1]))
learners = json.load(open(sys.argv[2]))['learners']
print('rubric:', sys.argv[1])
for d in DIMS:
    vague = ['%d "%s"' % (lv['level'], lv['text']) for lv in rubric['dimensions'][d] if not lv['requires']]
    if vague:
        print('  WARNING %s: nothing observable to check at level %s' % (d, ', '.join(vague)))
profiles = {}
for name in sorted(learners):
    facts, self_rating = learners[name]['facts'], learners[name]['self_rating']
    print('%s (self-rating %d in every dimension)' % (name, self_rating))
    prof = []
    for d in DIMS:
        levels = sorted(rubric['dimensions'][d], key=lambda x: x['level'])
        if any(not lv['requires'] for lv in levels):
            prof.append(self_rating)
            print('  %-9s level %d  (self-rating; the rubric gives nothing to check)' % (d, self_rating))
            continue
        got, nxt = 0, None
        for lv in levels:
            missing = ['%s >= %d (has %d)' % (k, v, facts.get(k, 0))
                       for k, v in sorted(lv['requires'].items()) if facts.get(k, 0) < v]
            if missing:
                nxt = 'next: level %d needs %s' % (lv['level'], '; '.join(missing))
                break
            got = lv['level']
        prof.append(got)
        print('  %-9s level %d  %s' % (d, got, nxt or 'top level met'))
    profiles[name] = prof
names = sorted(profiles)
diff = sum(a != b for a, b in zip(profiles[names[0]], profiles[names[1]]))
print('learners separated by this rubric:', 'yes, in %d of 4 dimensions' % diff if diff else 'NO, identical profiles')
EOF
# Score both learners against the triage rubric
python3 score.py rubric-triage-FAKE.json observations-FAKE.json
)
```
```text
rubric: rubric-triage-FAKE.json
Kai Example (FAKE) (self-rating 3 in every dimension)
  explain   level 0  next: level 1 needs explained_to_reviewer >= 1 (has 0)
  perform   level 1  next: level 2 needs accuracy_pct >= 80 (has 0); alerts_triaged >= 15 (has 8); timed_runs >= 1 (has 0)
  debug     level 3  top level met
  document  level 3  top level met
Sam Example (FAKE) (self-rating 3 in every dimension)
  explain   level 2  next: level 3 needs explained_exception >= 1 (has 0)
  perform   level 2  next: level 3 needs datasets >= 2 (has 1)
  debug     level 0  next: level 1 needs faults_fixed >= 1 (has 0)
  document  level 1  next: level 2 needs notes_reviewed >= 1 (has 0)
learners separated by this rubric: yes, in 4 of 4 dimensions
```

The rubric separates two very different people. Sam reaches level 2 in explain and perform, has level 1 in document because nobody has reviewed the closure note yet, and level 0 in debug, which matches the gap from the evidence log. Kai is the opposite: level 3 in debug and document, but has never explained triage to anyone and has triaged only 8 alerts with no key. Each `next:` line says what would move the score.

One teaching shortcut to know about: the facts are separate counts, so the script cannot tell which alerts were timed. Sam's `alerts_triaged` of 32 is E-02's 12 untimed alerts plus E-03's 20 timed ones. Perform level 2 means 15 or more alerts in one timed run at 80 percent, and only a reviewer reading E-03 can confirm that. A real assessment checks the artifact behind each count, not only the number.

The picture draws the two learners' levels from score.py's output side by side.

![score.py's result for two FAKE learners on the evidence-based log triage rubric, levels 0 to 3, from the worked example. Both rate themselves 3 in every dimension. Sam: explain level 2, perform level 2, debug level 0, document level 1; next steps: debug needs faults_fixed of at least 1, document needs notes_reviewed of at least 1. Kai: explain level 0, perform level 1, debug level 3, document level 3; next steps: explain needs a reviewed explanation, perform needs 15 or more alerts in a timed run at 80 percent. The rubric separates them in 4 of 4 dimensions; the self-ratings separate them in none](assets/28-04-rubric.svg)

### Worked example: the vague rubric

Now the same two learners against a rubric whose levels say "basic understanding," "good understanding" and "strong understanding." The block feeds a short Python program to `python3 -` (the `-` tells Python to read the program from standard input, here the heredoc) to write `rubric-vague-FAKE.json`, then runs the same `score.py`.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the self-assessment lab folder ~/m28lab/self-assessment
cd ~/m28lab/self-assessment
# Run the Python below (- reads it from the heredoc): write rubric-vague-FAKE.json, whose levels name nothing observable
python3 - <<'EOF'
import json
levels = [{"level": 1, "text": "basic understanding", "requires": {}},
          {"level": 2, "text": "good understanding", "requires": {}},
          {"level": 3, "text": "strong understanding", "requires": {}}]
json.dump({"about": "Vague rubric (FAKE): levels describe feelings, not evidence",
           "dimensions": {d: levels for d in ["explain", "perform", "debug", "document"]}},
          open("rubric-vague-FAKE.json", "w"), indent=1)
EOF
# Score the same learners against the vague rubric
python3 score.py rubric-vague-FAKE.json observations-FAKE.json
)
```
```text
rubric: rubric-vague-FAKE.json
  WARNING explain: nothing observable to check at level 1 "basic understanding", 2 "good understanding", 3 "strong understanding"
  WARNING perform: nothing observable to check at level 1 "basic understanding", 2 "good understanding", 3 "strong understanding"
  WARNING debug: nothing observable to check at level 1 "basic understanding", 2 "good understanding", 3 "strong understanding"
  WARNING document: nothing observable to check at level 1 "basic understanding", 2 "good understanding", 3 "strong understanding"
Kai Example (FAKE) (self-rating 3 in every dimension)
  explain   level 3  (self-rating; the rubric gives nothing to check)
  perform   level 3  (self-rating; the rubric gives nothing to check)
  debug     level 3  (self-rating; the rubric gives nothing to check)
  document  level 3  (self-rating; the rubric gives nothing to check)
Sam Example (FAKE) (self-rating 3 in every dimension)
  explain   level 3  (self-rating; the rubric gives nothing to check)
  perform   level 3  (self-rating; the rubric gives nothing to check)
  debug     level 3  (self-rating; the rubric gives nothing to check)
  document  level 3  (self-rating; the rubric gives nothing to check)
learners separated by this rubric: NO, identical profiles
```

The script found nothing observable to check in any dimension, so all it could do was repeat each learner's self-rating. Both get 3 everywhere, and the last line says the rubric cannot tell them apart. A human scorer with this rubric is in the same position, without the warning.

### Check your understanding

3. Sam points to closure note E-05 and asks why their documentation still scores only 1. Explain what one additional piece of evidence would raise it.
4. Kai and Sam both rated themselves 3. Explain to each, from the evidence-based output only, what they should do next.
5. Why does the vague rubric produce identical profiles even though the two learners' facts are completely different?

## Independent review

### The problem

Sam built the evidence log and could also score it, but a learner scoring their own work against their own reading of a rubric is still a self-assessment. [Security frameworks](../27_Governance_risk_and_compliance/27-04_security-frameworks.md) (Lesson 27.4) said an organization's self-assessment is a claim, not proof; the same is true of a person.

### Reviewers who score alone first

An **independent review** is a judgment of your work by someone who did not produce it and who scores it without seeing anyone else's scores first. Sam asks two FAKE reviewers: a classmate (peer-FAKE) and a working analyst who mentors learners (mentor-FAKE). Each gets the rubric and the evidence, and nothing else.

The course's advice if you have nobody to ask yet: someone from a study group, or a working analyst you meet at a local security meetup, can score a rubric and a few artifacts without seeing anything private. Offer to score theirs in return. This course has no forum of its own; [When you are stuck, and who can look at your work](../../Reference_Library/10_When_you_are_stuck.md) lists kinds of public groups and how to set up a swap. If no one is available, score your evidence against the evidence-based rubric only, write which artifact justifies each level, and score it again a week later without looking at the first sheet. That catches careless scoring, but it is still a self-assessment, not an independent review.

OPM's structured-interview guide describes the same discipline for interview panels. Each panelist forms "an independent evaluation without discussion with other panel members," then the panel compares ratings and reaches consensus, with each member justifying their rating. Scoring alone first matters because the first number said aloud anchors the rest. The guide also lists six rating errors, among them the halo effect (one strong area raises every other score), central tendency (everything in the middle), leniency (everyone high) and strictness (everyone low). A self-score is exposed to all of them.

Two numbers summarize how well reviewers agree:

- Exact agreement: the share of items where both gave the same level.
- Within-one agreement: the share where they were at most one level apart.

Be honest about what they prove. Percent agreement does not correct for agreement by chance: on a four-level scale, two reviewers guessing would still match some of the time. Cohen's kappa corrects for that (McHugh, 2012); this lesson uses plain percentages as a prompt for discussion, not a measurement.

### Calibration

A disagreement of one level is normal. A disagreement of two or more means the reviewers read the rubric differently, or saw different evidence. **Calibration** is reviewers comparing their scores on the same work against the rubric, discussing each disagreement, and agreeing how to apply the levels from then on. Each reviewer points to the evidence and the level text that justified the score. Often one missed an artifact; sometimes the level text is ambiguous and the rubric gets fixed. Calibration is not averaging, and not the senior reviewer winning.

### Worked example: compare the scores

`scores-FAKE.csv` holds 16 items: four skills times the four dimensions, each with Sam's self-score and the two reviewers' independent scores. The `self` column is Sam's own score per dimension, given before seeing the reviewers' sheets, so it is not the blanket 3 from `observations-FAKE.json`. `agree.py` computes the agreement with Python's Decimal type (no floating-point rounding surprises), lists every disagreement, and compares Sam's self-score with the reviewers' mean for each skill.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the self-assessment lab folder ~/m28lab/self-assessment
cd ~/m28lab/self-assessment
# Write the FAKE score sheet: target, each reviewer's score and Sam's self-score per skill and dimension
cat > scores-FAKE.csv <<'EOF'
skill,dimension,self,peer,mentor
log-triage,explain,3,2,2
log-triage,perform,3,2,2
log-triage,debug,2,0,0
log-triage,document,2,1,1
linux-hardening,explain,3,2,2
linux-hardening,perform,3,2,0
linux-hardening,debug,2,1,1
linux-hardening,document,2,1,1
python-scripting,explain,2,2,1
python-scripting,perform,2,2,2
python-scripting,debug,1,2,2
python-scripting,document,2,1,3
incident-writeup,explain,3,2,2
incident-writeup,perform,2,2,1
incident-writeup,debug,2,1,1
incident-writeup,document,3,2,3
EOF
# Write agree.py: compares the two reviewers' scores and the self-score (percent agreement only)
cat > agree.py <<'EOF'
"""Compare two independent reviewers' scores (levels 0 to 3) and the learner's self-score.
Percent agreement only: it does not correct for agreement by chance."""
import csv, sys
from decimal import Decimal, ROUND_HALF_UP
def q(x):
    return x.quantize(Decimal('0.1'), ROUND_HALF_UP)
rows = sorted(csv.DictReader(open(sys.argv[1], newline='')), key=lambda r: (r['skill'], r['dimension']))
n = len(rows)
exact = sum(int(r['peer']) == int(r['mentor']) for r in rows)
within = sum(abs(int(r['peer']) - int(r['mentor'])) <= 1 for r in rows)
print('file: %s  items: %d  reviewers: peer-FAKE, mentor-FAKE (scored independently)' % (sys.argv[1], n))
print('exact agreement:   %2d of %d  %s %%' % (exact, n, q(Decimal(exact) * 100 / n)))
print('within one level:  %2d of %d  %s %%' % (within, n, q(Decimal(within) * 100 / n)))
print('disagreements:')
for r in rows:
    p, m = int(r['peer']), int(r['mentor'])
    if p != m:
        print('  %-17s %-9s peer %d  mentor %d  %s' % (r['skill'], r['dimension'], p, m,
              'CALIBRATE (2 or more apart)' if abs(p - m) >= 2 else 'within one'))
print('self-score gap per skill (self mean minus reviewers mean):')
for skill in sorted({r['skill'] for r in rows}):
    rs = [r for r in rows if r['skill'] == skill]
    s = Decimal(sum(int(r['self']) for r in rs)) / len(rs)
    rv = Decimal(sum(int(r['peer']) + int(r['mentor']) for r in rs)) / (2 * len(rs))
    gap = s - rv
    flag = 'self higher' if gap >= Decimal('0.5') else 'self lower' if gap <= Decimal('-0.5') else 'close'
    print('  %-17s self %s  reviewers %s  gap %s%s  %s' % (skill, q(s), q(rv), '+' if gap >= 0 else '', q(gap), flag))
EOF
# Print how often the reviewers agree, and where they differ
python3 agree.py scores-FAKE.csv
)
```
```text
file: scores-FAKE.csv  items: 16  reviewers: peer-FAKE, mentor-FAKE (scored independently)
exact agreement:   11 of 16  68.8 %
within one level:  14 of 16  87.5 %
disagreements:
  incident-writeup  document  peer 2  mentor 3  within one
  incident-writeup  perform   peer 2  mentor 1  within one
  linux-hardening   perform   peer 2  mentor 0  CALIBRATE (2 or more apart)
  python-scripting  document  peer 1  mentor 3  CALIBRATE (2 or more apart)
  python-scripting  explain   peer 2  mentor 1  within one
self-score gap per skill (self mean minus reviewers mean):
  incident-writeup  self 2.5  reviewers 1.8  gap +0.8  self higher
  linux-hardening   self 2.5  reviewers 1.3  gap +1.3  self higher
  log-triage        self 2.5  reviewers 1.3  gap +1.3  self higher
  python-scripting  self 1.8  reviewers 1.9  gap -0.1  close
```

The reviewers agreed exactly on 11 of 16 items (68.8 %) and within one level on 14 (87.5 %). Two items need calibration: linux-hardening perform, where the peer gave 2 and the mentor 0, and python-scripting document, 1 against 3. Those are the items to discuss, not the whole sheet.

The self-score lines are the uncomfortable part. Sam rated log triage and Linux hardening about 1.3 levels above the reviewers, and incident write-up 0.8 above. Python scripting is the exception: Sam scored it slightly below the reviewers. The data are FAKE, so read no law into the pattern; the point is that the gaps became visible only because someone else scored the same evidence.

The script keeps every mean and gap exact with Decimal and rounds only when it prints. `quantize(Decimal('0.1'), ROUND_HALF_UP)` rounds to one decimal place and sends an exact half away from zero, so 1.75 shows as 1.8 and -0.25 shows as -0.3. Because each gap is computed before rounding, it can differ by 0.1 from subtracting the printed means: incident-writeup prints self 2.5 and reviewers 1.8, but its gap is 2.5 - 1.75 = 0.75, which prints as +0.8. The two counts use a Python shortcut: a comparison such as `peer == mentor` gives True or False, and `sum` counts each True as 1.

### Check your understanding

6. A colleague calls the rubric reliable because exact agreement is 68.8 % and within-one is 87.5 %. Explain whether that's enough and what you'd want before trusting it more.
7. Why should the two reviewers score before they talk, instead of discussing Sam's work together and agreeing on one score?

## Learning priorities

### The problem

Sam now has 16 scores, most below what Sam expected. Raising all of them at once is not a plan. Sam needs the three that matter most for the target role, and the evidence each should produce.

### Gaps, weights and cost

A **skill gap** is the difference between the level a target role needs and the level your reviewed evidence supports. Both halves need a source.

The current level comes from the independent review, here the mean of the two reviewers, not the self-score. A mean is a fair summary only when the reviewers roughly agree. For linux-hardening perform the peer gave 2 and the mentor 0, so the mean of 1.0 matches neither reviewer and hides the disagreement: calibrate items two or more apart first, then average.

A half level such as 2.5 is not a rubric level; it means one reviewer gave 2 and the other 3. The worked example below uses the uncalibrated sheet to keep the steps separate; Part 3 of the Try it uses the calibrated one.

The target level comes from a target profile: which skills a role uses and how much each matters. In real life you build one from job postings you are considering, the work roles in the NICE Framework, and the job families in [Security roles and career paths](../01_Security_orientation/01-02_careers.md) (Lesson 1.2). This lesson's profiles are FAKE and say so; they are the course's example, not a claim about what any employer requires.

A **learning priority** is a skill gap you choose to work on next, ranked by its size, its importance for the target role and its cost to close. The course's rule is simple and explicit:

priority = gap x importance / estimated hours to close

The importance weights and hour estimates are judgment. Writing them down lets a mentor say "debug matters more than that" or "that will take you twenty hours, not four," and lets you correct the estimates later from the hours you actually spent, using the learning log from [Staying current and knowing your limits](28-02_continuous-learning.md) (Lesson 28.2).

### Practice that closes a gap

Each priority should end in a piece of evidence that would move a rubric level, not in a number of hours. **Deliberate practice** is effortful activity designed to improve one specific weakness, as opposed to repeating what you can already do. The term comes from Ericsson, Krampe and Tesch-Römer (1993), who held that expert performance largely reflects how much deliberate practice a person has accumulated. Macnamara and colleagues summarize their definition as engagement in structured activities created specifically to improve performance in a domain. Later work is more cautious: a 2014 meta-analysis by Macnamara, Hambrick and Oswald found that deliberate practice explained about 12 percent of the differences in performance overall, and less than 1 percent in professions. Practice matters, but hours alone predict little, so measure progress by evidence: re-score against the rubric when the practice ends.

The course's advice for a gap like Sam's debug score: get someone to plant faults in a working triage query or parser, fix them without hints, and write the root cause of each. That is targeted, checked by another person, and produces the evidence the rubric asks for at level 2.

### Worked example: rank Sam's gaps

`target-soc-FAKE.json` is a FAKE target profile for an entry SOC analyst. `plan-FAKE.csv` holds Sam's hour estimates and the next evidence for each item. `priority.py` computes the gaps from the reviewers' scores, skips items already at target, ranks the rest and prints the top three.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the self-assessment lab folder ~/m28lab/self-assessment
cd ~/m28lab/self-assessment
# Write the FAKE target profile for a SOC analyst, with importance per skill
cat > target-soc-FAKE.json <<'EOF'
{
 "about": "FAKE target profile: entry SOC analyst (job family from Lesson 1.2). The course's example, not a real job posting.",
 "items": [
  {"skill": "log-triage", "dimension": "explain", "target": 2, "importance": 2},
  {"skill": "log-triage", "dimension": "perform", "target": 3, "importance": 3},
  {"skill": "log-triage", "dimension": "debug", "target": 2, "importance": 3},
  {"skill": "log-triage", "dimension": "document", "target": 2, "importance": 2},
  {"skill": "incident-writeup", "dimension": "document", "target": 3, "importance": 3},
  {"skill": "linux-hardening", "dimension": "perform", "target": 2, "importance": 1},
  {"skill": "python-scripting", "dimension": "debug", "target": 2, "importance": 2},
  {"skill": "python-scripting", "dimension": "perform", "target": 2, "importance": 2}
 ]
}
EOF
# Write the FAKE hour estimates to close each gap
cat > plan-FAKE.csv <<'EOF'
skill,dimension,hours,next_evidence
incident-writeup,document,5,Rewrite the Module 16 incident summary; a reviewer checks every claim against the timeline
incident-writeup,explain,3,Walk a reviewer through the incident timeline and answer their questions
linux-hardening,document,4,Write the baseline exceptions file with a reason and expiry for each
linux-hardening,explain,6,Explain three CIS rules and when an exception is justified
linux-hardening,perform,8,Harden a fresh VM to the course baseline and show the before and after scan
log-triage,debug,4,Fix three planted faults in a broken triage query and write the root cause of each
log-triage,document,3,Write a closure note that a peer reproduces without asking a question
log-triage,explain,2,Explain to a reviewer when a failed-login burst is not an incident
log-triage,perform,6,Timed triage of a second Module 14 data set scored against its key
python-scripting,debug,4,Fix a failing parser test and write what caused it
python-scripting,perform,6,Write a log parser with tests that a reviewer runs
EOF
# Write priority.py: ranks gaps by gap x importance / hours to close
cat > priority.py <<'EOF'
"""Rank skill gaps for a FAKE target profile. current = mean of the two reviewers' scores;
gap = target - current; priority = gap x importance / hours to close. Importance and hours are
judgment calls, written down so a reviewer can argue with them."""
import csv, json, sys
from decimal import Decimal, ROUND_HALF_UP
def q(x, p='0.1'):
    return x.quantize(Decimal(p), ROUND_HALF_UP)
target = json.load(open(sys.argv[1]))
scores = {(r['skill'], r['dimension']): r for r in csv.DictReader(open(sys.argv[2], newline=''))}
plan = {(r['skill'], r['dimension']): r for r in csv.DictReader(open(sys.argv[3], newline=''))}
print('target:', target['about'])
print('scores:', sys.argv[2])
met, ranked = [], []
for it in sorted(target['items'], key=lambda i: (i['skill'], i['dimension'])):
    key = (it['skill'], it['dimension'])
    r = scores[key]
    cur = Decimal(int(r['peer']) + int(r['mentor'])) / 2
    gap = Decimal(it['target']) - cur
    if gap <= 0:
        met.append('%s %s (%s of %d)' % (key[0], key[1], q(cur), it['target']))
        continue
    if key not in plan:
        print('NO PLAN ROW for %s %s: add hours and next evidence' % key)
        continue
    hours = Decimal(plan[key]['hours'])
    ranked.append((-(gap * it['importance'] / hours), key, cur, it, hours))
ranked.sort(key=lambda x: (x[0], x[1]))
print('already at target:', '; '.join(met) if met else 'none')
print('rank  skill             dimension  now  target  gap  importance  hours  priority')
for i, (neg, key, cur, it, hours) in enumerate(ranked, 1):
    print('%-5d %-17s %-10s %-4s %-7d %-4s %-11d %-6s %s' % (i, key[0], key[1], q(cur), it['target'],
          q(Decimal(it['target']) - cur), it['importance'], hours, q(-neg, '0.01')))
print('top three, with the next evidence each would produce:')
for i, (neg, key, cur, it, hours) in enumerate(ranked[:3], 1):
    print('%d. %s %s: %s' % (i, key[0], key[1], plan[key]['next_evidence']))
EOF
# Rank Sam's gaps for the SOC analyst target
python3 priority.py target-soc-FAKE.json scores-FAKE.csv plan-FAKE.csv
)
```
```text
target: FAKE target profile: entry SOC analyst (job family from Lesson 1.2). The course's example, not a real job posting.
scores: scores-FAKE.csv
already at target: log-triage explain (2.0 of 2); python-scripting debug (2.0 of 2); python-scripting perform (2.0 of 2)
rank  skill             dimension  now  target  gap  importance  hours  priority
1     log-triage        debug      0.0  2       2.0  3           4      1.50
2     log-triage        document   1.0  2       1.0  2           3      0.67
3     log-triage        perform    2.0  3       1.0  3           6      0.50
4     incident-writeup  document   2.5  3       0.5  3           5      0.30
5     linux-hardening   perform    1.0  2       1.0  1           8      0.13
top three, with the next evidence each would produce:
1. log-triage debug: Fix three planted faults in a broken triage query and write the root cause of each
2. log-triage document: Write a closure note that a peer reproduces without asking a question
3. log-triage perform: Timed triage of a second Module 14 data set scored against its key
```

Three items are already at target, including log-triage explain. Debug in log triage is first by a wide margin (priority 1.50): the largest gap, high importance and only four hours. Documentation and a second timed data set follow, so all three priorities sit in the skill the target role leans on most. Linux hardening perform is last at 0.13: a real gap, but low importance for this profile and eight hours to close. Each of the top three ends in an artifact a reviewer can check; afterward Sam re-runs the review rather than declaring the gap closed.

### Check your understanding

8. Sam asks why `priority.py` uses the reviewers' mean, not Sam's own self-score, as the current level. Explain it.
9. Sam's mentor says the hour estimate for log-triage debug is too low: it will take 12 hours, not 4. Without running anything, does it stay first? Show the arithmetic.

## Common mistakes

**Counting activities as evidence.** Hours studied, videos watched and courses finished show effort, not ability. Count only what someone else can check.

**Writing levels that describe feelings.** "Good" and "strong understanding" cannot be checked, so the score becomes the scorer's mood or the learner's confidence. Name a count, a limit or an artifact at every level.

**Letting reviewers talk before they score.** The first opinion anchors the second. Score alone, then compare, then calibrate on the items two or more levels apart.

**Treating percent agreement as proof.** Two reviewers agree some of the time by chance. Use agreement to find what to discuss, not to certify a rubric.

**Planning around everything at once.** Rank gaps for one target role, pick three, and define the evidence each should produce before you start.

## Try it

This exercise takes about 25 minutes. Every part runs in `~/m28lab/self-assessment` and uses the files the four worked examples made there. If a part prints `No such file or directory` or a Python traceback ending in `FileNotFoundError`, rerun the worked examples' blocks in order (sort Sam's evidence, score two learners, compare the scores, rank Sam's gaps). Each of those blocks rewrites its files with `cat >`, so rerunning them also resets anything a part changed. Answers are under "Check your answers."

**Part 1: Close the debug evidence gap**

Purpose: see how one new checkable item changes the evidence log, and why an evidence gap closing is not the same as a rubric level rising.

Do: Sam fixed a triage query that compared local time with UTC and wrote up the root cause. The block appends that item, E-07, to the evidence log with `>>` and sorts again. What changed, and does this make Sam's debug level 2 under the rubric?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the self-assessment lab folder ~/m28lab/self-assessment
cd ~/m28lab/self-assessment
# Append (>>) evidence item E-07, Sam's fix of a local time versus UTC bug, to the log
printf '%s\n' 'E-07,2027-03-13,Sam Example (FAKE),log-triage,debug,Fixed a triage query that missed events because it compared local time with UTC; root cause in ev/E-07.md,yes' >> evidence-sam-FAKE.csv
# Sort the evidence again
python3 evidence.py evidence-sam-FAKE.csv
)
```
```text
Evidence log: Sam Example (FAKE), skill log-triage, as of 2027-03-15
explain   1 checkable (need 1)  E-01  | not counted: E-04
perform   2 checkable (need 2)  E-02 E-03  | not counted: E-06
debug     1 checkable (need 1)  E-07
document  1 checkable (need 1)  E-05
gaps: none
```

Expected: the debug line reads `debug     1 checkable (need 1)  E-07` and the last line is `gaps: none`. The explain, perform and document lines are unchanged.

If it differs: `>>` appends every time you run the block, so a second run lists E-07 twice on the debug line. To start again, rerun the first worked example's block (it rewrites the CSV), then this block once.

**Part 2: Calibrate and compare again**

Purpose: see what calibration changes in the agreement numbers and what it leaves alone.

Do: the reviewers calibrate on the two items that were two levels apart. The mentor finds an artifact they missed for linux-hardening perform and moves from 0 to 1; the peer rereads the document level text for python-scripting and moves from 1 to 2. The block writes a calibrated copy of the sheet with `sed`, shows the difference with `diff`, and compares again. Each `-e` gives `sed` one substitution, and the `^` and `$` anchors make it match only that exact row; the original `scores-FAKE.csv` stays untouched. `diff` exits with status 1 when the files differ, which `set -e` would treat as a failure, so `|| true` lets the block carry on. What improved, and what did not?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the self-assessment lab folder ~/m28lab/self-assessment
cd ~/m28lab/self-assessment
# Write a calibrated copy of the sheet; each -e changes one exact row (^ and $ anchor it), the original stays as it was
sed -e 's/^linux-hardening,perform,3,2,0$/linux-hardening,perform,3,2,1/' \
    -e 's/^python-scripting,document,2,1,3$/python-scripting,document,2,2,3/' scores-FAKE.csv > scores-calibrated-FAKE.csv
# Show the two changed rows; || true because diff exits 1 when files differ
diff scores-FAKE.csv scores-calibrated-FAKE.csv || true
# Compare the calibrated scores
python3 agree.py scores-calibrated-FAKE.csv
)
```
```text
7c7
< linux-hardening,perform,3,2,0
---
> linux-hardening,perform,3,2,1
13c13
< python-scripting,document,2,1,3
---
> python-scripting,document,2,2,3
file: scores-calibrated-FAKE.csv  items: 16  reviewers: peer-FAKE, mentor-FAKE (scored independently)
exact agreement:   11 of 16  68.8 %
within one level:  16 of 16  100.0 %
disagreements:
  incident-writeup  document  peer 2  mentor 3  within one
  incident-writeup  perform   peer 2  mentor 1  within one
  linux-hardening   perform   peer 2  mentor 1  within one
  python-scripting  document  peer 2  mentor 3  within one
  python-scripting  explain   peer 2  mentor 1  within one
self-score gap per skill (self mean minus reviewers mean):
  incident-writeup  self 2.5  reviewers 1.8  gap +0.8  self higher
  linux-hardening   self 2.5  reviewers 1.4  gap +1.1  self higher
  log-triage        self 2.5  reviewers 1.3  gap +1.3  self higher
  python-scripting  self 1.8  reviewers 2.0  gap -0.3  close
```

Expected: `diff` shows exactly two changed rows (`7c7` and `13c13`). Within-one agreement rises to `16 of 16  100.0 %`, exact agreement stays `11 of 16  68.8 %`, and no line says `CALIBRATE`. The block writes its output file with `>`, so running it again gives the same result.

If it differs: if `diff` prints nothing and `CALIBRATE` lines remain, the `sed` patterns found no matching rows, usually because `scores-FAKE.csv` was changed. Rerun the "Compare the scores" worked example block, then this one.

**Part 3: Rank the gaps for a different role**

Purpose: see that the same reviewed scores give a different plan for a different target role.

Do: Sam also considers the GRC analyst job family. The block writes a new FAKE GRC target profile and ranks the calibrated scores from Part 2 against it, with the same hour estimates. How do the priorities change, and why?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the self-assessment lab folder ~/m28lab/self-assessment
cd ~/m28lab/self-assessment
# Write the FAKE target profile for a GRC analyst
cat > target-grc-FAKE.json <<'EOF'
{
 "about": "FAKE target profile: entry GRC analyst (job family from Lesson 1.2). The course's example, not a real job posting.",
 "items": [
  {"skill": "incident-writeup", "dimension": "document", "target": 3, "importance": 3},
  {"skill": "incident-writeup", "dimension": "explain", "target": 3, "importance": 2},
  {"skill": "linux-hardening", "dimension": "document", "target": 2, "importance": 3},
  {"skill": "linux-hardening", "dimension": "explain", "target": 3, "importance": 2},
  {"skill": "log-triage", "dimension": "explain", "target": 2, "importance": 1},
  {"skill": "python-scripting", "dimension": "document", "target": 2, "importance": 2}
 ]
}
EOF
# Rank the calibrated gaps for the GRC target, with the same hour estimates
python3 priority.py target-grc-FAKE.json scores-calibrated-FAKE.csv plan-FAKE.csv
)
```
```text
target: FAKE target profile: entry GRC analyst (job family from Lesson 1.2). The course's example, not a real job posting.
scores: scores-calibrated-FAKE.csv
already at target: log-triage explain (2.0 of 2); python-scripting document (2.5 of 2)
rank  skill             dimension  now  target  gap  importance  hours  priority
1     linux-hardening   document   1.0  2       1.0  3           4      0.75
2     incident-writeup  explain    2.0  3       1.0  2           3      0.67
3     linux-hardening   explain    2.0  3       1.0  2           6      0.33
4     incident-writeup  document   2.5  3       0.5  3           5      0.30
top three, with the next evidence each would produce:
1. linux-hardening document: Write the baseline exceptions file with a reason and expiry for each
2. incident-writeup explain: Walk a reviewer through the incident timeline and answer their questions
3. linux-hardening explain: Explain three CIS rules and when an exception is justified
```

Expected: `already at target` lists log-triage explain and python-scripting document (2.5 of 2), and the top three are linux-hardening document (0.75), incident-writeup explain (0.67) and linux-hardening explain (0.33).

If it differs: a `FileNotFoundError` for `scores-calibrated-FAKE.csv` means Part 2 has not run; run it first. A line starting `NO PLAN ROW` means `plan-FAKE.csv` lacks a row for that item; rerun the "Rank Sam's gaps" worked example block. The block rewrites `target-grc-FAKE.json` each time, so repeating it is safe.

**Part 4: Write the plan line a reviewer can check**

Purpose: practice the decision the ranking feeds, written so someone else can check it later.

Do: no command. In your notes, write one plan entry for the GRC profile's first priority from Part 3. It should have three parts: the gap with its numbers (now, target, priority), the next piece of evidence and roughly how long it should take, and the condition under which you would call the gap closed, naming who checks it. Then write one sentence on what would not count as closing it.

Expected: compare your entry with the model answer under "Check your answers." The test is whether a reviewer could check every part without asking you.

If it differs: if your closing condition is a number of hours, a course finished or "feel confident," it is an activity or a self-report; rewrite it as an artifact a reviewer scores against the rubric.

## Summary

- Competence is shown, not declared: NIST IR 8355 describes Competency Areas as a way of assessing or demonstrating capability, and self-ratings track real performance only loosely.
- For one skill, collect four kinds of evidence: explain, perform, debug and document. Count only what someone else can check; a missing kind is an unknown to test.
- A rubric needs levels that name observable evidence. Vague levels collapse into the learner's confidence and cannot separate different people.
- Independent reviewers score alone first, then compare. Exact and within-one agreement point to what needs discussion; they do not correct for chance.
- Calibration settles disagreements of two or more levels by pointing at the evidence and the level text, and sometimes fixes the rubric.
- A skill gap is target level minus reviewed level; rank gaps by gap times importance divided by hours, with the judgment written down.
- Each learning priority ends in evidence that would move a rubric level. Deliberate practice targets one weakness, and hours alone predict little.

### Key terms

- **Competency area:** in NIST IR 8355, a cluster of related knowledge and skill statements that correlates with a person's capability in one domain of security work.
- **Proficiency level:** a named step on a scale that describes how well someone can do something.
- **Rubric:** a scoring guide that lists the dimensions being judged and describes every level of each dimension.
- **Evidence-based rubric:** a rubric whose every level names observable evidence a reviewer can check.
- **Independent review:** a judgment of your work by someone who did not produce it and who scores it without seeing anyone else's scores first.
- **Calibration:** reviewers comparing their scores on the same work against the rubric, discussing each disagreement, and agreeing how to apply the levels from then on.
- **Skill gap:** the difference between the level a target role needs and the level your reviewed evidence supports.
- **Learning priority:** a skill gap chosen to work on next, ranked by its size, its importance for the target role and its cost to close.
- **Deliberate practice:** effortful activity designed to improve one specific weakness, as opposed to repeating what you can already do.

## Check your answers

1. **To show how much of Sam's confidence rests on it.** Listing self-reports and activities makes them visible, but a self-report is the claim being tested, so it cannot also be the evidence. Only items another person can check are counted.
2. **It answers explain, not perform.** A clear explanation shows Sam's mental model. It does not show Sam can triage realistic alerts in time, fix a broken query, or leave a note someone else can reproduce.
3. **A reviewer checking the note.** Sam's document line printed `next: level 2 needs notes_reviewed >= 1 (has 0)`. One reviewer reading E-05 against the alert's evidence would make it level 2.
4. **Different next steps for different profiles.** Sam needs debug evidence first (`faults_fixed >= 1 (has 0)`), then a reviewed note. Kai needs to explain triage to a reviewer (`explained_to_reviewer >= 1 (has 0)`) and to triage at least 15 alerts in a timed run against a key.
5. **There is nothing to check.** Every level names a feeling, so the script can only fall back to the self-rating, and both learners rated themselves 3. The facts never enter the score, which is what `NO, identical profiles` shows.
6. **No, it is a starting point.** Percent agreement does not correct for chance and 16 items from two reviewers is a small sample. You would want more reviewers or more learners, a chance-corrected statistic such as Cohen's kappa, and agreement that holds after calibration on new work.
7. **To keep the scores independent.** If they talk first, the first opinion anchors the second and the agreement numbers measure persuasion, not the rubric. Scoring alone, then comparing, is how OPM's guide runs panels, and it exposes the items where the rubric or the evidence is unclear.
8. **The self-score is the thing being tested.** Sam's self-scores ran about 1.3 levels high in two skills. Using them would hide the largest gaps, such as log-triage debug, and send practice to the wrong place.
9. **No, it drops to second.** With 12 hours, debug's priority is 2.0 x 3 / 12 = 0.50. Log-triage document stays at 1.0 x 2 / 3 = 0.67 and moves to first. Log-triage perform is 1.0 x 3 / 6 = 0.50, an exact tie with debug; on a tie the script orders by skill and then dimension, and "debug" sorts before "perform". The top three are the same items in a new order, which is why it is worth asking the mentor before you start.

**Try it answers.**

1. The run printed `debug     1 checkable (need 1)  E-07` and `gaps: none`. **The evidence gap is closed, but the rubric level is not 2 yet.** One fixed fault meets debug level 1 (`faults_fixed >= 1`); level 2 needs two fixed faults and a written root cause, so Sam needs one more fault fixed and the observations updated by a reviewer.
2. The run printed `within one level:  16 of 16  100.0 %` while exact agreement stayed `11 of 16  68.8 %`. **Calibration removed the two-level disagreements, not every difference.** Both items are now one level apart and listed as `within one`. Calibration aims to get reviewers reading the rubric the same way, not to force identical numbers.
3. The run printed a new top three: linux-hardening document (0.75), incident-writeup explain (0.67) and linux-hardening explain (0.33), with python-scripting document already at target (2.5 of 2). **A different role weights different dimensions.** The GRC profile cares most about documenting and explaining, so log-triage debug, first for the SOC profile, is not in it at all. The same scores give a different plan depending on the target.
4. **One entry, every part checkable.** A model entry: "linux-hardening document, GRC profile (FAKE): now 1.0 (peer 1, mentor 1), target 2, gap 1.0, priority 0.75. Next evidence: the baseline exceptions file, with a reason and an expiry for each exception, about 4 hours. Closed when peer-FAKE and mentor-FAKE, scoring separately, each give document 2 or higher against the rubric." Hours spent, a course finished or Sam saying the file is good would not close it: none of them is evidence a reviewer scored. Your wording can differ; the three parts and the named checker cannot be missing.

## Sources and further reading

Sources checked as of November 20, 2026 (Module 28 review; first checked November 7, 2026). Learners, reviewers, scores, evidence logs and target profiles are made-up teaching data.

- NIST, [NIST IR 8355, NICE Framework Competency Areas: Preparing a Job-Ready Cybersecurity Workforce](https://csrc.nist.gov/pubs/ir/8355/final) (Karen Wetzel, June 2023; [PDF](https://nvlpubs.nist.gov/nistpubs/ir/2023/NIST.IR.8355.pdf)): the definition of a Competency Area, its use for assessing or demonstrating a learner's capabilities and for self-identification, and the planned proficiency scale.
- NIST, [Identifying Proficiency: NICE Framework Work Roles and Levels of Responsibility](https://www.nist.gov/itl/applied-cybersecurity/nice/nice-framework-resource-center/identifying-proficiency-nice-framework) (published January 23, 2026, updated March 13, 2026): the NICE Work Roles mapped to the seven SFIA Levels of Responsibility, judged by practical skills and workplace impact.
- U.S. Office of Personnel Management, [Structured Interviews: A Practical Guide](https://www.opm.gov/policy-data-oversight/assessment-and-selection/structured-interviews/guide.pdf) (September 2008): at least three proficiency levels, aiming for five to seven, with example behaviors that differentiate them, independent ratings followed by a consensus discussion, and common rating errors. Federal guidance for interview panels, used here as a model.
- D. Dunning, C. Heath and J. M. Suls, [Flawed Self-Assessment: Implications for Health, Education, and the Workplace](https://doi.org/10.1111/j.1529-1006.2004.00018.x) (Psychological Science in the Public Interest 5(3), 69-106, December 2004; abstract read from the DOI record on November 20, 2026): self-ratings of skill correlate moderately to meagerly with performance; employees tend to overestimate their skill.
- M. L. McHugh, [Interrater reliability: the kappa statistic](https://www.biochemia-medica.com/en/journal/22/3/10.11613/BM.2012.031) (Biochemia Medica 22(3), 276-282, October 2012): percent agreement and why it can overestimate agreement; Cohen's kappa corrects for chance.
- K. A. Ericsson, R. T. Krampe and C. Tesch-Römer, [The role of deliberate practice in the acquisition of expert performance](https://lirias.kuleuven.be/316700) (Psychological Review 100(3), 363-406, 1993; the record in KU Leuven's Lirias, read November 20, 2026): the deliberate-practice view of expert performance. Its definition is given here as Macnamara and colleagues (2014, below) summarize it.
- B. N. Macnamara, D. Z. Hambrick and F. L. Oswald, [Deliberate practice and performance in music, games, sports, education, and professions: A meta-analysis](https://www.psychologie.uzh.ch/dam/jcr:658d39fe-2f4b-467f-9ae2-ffeb25caf2b6/McNamara.PsychSci.25.2014.pdf) (Psychological Science 25(8), 1608-1618, 2014, doi 10.1177/0956797614535810): about 12 percent of performance differences explained overall, less than 1 percent in professions.

---

Previous: [Building a portfolio](28-03_portfolio.md) (Lesson 28.3)

[Module 28 overview](00_Module_overview.md)

Next: [Job search and interviews](28-05_job-search.md) (Lesson 28.5)

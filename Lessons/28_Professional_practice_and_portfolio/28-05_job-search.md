# Lesson 28.5: Job search and interviews

Module 28: Professional practice and portfolio · about 105 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

The U.S. Office of Personnel Management (OPM), the federal government's human resources agency, publishes guidance for agencies on structured interviews. In its description, all candidates are asked the same predetermined questions in the same order, and all responses are evaluated using the same rating scale and standards for acceptable answers. The questions ask about behavior in past experiences and proposed behavior in hypothetical situations. OPM's practical guide adds that a rating scale should have at least three proficiency levels, aiming for five to seven, and calls detailed notes of observable behaviors and verbal responses crucial.

That is federal guidance for federal agencies, not a rule private employers must follow, and many interviews are far less formal. It is still a useful picture of what a careful interviewer does: score what you say and show against a scale written before you walked in. On a scale like that, a resume claim with nothing behind it and an answer that jumps straight to a conclusion both score poorly, however confident they sound.

This lesson works on both. Sam Example (FAKE), a learner who finished this course, checks every resume claim against portfolio evidence, reads a job posting for required and preferred items, and practices explaining reasoning out loud on a log question scored against a structured rubric.

## Before you start

- Job families, entry routes, certifications and the labor figures come from [Security roles and career paths](../01_Security_orientation/01-02_careers.md) (Lesson 1.2). This lesson does not repeat them.
- Portfolio projects and evidence come from [Building a portfolio](28-03_portfolio.md) (Lesson 28.3); rating your own evidence from [Assessing your own competence](28-04_self-assessment.md) (Lesson 28.4).
- Triage, escalation and benign true positives come from [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4); commits and history from [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7).
- Work as an ordinary user with Python 3 and git. Any Ubuntu 24.04 works: WSL2, a VM or a native install. Tested on Ubuntu 24.04.5 under WSL2 with Python 3.12.3 and git 2.43.0; every output below was confirmed there on November 13, 2026 (kernel 6.18.58.1-microsoft-standard-WSL2), except the third posting's in Part 2, which was run on Ubuntu 24.04.5 with Python 3.12 on January 1, 2027. No network, no installs, no account.

Sam Example (FAKE), every resume, posting, employer, transcript and evidence ID here is made up and labeled FAKE. The scripts are teaching models. Nothing in this lesson is a promise about hiring outcomes.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Write resume bullets that each point to evidence someone can open, and check them with a script.
- Read a job posting as required and preferred items and map each one to evidence or an honest gap.
- Tell technical, behavioral and situational questions apart, and answer a behavioral one with STAR.
- Think aloud through a log question: assumptions, a clarifying question, evidence, what would change the answer, and limits.
- Score a transcript against a structured rubric and say what that score cannot tell you.

## Resumes, home labs and GitHub as evidence

### The problem

Sam drafted a resume in a hurry. Some lines describe real course work. Others say "Expert in risk management" and "Mastered incident response." A reader has no way to check either, and in a technical interview every claim on the page becomes a question. A claim you cannot back up costs more than a claim you never made.

### A resume is a list of claims

A **resume** is a short document that summarizes a person's education, work, projects and skills for a hiring decision. Read each line of it the way [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5) taught you to read a finding: as a claim that needs evidence.

For someone coming out of a course, most evidence lives in three places:

- Home lab and course projects. A write-up, a script and its output, labeled "course lab, FAKE data" as [Building a portfolio](28-03_portfolio.md) (Lesson 28.3) requires. The label is a strength: it tells the reader exactly what the work is.
- Git history. Commits show what changed and when. If a resume line says January and the work was committed in March, expect a question.
- A public profile such as GitHub. It is evidence only if the repositories show labeled work with clean history and a README a stranger can follow. An empty or messy profile proves nothing.

Give every project an evidence ID (EV-01, EV-02, ...) that names a folder or file, and cite the ID on the resume line. The ID is for you and for your check script; on the final resume you would replace it with a short link or project name.

Some employers publish their own rules. For U.S. federal jobs, the USAJOBS help center says your resume must be two pages or less and must show how you meet the qualifications and requirements in the job announcement; each job entry needs start and end dates with month and year and the hours you worked per week; and the hiring agency uses the information in your resume to confirm whether you have the required qualifications. The page ties the two-page limit to the federal Merit Hiring Plan. Those rules apply to federal applications only; other employers set their own.

The course's advice for everyone else: keep it short enough that you can talk for two minutes about every line; put projects with evidence near the top if your security work history is thin; describe earlier non-security jobs honestly by what they show, such as documentation, inventory systems or shift handoffs; and cut words you cannot defend. "Expert" and "mastered" invite questions you will lose. "Production" is wrong for lab work on FAKE data; if you have real production experience from a job, your work history is the evidence, not a lab repo.

### Reading a job posting

A **job posting** is an employer's public description of an open role: its duties, required and preferred qualifications, and how to apply. [Security roles and career paths](../01_Security_orientation/01-02_careers.md) (Lesson 1.2) taught you to read one by its verbs to find the job family. Here you read it a second way: as a list of items to match against evidence.

Split the qualifications into required and preferred and take each line separately. How strictly a particular employer applies its own list is up to that employer, and this course has no data on it, so the course's advice is simple: for each item, write down the evidence ID that supports it or the word GAP. A required gap is a learning priority in the sense of [Assessing your own competence](28-04_self-assessment.md) (Lesson 28.4), or an honest sentence in an interview ("I have read Linux logs in labs; I have not worked with Windows event logs yet"). It is never a reason to add a claim you cannot support.

Employers may receive applications through an **applicant tracking system (ATS)**, software that collects applications, stores them and moves candidates through hiring steps. How a given system parses or ranks a resume depends on the product and on how the employer set it up. This course found no official or primary source that describes ATS behavior in general, so it cites none and repeats none of the percentages that circulate online. The course's advice: use plain text layout and standard section headings, use the posting's own words where they are true for you, and do not put text in images or tables.

### Worked example: check the resume against the evidence

The block builds Sam's FAKE portfolio as a local git repository with four commits, each with a fixed identity and date, and writes `evidence-FAKE.csv` (ID, path, title, tags) and `resume-FAKE.txt`. `resume-check.py` reads every bullet (a line starting with "- ") and applies three rules: the line cites an evidence ID that exists; it uses no word from a fixed list of overstated words; and if it starts with a month, that month matches the commit that first added the evidence's folder (`git log --diff-filter=A`).

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m28lab/job-search if it is not there yet and work in it
mkdir -p ~/m28lab/job-search && cd ~/m28lab/job-search
# Remove any earlier portfolio folder and make a new, empty Git repository there with main as the first branch
rm -rf portfolio && git init -q -b main portfolio
# Define gc DATE MESSAGE, used for every commit below
gc() {  # commit everything with a fixed FAKE identity and a fixed date
  # In a subshell, go into portfolio, stage every file (-A) and commit quietly with the FAKE identity and the given date
  ( cd portfolio && git add -A &&
    GIT_AUTHOR_NAME="Sam Example (FAKE)" GIT_AUTHOR_EMAIL=sam@example.net \
    GIT_COMMITTER_NAME="Sam Example (FAKE)" GIT_COMMITTER_EMAIL=sam@example.net \
    GIT_AUTHOR_DATE="$1" GIT_COMMITTER_DATE="$1" git commit -q -m "$2" )
}
# Make one folder per project
for p in log-parser detection-rule risk-register runbook; do mkdir -p portfolio/$p; done
# Write the first project's README (one title line)
printf '# Failed-login summary (course lab, FAKE data)\n' > portfolio/log-parser/README.md
# Commit it, dated 2027-01-10
gc 2027-01-10T18:00:00Z "Add failed-login summary project"
# Write the second project's README
printf '# Password-spray detection rule (course lab, FAKE data)\n' > portfolio/detection-rule/README.md
# Commit it, dated 2027-01-24
gc 2027-01-24T18:00:00Z "Add detection rule with FAKE test logs"
# Write the third project's README
printf '# Risk register scorer (course lab, FAKE data)\n' > portfolio/risk-register/README.md
# Commit it, dated 2027-02-14
gc 2027-02-14T18:00:00Z "Add risk register scorer"
# Write the fourth project's README
printf '# Stale-account runbook (course lab, FAKE data)\n' > portfolio/runbook/README.md
# Commit it, dated 2027-03-05
gc 2027-03-05T18:00:00Z "Add runbook with dry run and rollback"
# List the commits oldest first (--reverse): short ID, date, message, without a pager or colours
git -C portfolio -c core.pager=cat log --no-color --reverse --format='%h %ad %s' --date=short
# Write the FAKE evidence list: ID, path in the portfolio, title, tags
cat > evidence-FAKE.csv <<'EOF'
id,path,title,tags
EV-01,log-parser/,Failed-login summary from FAKE auth logs,python;linux;auth;triage;git
EV-02,detection-rule/,Password-spray detection rule tested on FAKE logs,detection;rule;test;spray
EV-03,risk-register/,Risk register scorer on a FAKE register,python;risk;register;scoring
EV-04,runbook/,Stale-account runbook with dry run and rollback,runbook;shell;dry-run;rollback;git
EOF
# Write Sam's FAKE resume
cat > resume-FAKE.txt <<'EOF'
FAKE resume for a course lab. Sam Example (FAKE) is not a real person.
Sam Example (FAKE) | sam@example.net | portfolio: sam-example-fake (local repo)

PROJECTS (course labs, FAKE data)
- 2027-01 Wrote a Python parser that summarizes failed logins in FAKE auth logs [EV-01]
- 2027-01 Built and tested a password-spray detection rule on FAKE logs [EV-02]
- 2027-02 Expert in risk management; built a risk register scorer [EV-03]
- 2027-02 Wrote a stale-account runbook with a dry run and a rollback file [EV-04]
- 2027-03 Hardened Windows servers on a production network
- 2027-01 Mastered incident response [EV-09]

SKILLS
- Python, shell and git [EV-01, EV-04]
EOF
# Write resume-check.py: checks every resume bullet against the portfolio evidence
cat > resume-check.py <<'EOF'
#!/usr/bin/env python3
"""Check every resume bullet against portfolio evidence (teaching model, FAKE data).
Usage: resume-check.py RESUME EVIDENCE.csv REPO   Exit 1 if any bullet has a problem."""
import csv, re, subprocess, sys
OVERSTATED = ['expert', 'mastered', 'guru', 'world-class', 'extensive', 'seasoned', 'production']
resume, evidence, repo = sys.argv[1:4]
with open(evidence, newline='') as f:
    ev = {row['id']: row for row in csv.DictReader(f)}

def added_month(path):
    """Month (YYYY-MM) of the commit that first added files under path."""
    out = subprocess.run(['git', '-C', repo, 'log', '--diff-filter=A', '--format=%ad',
                          '--date=format:%Y-%m', '--', path],
                         capture_output=True, text=True, check=True).stdout.split()
    return out[-1] if out else None

checked = bad = 0
for n, line in enumerate(open(resume).read().splitlines(), 1):
    if not line.startswith('- '):
        continue
    checked += 1
    text = line[2:]
    problems = []
    ids = re.findall(r'EV-\d+', text)
    if not ids:
        problems.append('no evidence ID: unsupported claim')
    for i in ids:
        if i not in ev:
            problems.append('%s is not in the evidence list' % i)
    for w in OVERSTATED:
        if re.search(r'\b%s\b' % re.escape(w), text, re.I):
            problems.append('overstated word: %s' % w)
    m = re.match(r'(\d{4}-\d{2}) ', text)
    if m:
        for i in ids:
            if i in ev:
                month = added_month(ev[i]['path'])
                if month != m.group(1):
                    problems.append('date %s, but %s was committed %s' % (m.group(1), i, month))
    print('line %2d  %-7s %s' % (n, 'OK' if not problems else 'PROBLEM', text[:58]))
    for p in problems:
        print('           - ' + p)
    bad += bool(problems)
print('bullets checked: %d, OK: %d, with problems: %d' % (checked, checked - bad, bad))
sys.exit(1 if bad else 0)
EOF
# Check the resume; keep the exit code in rc instead of stopping the block
rc=0; python3 resume-check.py resume-FAKE.txt evidence-FAKE.csv portfolio || rc=$?
# Print the exit code
echo "resume-check exit code: $rc"
)
```
```text
e7a98f4 2027-01-10 Add failed-login summary project
4eaf8a5 2027-01-24 Add detection rule with FAKE test logs
d6c5956 2027-02-14 Add risk register scorer
615d3e6 2027-03-05 Add runbook with dry run and rollback
line  5  OK      2027-01 Wrote a Python parser that summarizes failed login
line  6  OK      2027-01 Built and tested a password-spray detection rule o
line  7  PROBLEM 2027-02 Expert in risk management; built a risk register s
           - overstated word: expert
line  8  PROBLEM 2027-02 Wrote a stale-account runbook with a dry run and a
           - date 2027-02, but EV-04 was committed 2027-03
line  9  PROBLEM 2027-03 Hardened Windows servers on a production network
           - no evidence ID: unsupported claim
           - overstated word: production
line 10  PROBLEM 2027-01 Mastered incident response [EV-09]
           - EV-09 is not in the evidence list
           - overstated word: mastered
line 13  OK      Python, shell and git [EV-01, EV-04]
bullets checked: 7, OK: 3, with problems: 4
resume-check exit code: 1
```

Three of seven bullets pass. The four problems are typical. Line 7 calls Sam an expert on the strength of one lab. Line 8 is real work with the wrong month: the runbook was committed on March 5, 2027, so the line should say 2027-03. Line 9 has no evidence at all and claims production work that a course lab cannot show. Line 10 cites EV-09, which does not exist, under the word "mastered." Exit code 1 means at least one bullet failed, so the check could run before every application.

Know the script's limits. It checks that a claim points somewhere, not that the evidence is good: a cited README with one heading would pass. The word list is short and fixed, and a date check only works when the evidence is in git with honest dates.

How the date check works: for each cited ID, `added_month` runs `git log --diff-filter=A -- PATH`, which lists only the commits that added a file under that folder, newest first. `--format=%ad --date=format:%Y-%m` prints each one's author date as year and month, and the script keeps the last line, the oldest. The block set author and committer dates to the same value, so here it makes no difference which one is read; in a repository where they differ (a rebase changes the committer date, for example), this check uses the author date. The line `rc=0; python3 ... || rc=$?` stores the script's exit code without letting `set -e` stop the block.

### Worked example: match a posting to the evidence

`posting-1-FAKE.txt` is a FAKE posting for a junior analyst; its first line says FAKE, and the script refuses a posting whose first line does not. `posting-match.py` reads only the Required and Preferred sections and matches each item against the evidence tags by shared words.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the job-search lab folder ~/m28lab/job-search
cd ~/m28lab/job-search
# Write the first FAKE job posting
cat > posting-1-FAKE.txt <<'EOF'
FAKE job posting for a course lab. Not a real employer, opening or person.
Role: Junior Security Analyst (FAKE), Example Research (FAKE), posted 2027-03-10
Duties:
- Work the alert queue on a day shift and write ticket notes
Required:
- Triage alerts and escalate confirmed incidents
- Read Linux authentication logs
- Read Windows event logs
- Write Python or shell scripts to automate checks
- Use git for version control
Preferred:
- Write and test detection rules
- Use a SIEM such as Splunk or Elastic
- Security+ or a similar certification
EOF
# Write posting-match.py: splits a posting into required and preferred items and matches each to evidence
cat > posting-match.py <<'EOF'
#!/usr/bin/env python3
"""Split a FAKE job posting into required and preferred items and match each one to
evidence tags by shared words (teaching model). Usage: posting-match.py POSTING EVIDENCE.csv"""
import csv, re, sys
posting, evidence = sys.argv[1:3]
lines = open(posting).read().splitlines()
if not lines or not lines[0].startswith('FAKE'):
    sys.exit('refusing: the first line of a lab posting must say FAKE')

def words(s):
    return {w.rstrip('s') for w in re.findall(r'[a-z0-9+-]+', s.lower())}

with open(evidence, newline='') as f:
    ev = sorted(csv.DictReader(f), key=lambda r: r['id'])
section, items = None, []
for line in lines[1:]:
    head = line.strip().rstrip(':').lower()
    if head in ('duties', 'required', 'preferred'):
        section = head
    elif line.startswith('- ') and section in ('required', 'preferred'):
        items.append((section, line[2:]))
covered = {'required': [0, 0], 'preferred': [0, 0]}
for section, item in items:
    hits = []
    for row in ev:
        shared = sorted(words(item) & words(row['tags'].replace(';', ' ')))
        if shared:
            hits.append('%s (%s)' % (row['id'], ', '.join(shared)))
    covered[section][1] += 1
    covered[section][0] += bool(hits)
    print('%-9s %s' % (section.upper(), item))
    print('          ' + ('; '.join(hits) if hits else 'GAP: no evidence yet'))
for s in ('required', 'preferred'):
    print('%s items with evidence: %d of %d' % (s, covered[s][0], covered[s][1]))
EOF
# Match the first posting against Sam's evidence
python3 posting-match.py posting-1-FAKE.txt evidence-FAKE.csv
)
```
```text
REQUIRED  Triage alerts and escalate confirmed incidents
          EV-01 (triage)
REQUIRED  Read Linux authentication logs
          EV-01 (linux)
REQUIRED  Read Windows event logs
          GAP: no evidence yet
REQUIRED  Write Python or shell scripts to automate checks
          EV-01 (python); EV-03 (python); EV-04 (shell)
REQUIRED  Use git for version control
          EV-01 (git); EV-04 (git)
PREFERRED Write and test detection rules
          EV-02 (detection, rule, test)
PREFERRED Use a SIEM such as Splunk or Elastic
          GAP: no evidence yet
PREFERRED Security+ or a similar certification
          GAP: no evidence yet
required items with evidence: 4 of 5
preferred items with evidence: 1 of 3
```

Four of five required items have evidence and one of three preferred items does. "Read Windows event logs" is a required gap; [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5) covers it, and the honest fix is a new project with its own evidence ID, not a new resume line. The SIEM and certification gaps are preferred items. Word matching is crude. `words()` lowercases the text, keeps runs of letters, digits, plus signs and hyphens, and strips any trailing "s" so "rules" matches "rule"; it also cuts "access" to "acce", which only works because both sides are cut the same way. An item counts as covered when its word set shares at least one word with a row's tags (`&` is set intersection). So "Read Linux authentication logs" matched EV-01 on the single word "linux." Treat the output as a draft list for a human to read, not a verdict.

The picture puts the two worked examples' results side by side: each resume bullet against the evidence, and posting 1's items against the same evidence.

![Sam's FAKE resume checked against the portfolio evidence, from the first worked example, and the first FAKE posting matched to the same evidence, from the second. Resume: 7 bullets, 3 OK and 4 with problems. Line 7 uses the overstated word expert. Line 8 says 2027-02 but EV-04 was first committed on 2027-03-05. Line 9 cites no evidence and claims production work. Line 10 cites EV-09, which is not in the evidence list, and says mastered. Lines 5, 6 and 13 pass. Posting: required items with evidence 4 of 5, the gap is Read Windows event logs; preferred items with evidence 1 of 3, the gaps are a SIEM and a certification. A gap is a learning priority or an honest sentence, never a new claim. The matches are word matches for a person to read, not a verdict](assets/28-05-claims.svg)

> Optional: publishing to GitHub. Everything in this lesson works with local git. If you want a public profile, you need a GitHub account; GitHub's pricing page lists unlimited public and private repositories on the Free plan. Create the repository as private first and run the pre-publish checklist from [Building a portfolio](28-03_portfolio.md) (Lesson 28.3): no secrets anywhere in history, FAKE labels on all lab data, a license and a README, and no employer or customer data. If a secret was ever committed, GitHub Docs say to revoke or rotate it first, because a rewritten history does not remove copies in clones, forks, cached views or pull requests.

### Check your understanding

1. Line 8 of the CV describes real work but failed the check. Explain to its author what was wrong and why an interviewer cares.
2. The posting check marked "Read Linux authentication logs" as covered. Explain to a job seeker what they should still verify by hand before claiming it.

## Technical interviews: explaining your reasoning out loud

### The problem

An interviewer asks Sam a log question from Module 14: 40 failed VPN logins for Theo Gray (`tgray`) from 198.51.100.23, then one success from the same address. Sam answers in two sentences: brute force, block the address, reset the password. That might even be right. But the interviewer cannot tell how Sam got there, and if Theo was simply traveling and mistyped his password, the answer cut off a real user without checking anything.

### Kinds of interview questions

A **technical interview** is an interview that tests job skills by asking the candidate to solve or explain a technical problem, often out loud. It may be one of several rounds and may sit inside a structured interview.

A **structured interview**, in OPM's words, asks all candidates the same predetermined questions in the same order and evaluates all responses with the same rating scale and standards for acceptable answers. OPM's guide describes two kinds of question:

- A **behavioral interview** question asks about past behavior relevant to a competency, on OPM's stated premise that past behavior in similar circumstances best predicts future behavior. OPM's example: describe a situation in which you dealt with individuals who were difficult, hostile or distressed.
- A **situational interview** question presents a realistic job scenario and asks what you would do. OPM's example begins with a very angry client walking up to your desk.

The guide also describes probes, follow-up questions that clarify an answer, and asks interviewers to use very similar probes for all candidates. Its example probes are grouped into situation, action and outcome.

For behavioral questions, a common answer shape is the **STAR method**: Situation, Task, Action, Result. The Oregon Department of Consumer and Business Services describes it as a structured manner of responding to a behavioral-based question and advises saying "I," not "we," for the action. A FAKE example from Sam, about this lesson's lab:

- Situation: "Before applying, I ran a check of my resume against my portfolio's evidence."
- Task: "Every claim had to cite an evidence ID and match its commit date."
- Action: "I removed two claims I could not support, corrected one date and replaced 'expert' with what I built."
- Result: "All five remaining bullets pass, and I can show the commit behind each one."

Note what the example does not do: it does not call a course lab a job, and it does not claim a result Sam cannot show.

### Thinking aloud

**Think-aloud** is saying your reasoning out loud, continuously, while you work a problem. The term comes from usability testing, where Jakob Nielsen describes asking participants to use a system while continuously thinking out loud. In an interview it lets the interviewer score your reasoning instead of guessing at it from your conclusion.

The course's advice is five moves, the same ones good triage uses:

1. State your assumptions. "I'm assuming all 41 events came from the same address, as the alert says."
2. Ask a clarifying question. A question may leave details out; asking for them is part of the answer.
3. Check evidence before concluding. Name the log and the field you would look at, not just "investigate."
4. Say what would change your answer. "If Theo was traveling, this is a benign true positive." (From [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4): an alert that fired correctly on real activity that turns out to be legitimate.) That shows you hold the conclusion as a hypothesis.
5. Admit limits. "I'm not sure how your VPN records MFA; I would escalate with what I found." A follow-up probe can expose a bluff.

Pauses are fine. A silent minute followed by a clear plan beats a fast guess.

### Worked example: score two answers to the same question

`rubric.json` holds the five moves as criteria, each scored 0 (not shown), 1 (shown in general terms) or 2 (shown and tied to a fact from the question). Three levels are fewer than the five to seven OPM suggests, but enough for a lab. The rubric is written before any answer is scored, and every candidate gets the same question. `score.py` looks for indicator phrases in the candidate's lines and prints the line numbers it used, the way a rater's notes support each rating. Indicators only point a human at lines; they cannot judge whether the reasoning is right.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the job-search lab folder ~/m28lab/job-search
cd ~/m28lab/job-search
# Write the structured interview rubric
cat > rubric.json <<'EOF'
{
 "scale": {"0": "not shown", "1": "shown in general terms", "2": "shown and tied to a fact from the question"},
 "criteria": [
  {"id": "assumptions", "name": "States assumptions", "indicators": ["assum", "i'll treat", "taking it that"]},
  {"id": "clarify", "name": "Asks a clarifying question", "indicators": ["?"]},
  {"id": "evidence", "name": "Checks evidence before concluding", "indicators": ["check", "look at", "compare", "search", "query"]},
  {"id": "change", "name": "Says what would change the answer", "indicators": ["would change", "would point", "would mean", "if instead", "unless"]},
  {"id": "limits", "name": "Admits limits", "indicators": ["not sure", "don't know", "do not know", "can't tell", "cannot tell", "escalate", "i would need"]}
 ]
}
EOF
# Write the first FAKE interview question and its facts
cat > question-1-FAKE.json <<'EOF'
{"id": "Q1 (technical, FAKE)",
 "text": "The SIEM shows 40 failed VPN logins for tgray from 198.51.100.23 between 02:00 and 02:13 UTC, then one successful login from the same address at 02:14 UTC. Walk me through what you would do.",
 "facts": ["tgray", "198.51.100.23", "40", "02:00", "02:13", "02:14"]}
EOF
# Write the first FAKE answer transcript
cat > transcript-a-FAKE.txt <<'EOF'
FAKE interview transcript for a course lab. I = interviewer, C = candidate (Sam Example, FAKE).
I: (asks Q1)
C: That is a brute-force attack and the account is compromised.
C: I'm assuming it's an attack because 40 failures and then a success is always an attack.
C: I would block 198.51.100.23 at the firewall and reset the password.
I: Anything else?
C: No, that covers it.
EOF
# Write score.py: scores the candidate's lines in a transcript against the rubric
cat > score.py <<'EOF'
#!/usr/bin/env python3
"""Score the candidate's lines in a FAKE transcript against a structured rubric.
Keyword indicators only point a human rater at lines; they cannot judge whether the
reasoning is right. Usage: score.py RUBRIC.json QUESTION.json TRANSCRIPT"""
import json, sys, textwrap
rubric = json.load(open(sys.argv[1]))
question = json.load(open(sys.argv[2]))
path = sys.argv[3]
cand = [(n, l[3:]) for n, l in enumerate(open(path).read().splitlines(), 1) if l.startswith('C: ')]
facts = [f.lower() for f in question['facts']]
print(question['id'] + ':')
print(textwrap.fill(question['text'], 76, initial_indent='  ', subsequent_indent='  '))
print('transcript: %s (%d candidate lines)' % (path, len(cand)))
total = 0
for c in rubric['criteria']:
    hits = [n for n, t in cand if any(i in t.lower() for i in c['indicators'])]
    specific = [n for n, t in cand if n in hits and any(f in t.lower() for f in facts)]
    score = 0 if not hits else (2 if specific else 1)
    total += score
    print('  %-36s %d/2  lines: %s' % (c['name'], score, ', '.join(map(str, hits)) or '-'))
print('total: %d of %d' % (total, 2 * len(rubric['criteria'])))
EOF
# Score transcript A
python3 score.py rubric.json question-1-FAKE.json transcript-a-FAKE.txt
)
```
```text
Q1 (technical, FAKE):
  The SIEM shows 40 failed VPN logins for tgray from 198.51.100.23 between
  02:00 and 02:13 UTC, then one successful login from the same address at
  02:14 UTC. Walk me through what you would do.
transcript: transcript-a-FAKE.txt (4 candidate lines)
  States assumptions                   2/2  lines: 4
  Asks a clarifying question           0/2  lines: -
  Checks evidence before concluding    0/2  lines: -
  Says what would change the answer    0/2  lines: -
  Admits limits                        0/2  lines: -
total: 2 of 10
```

Sam's first answer scores 2 of 10. The only credit is for line 4, which states an assumption tied to the 40 failures, and that is exactly where keyword scoring fails: the assumption is that this pattern is "always an attack," which is false. A human rater would score that line down. No question, no evidence check, nothing that could change the answer, no limits.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the job-search lab folder ~/m28lab/job-search
cd ~/m28lab/job-search
# Write a second FAKE answer to the same question
cat > transcript-b-FAKE.txt <<'EOF'
FAKE interview transcript for a course lab. I = interviewer, C = candidate (Sam Example, FAKE).
I: (asks Q1)
C: Before I decide anything, can I ask whether tgray normally connects to the VPN at night?
I: Assume you don't know yet.
C: Then I'm assuming the 40 failures and the success at 02:14 all came from 198.51.100.23, as the alert says.
C: First I would check the VPN log for the session that started at 02:14: what it reached and whether MFA was completed.
C: Next I would search for failures from 198.51.100.23 against other accounts, because many accounts would point to password spraying.
C: If tgray tells us he was traveling and mistyped his password, that would change my answer to a benign true positive.
C: I'm not sure how your VPN records MFA, so I would escalate to Tier 2 with what I found rather than guess.
EOF
# Score transcript B
python3 score.py rubric.json question-1-FAKE.json transcript-b-FAKE.txt
)
```
```text
Q1 (technical, FAKE):
  The SIEM shows 40 failed VPN logins for tgray from 198.51.100.23 between
  02:00 and 02:13 UTC, then one successful login from the same address at
  02:14 UTC. Walk me through what you would do.
transcript: transcript-b-FAKE.txt (6 candidate lines)
  States assumptions                   2/2  lines: 5
  Asks a clarifying question           2/2  lines: 3
  Checks evidence before concluding    2/2  lines: 6, 7
  Says what would change the answer    2/2  lines: 7, 8
  Admits limits                        1/2  lines: 9
total: 9 of 10
```

The second answer scores 9 of 10 on the same question and the same scale. Sam asks about Theo's normal VPN use, states the assumption, names two specific checks (the 02:14 session and failures against other accounts), says what would point to password spraying and what would make it a benign true positive, and admits not knowing how the VPN records MFA. That last line scored 1, not 2, because it names no fact from the question; "I'm not sure whether Theo's 02:14 session passed MFA" would have earned the 2. The conclusion is not certain in either answer. The difference is that the interviewer can now see the path.

Know what this score cannot tell you. It counts phrases on lines; it cannot tell whether the checks you name are the right ones, whether your conclusion is correct, how a real interviewer would rate you, or whether you would get the job. The 0 to 2 scale is this course's, not OPM's or any employer's. OPM's guide calls it essential to train the person who gives a structured interview, and its appendix on panels has members rate independently and then reach consensus; a script does neither.

The matching is also blunt: an indicator is any piece of text, so "check" also matches "checked" and "?" counts any question; a fact is matched the same way, so "40" would also match "140"; and a 2 needs an indicator and a fact on the same line. Use the score to find lines worth rereading, then judge them yourself or with a practice partner.

### Take-home tasks, references and offers

Some steps around an interview are not scored on a rubric, but they still test your judgment. This is the course's advice, not a rule from any employer or agency:

- Take-home tasks. Some employers send a task to finish on your own time. Ask how long it should take and what they will look at, keep to that time, and say in your write-up what you would do with more. Work only on the data they give you or in your own lab; never test a live system of theirs without written authorization, as [Law, ethics and permission](../01_Security_orientation/01-04_law-and-ethics.md) (Lesson 1.4) taught. Keep your own copy of the task and your answer, and do not publish their task without asking.
- References. Ask each person before you list them, tell them which role you applied for, and list only people who have seen your work. An instructor or lab partner can speak to course work; nobody should vouch for a job you did not do.
- Offers and pay. Pay depends on the employer, the role and the location, and this course gives no figures. Use public, dated sources such as those in [Security roles and career paths](../01_Security_orientation/01-02_careers.md) (Lesson 1.2), ask what the whole offer includes, and get the final offer in writing before you resign from anything.
- Never invent experience. A story you cannot back up in a probe or a reference call costs more than an honest gap.

### Check your understanding

3. Explain to a job seeker how to tell a behavioral question from a situational one, using "Tell me about a time you found a mistake in your own work" and "What would you do if your script disabled the wrong account?"
4. Transcript A scored 2 of 2 for stating an assumption. Explain to a fellow rater why a person should disagree with that score.
5. In transcript B, which line shows the candidate treating the conclusion as a hypothesis, and what words show it?

## Common mistakes

**Claiming skills the evidence does not show.** Every resume line can become an interview question. If no artifact backs it, cut it or turn it into a learning priority.

**Calling lab work production work.** Course labs on FAKE data show method, not production experience. Label them as labs; the label is honest and still valuable.

**Stuffing a resume with posting keywords.** Use the posting's words only where they are true for you. A keyword you cannot defend is a failed probe waiting to happen.

**Jumping to the conclusion.** A fast answer hides your reasoning. State assumptions, check evidence, and say what would change your mind.

**Bluffing past a gap.** "I don't know yet; here is how I would find out" is an answer a rubric can score. A confident wrong answer is not.

## Try it

This exercise takes about 55 minutes. Work in `~/m28lab/job-search`, the folder the worked examples built. Parts 1 to 3 reuse `portfolio/`, `evidence-FAKE.csv`, `resume-FAKE.txt`, `resume-check.py`, `posting-match.py`, `rubric.json` and `score.py`. If any of them is missing, or you want to start again, rerun the worked examples' blocks in order: the first rebuilds the portfolio, the evidence list, the resume and the checker; the second writes the posting matcher; the third writes the rubric and the scorer. Every block runs with your own user rights and changes nothing outside that folder. Parts 4 and 5 are writing only.

**Part 1: Fix the resume and run the check again**

Purpose: see the check pass once every bullet cites real evidence with the right month.

Do: the block makes Sam's fixes with `sed -i`, which edits `resume-FAKE.txt` in place: it drops "Expert in", changes the runbook month to 2027-03, and deletes the two lines with no valid evidence. Then it runs the check again. What changed, and what does the exit code say?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the job-search lab folder ~/m28lab/job-search
cd ~/m28lab/job-search
# Edit the resume in place: drop "Expert in", change the runbook month to 2027-03, delete the two lines with no valid evidence
sed -i -e 's/Expert in risk management; built/Built/' \
       -e 's/^- 2027-02 Wrote a stale/- 2027-03 Wrote a stale/' \
       -e '/Hardened Windows/d' -e '/Mastered/d' resume-FAKE.txt
# Check the fixed resume; keep the exit code in rc
rc=0; python3 resume-check.py resume-FAKE.txt evidence-FAKE.csv portfolio || rc=$?
# Print the exit code
echo "resume-check exit code: $rc"
)
```
```text
line  5  OK      2027-01 Wrote a Python parser that summarizes failed login
line  6  OK      2027-01 Built and tested a password-spray detection rule o
line  7  OK      2027-02 Built a risk register scorer [EV-03]
line  8  OK      2027-03 Wrote a stale-account runbook with a dry run and a
line 11  OK      Python, shell and git [EV-01, EV-04]
bullets checked: 5, OK: 5, with problems: 0
resume-check exit code: 0
```

Expected: five bullets, all OK, and exit code 0. The line numbers moved: the SKILLS bullet was line 13 and is now line 11, because two lines above it were deleted.

If it differs: running the block twice is safe; the second run finds nothing to change and prints the same lines. If a line still says PROBLEM, `resume-FAKE.txt` is not the worked example's version: rerun the first worked example block, which rewrites it, then this one. That is also how you undo Part 1. If the first worked example stopped at a `git commit`, a global git setting such as commit signing (`commit.gpgsign`) or a hooks folder (`core.hooksPath`) may be in the way; `git config --global --list` shows your settings.

**Part 2: Match a second posting**

Purpose: read a second posting the same way and compare your fit for two different roles.

Do: the block writes a FAKE posting for a GRC analyst and matches it against the same evidence. Is Sam a better or worse match on required items, and what would close the preferred gaps?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the job-search lab folder ~/m28lab/job-search
cd ~/m28lab/job-search
# Write a FAKE posting for a GRC analyst
cat > posting-2-FAKE.txt <<'EOF'
FAKE job posting for a course lab. Not a real employer, opening or person.
Role: GRC Analyst I (FAKE), Example Health Labs (FAKE), posted 2027-03-12
Required:
- Maintain a risk register and score risks
- Write runbooks with rollback steps
- Use git to track changes
Preferred:
- Map controls to NIST SP 800-53
- Collect audit evidence
EOF
# Match the GRC posting against the same evidence
python3 posting-match.py posting-2-FAKE.txt evidence-FAKE.csv
)
```
```text
REQUIRED  Maintain a risk register and score risks
          EV-03 (register, risk)
REQUIRED  Write runbooks with rollback steps
          EV-04 (rollback, runbook)
REQUIRED  Use git to track changes
          EV-01 (git); EV-04 (git)
PREFERRED Map controls to NIST SP 800-53
          GAP: no evidence yet
PREFERRED Collect audit evidence
          GAP: no evidence yet
required items with evidence: 3 of 3
preferred items with evidence: 0 of 2
```

Expected: all three required items have evidence and neither preferred item does (`3 of 3` and `0 of 2`). Read the matched words before you trust a line: "Use git to track changes" matched only on "git."

If it differs: if you see `refusing: the first line of a lab posting must say FAKE`, the posting's first line was changed; rerun the block, which rewrites the file. If Python reports a missing file, rerun the first two worked example blocks.

Now a support job, the usual first job for people who start in IT ([Security roles and career paths](../01_Security_orientation/01-02_careers.md) (Lesson 1.2)). The next block writes a third FAKE posting and matches it. Does the same evidence fit a first IT job, and what would you build to close the gaps?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the job-search lab folder ~/m28lab/job-search
cd ~/m28lab/job-search
# Write a FAKE posting for an IT support technician
cat > posting-3-FAKE.txt <<'EOF'
FAKE job posting for a course lab. Not a real employer, opening or person.
Role: IT Support Technician (FAKE), Example Public Library (FAKE), posted 2027-03-15
Duties:
- Work the help desk queue and help staff by phone and in person
Required:
- Solve help desk tickets and write clear ticket notes
- Reset passwords after checking who is asking
- Set up Windows laptops and printers
- Follow a runbook and escalate what it does not cover
Preferred:
- A+ or a similar certification
- Write small shell or Python scripts
EOF
# Match the support posting against the same evidence
python3 posting-match.py posting-3-FAKE.txt evidence-FAKE.csv
)
```
```text
REQUIRED  Solve help desk tickets and write clear ticket notes
          GAP: no evidence yet
REQUIRED  Reset passwords after checking who is asking
          GAP: no evidence yet
REQUIRED  Set up Windows laptops and printers
          GAP: no evidence yet
REQUIRED  Follow a runbook and escalate what it does not cover
          EV-04 (runbook)
PREFERRED A+ or a similar certification
          GAP: no evidence yet
PREFERRED Write small shell or Python scripts
          EV-01 (python); EV-03 (python); EV-04 (shell)
required items with evidence: 1 of 4
preferred items with evidence: 1 of 2
```

Expected: one of four required items and one of two preferred items have evidence. Sam's projects are all about security, so the daily work of support is missing. If support is your first target, build for it: a ticket written up as in [The help desk and the support ticket](../00_IT_support_fundamentals/00-01_help-desk-tickets.md) (Lesson 0.1), or a fault traced as in [A troubleshooting method](../00_IT_support_fundamentals/00-02_troubleshooting-method.md) (Lesson 0.2), each labeled as course work with its own evidence ID.

**Part 3: Score a situational answer**

Purpose: score an answer to a new situational question and turn a weak criterion into a strong sentence.

Do: the block writes a question about a reported phishing email and Sam's answer, then scores it. Which moves are missing? Then write one sentence that would earn a 2 on one of them: it needs an indicator phrase and a fact from the question on the same line.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the job-search lab folder ~/m28lab/job-search
cd ~/m28lab/job-search
# Write a FAKE question about a reported phishing email
cat > question-2-FAKE.json <<'EOF'
{"id": "Q2 (situational, FAKE)",
 "text": "At 09:05 UTC mpatel forwards an email that asks her to re-enter her password at portal-login.example.net. Two other staff received the same email. What would you do?",
 "facts": ["mpatel", "portal-login.example.net", "09:05", "two other"]}
EOF
# Write Sam's FAKE answer to it
cat > transcript-c-FAKE.txt <<'EOF'
FAKE interview transcript for a course lab. I = interviewer, C = candidate (Sam Example, FAKE).
I: (asks Q2)
C: First, did mpatel click the link or type her password?
I: She says she clicked but did not type anything.
C: I would check the proxy logs for portal-login.example.net to see who else visited it.
C: I would get the message pulled from every mailbox that received it.
C: If her password was typed after all, that would change this from a phishing report to an account compromise.
EOF
# Score Sam's answer
python3 score.py rubric.json question-2-FAKE.json transcript-c-FAKE.txt
)
```
```text
Q2 (situational, FAKE):
  At 09:05 UTC mpatel forwards an email that asks her to re-enter her
  password at portal-login.example.net. Two other staff received the same
  email. What would you do?
transcript: transcript-c-FAKE.txt (4 candidate lines)
  States assumptions                   0/2  lines: -
  Asks a clarifying question           2/2  lines: 3
  Checks evidence before concluding    2/2  lines: 5
  Says what would change the answer    1/2  lines: 7
  Admits limits                        0/2  lines: -
total: 5 of 10
```

Expected: `total: 5 of 10`. Two criteria score 0 (States assumptions and Admits limits), and line 7 earns only 1 for what would change the answer because it names no fact from the question.

If it differs: if Python reports that `rubric.json` or `score.py` is missing, rerun the third worked example block (the one that scores transcript A), then this one. Rerunning this block is safe; it rewrites both of its files.

**Part 4: Write a GAP line and an honest answer**

Purpose: practice the decision this lesson keeps asking for: what to do with a required item you cannot support.

Do: in a text file of your own, such as `gaps-FAKE.txt` in the same folder, write two things for the one required gap in posting 1, "Read Windows event logs": a GAP line with the item, the plan to close it and the evidence that would close it; and the one or two sentences you would say if an interviewer asked about Windows logs. No command is needed.

Expected: the GAP line names a concrete next piece of evidence (a project with a new evidence ID), not a resume edit. The interview answer says what you have done, says plainly what you have not, and says how you would close the gap.

If it differs: if your plan says "add Windows logs to the resume" or your answer starts with "I'm familiar with," rewrite it. That is a claim without evidence, the first thing the resume check flags.

**Part 5: Write a STAR answer**

Purpose: answer a behavioral question in the first person without inflating lab work.

Do: write four short lines, Situation, Task, Action and Result, that answer "Tell me about a time you found a mistake in your own work," using the line 8 date problem from the first worked example and Part 1.

Expected: each line says "I," not "we"; the Result is something you can show, such as the passing run; and nothing calls the course lab a job.

If it differs: if the Result claims more than the run shows ("now my resume is perfect"), cut it back to what the output and the commit prove.

## Summary

- Treat every resume line as a claim: give it an evidence ID that points to a project, a file or a commit, and check it before you apply.
- Labeled course labs, git history and a clean public profile are evidence; overstated words and production claims for lab work are not.
- Read a job posting as required and preferred items, and map each one to evidence or an honest gap.
- Federal resume rules come from USAJOBS; for ATS behavior in general this course found no official source, so its tips are labeled as advice.
- OPM's structured interviews ask every candidate the same questions and score them on one scale; questions are behavioral (past) or situational (hypothetical).
- Answer behavioral questions with STAR, in the first person, without inflating lab work.
- Think aloud with five moves: assumptions, a clarifying question, evidence, what would change the answer, and limits.
- Keyword scoring can point at lines but cannot judge reasoning; a human rater can.

### Key terms

- **Resume:** a short document that summarizes a person's education, work, projects and skills for a hiring decision.
- **Job posting:** an employer's public description of an open role: its duties, required and preferred qualifications, and how to apply.
- **Applicant tracking system (ATS):** software an employer uses to collect applications, store them and move candidates through hiring steps.
- **Technical interview:** an interview that tests job skills by asking the candidate to solve or explain a technical problem, often out loud.
- **Structured interview:** an interview in which every candidate gets the same predetermined, job-related questions in the same order, and every answer is scored on the same rating scale.
- **Behavioral interview:** an interview, or part of one, that asks about the candidate's past behavior in situations relevant to the job.
- **Situational interview:** an interview, or part of one, that presents a realistic hypothetical job scenario and asks what the candidate would do.
- **STAR method:** a way to answer behavioral questions by describing the Situation, Task, Action and Result.
- **Think-aloud:** saying your reasoning out loud, continuously, while you work a problem, so others can follow and assess it.

## Check your answers

1. **The month did not match the commit.** The resume said 2027-02, but EV-04's folder was first committed on 2027-03-05. An interviewer who opens the repository sees the mismatch and starts doubting the other dates too.
2. **That the evidence really shows it.** EV-01 matched on the single word "linux." Open the project and confirm it reads Linux authentication logs, then decide whether to name it in your application. A shared word is not proof.
3. **The first is behavioral, the second situational.** The first asks about something that happened; the second asks what you would do in a hypothetical scenario.
4. **The assumption is wrong.** Line 4 says 40 failures followed by a success is "always an attack." Stating an assumption is good; stating a false one as a certainty is not. The keyword rule cannot see the difference.
5. **Line 8.** "If Theo tells us he was traveling and mistyped his password, that would change my answer to a benign true positive." The words "would change my answer" show the conclusion is held as a hypothesis that evidence can overturn.

**Try it answers.**

1. The run printed `bullets checked: 5, OK: 5, with problems: 0` and `resume-check exit code: 0`. **Fewer claims, all supported.** The resume is shorter and every line now survives the check; line 7 reads `2027-02 Built a risk register scorer [EV-03]` and line 8 now starts `2027-03`.
2. The run printed `required items with evidence: 3 of 3` and `preferred items with evidence: 0 of 2`. **Better on required items, with two preferred gaps.** Mapping controls to NIST SP 800-53 and collecting audit evidence are Module 27 skills; a labeled project from those labs, with its own evidence ID, is the honest way to close them. The support posting printed `required items with evidence: 1 of 4` and `preferred items with evidence: 1 of 2`. **A first job is not an automatic match.** Honest evidence here is a labeled ticket, a password reset with the identity check written down, and a Windows setup guide.
3. The run printed `total: 5 of 10`, with `States assumptions 0/2` and `Admits limits 0/2`. **No assumptions and no limits.** A sentence that earns a 2 on limits: "I don't know whether `mpatel`'s account has MFA, so I would check that before deciding whether to reset her password."
4. **A plan for evidence, not a new resume line.** For example: "GAP (required): Read Windows event logs. Plan: work through the Windows logging and Sysmon lab again, write it up as a labeled project (course lab, FAKE data) with a new evidence ID, EV-05, and cite it only after it is committed." In an interview: "I've read Linux authentication logs in course labs. I haven't worked with Windows event logs yet; I'm building a lab project on them now." Any answer works if it states what you have done, names the gap and gives the next piece of evidence.
5. **First person, provable result.** For example: Situation: "While preparing a resume from my course portfolio, I ran a script that checks each line against my git history." Task: "Every dated line had to match the month its evidence was first committed." Action: "It flagged my runbook line: I had written February, but I committed it on March 5, 2027. I corrected the month and reread the other dates against the log." Result: "The check passed with exit code 0, and every date now matches a commit I can show."

## Sources and further reading

Sources checked as of November 20, 2026 (Module 28 review; first checked November 13, 2026). Sam Example (FAKE), the resumes, postings, employers, transcripts and evidence IDs are made-up teaching data.

- U.S. Office of Personnel Management, [Structured Interviews](https://www.opm.gov/policy-data-oversight/assessment-and-selection/structured-interviews/) (no date on page): the definition, same questions in the same order, same rating scale and standards, past and hypothetical behavior.
- U.S. Office of Personnel Management, [Structured Interviews: A Practical Guide](https://www.opm.gov/policy-data-oversight/assessment-and-selection/structured-interviews/guide.pdf) (September 2008): behavioral and situational questions with their premises and examples, rating scales of at least three levels aiming for five to seven, probes grouped by situation, action and outcome, note-taking, interviewer training, and panels that rate independently and then reach consensus.
- USAJOBS Help Center, [How do I write a resume for a federal job?](https://usajobshelp.opm.gov/hc/en-us/articles/52839989720851-How-do-I-write-a-resume-for-a-federal-job) (last edited October 21, 2026; the old help.usajobs.gov address now opens the help center home page): two pages or less, showing how you meet the qualifications, month and year dates, hours per week, and how the hiring agency uses the resume.
- Oregon Department of Consumer and Business Services, [The STAR method](https://www.oregon.gov/DCBS/jobs/Pages/the-STAR-method.aspx): Situation, Task, Action, Result for behavioral questions, and using "I."
- Nielsen Norman Group, Jakob Nielsen, [Thinking Aloud: The #1 Usability Tool](https://www.nngroup.com/articles/thinking-aloud-the-1-usability-tool/) (January 15, 2012): the think-aloud method in usability testing.
- GitHub Docs, [Removing sensitive data from a repository](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository): revoke or rotate a secret first; rewritten history does not remove copies in clones, forks, cached views or pull requests.
- GitHub, [Pricing](https://github.com/pricing): the Free plan lists unlimited public and private repositories.

---

Previous: [Assessing your own competence](28-04_self-assessment.md) (Lesson 28.4)

[Module 28 overview](00_Module_overview.md)

Next: [Mission 28](99_Mission.md)

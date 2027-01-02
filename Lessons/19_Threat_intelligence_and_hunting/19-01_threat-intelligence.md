# Lesson 19.1: Intelligence that drives decisions

Module 19: Threat intelligence and hunting · about 85 minutes · status: reviewed · facts checked 2026-11-06

## Why this matters

On Sunday, December 13, 2020, CISA, the U.S. Cybersecurity and Infrastructure Security Agency, issued Emergency Directive 21-01. It told U.S. federal civilian agencies to look for signs of compromise and to disconnect or power down SolarWinds Orion products immediately, and to report back by 12 p.m. Eastern Standard Time on Monday, December 14. CISA said disconnecting was the only known mitigation at the time. The same day, the security vendor FireEye published detection content for the attacker's backdoor, SUNBURST, in a public GitHub repository, in YARA, IOC and Snort formats. Snort is a network IDS like Suricata, and IOC files are lists of indicators, which [Indicators and OSINT](19-02_iocs-and-osint.md) (Lesson 19.2) covers.

That's intelligence doing its job. It reached people who had a decision to make (keep a trusted management tool running, or pull it), it arrived before they had to make it, and it said what to do. Most threat reports you'll read aren't like that. They're long, partly second-hand, and written for a general audience. This lesson is about turning that kind of material into something a named person can decide with, and about being honest when the material can't carry the decision.

## Before you start

- Recall hypotheses, observations, inferences and confidence from [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5). This lesson uses those words exactly as defined there.
- Know tactics, techniques and procedures (TTPs), MITRE ATT&CK, threat actors and campaigns from [Attack frameworks: kill chain and ATT&CK](../12_Threats_attacks_and_threat_modeling/12-07_attack-frameworks.md) (Lesson 12.7).
- Remember the Northstar portal incident from [Scoping and building a timeline](../16_Incident_response/16-02_incident-scoping.md) (Lesson 16.2), and control C1 from [Prioritizing and patching](../18_Vulnerability_management/18-04_patching.md) (Lesson 18.4): the portal takes requests only after a sign-in with a security key. It was verified on November 6 and is due to expire on November 20, 2026.
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3. Nothing in this lesson needs root; one block downloads MISP's taxonomies, so it needs the network. Tested on Kali 2026.2 with Python 3.13.12 and re-run on Ubuntu 24.04 under WSL2 with Python 3.12.3, with the same output.

Everything about the report in this lesson is made up: the Research Sector Exchange (RSX), report RSX-2026-114, its items, sources and the "account-verify campaign" label. The two rating tables come from real public data, MISP's machine-readable taxonomies, downloaded on November 6, 2026.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

**If you have not read one of these, this is enough to start:**

- [Scoping and building a timeline](../16_Incident_response/16-02_incident-scoping.md) (Lesson 16.2): On November 3, 2026, two staff submitted a form on a lookalike of Northstar's portal. Someone at 203.0.113.77 then signed in to their accounts and exported two datasets. Northstar found out on November 4.

## What you'll be able to do

- Write intelligence requirements that name a decision, a decider and a deadline, and use them to sort a report.
- Place report content at the strategic, operational, tactical or technical level and send it to the people who can use it.
- Grade sources and information with the Admiralty Code, spot circular reporting, and state a judgment with separate likelihood and confidence.

## Intelligence requirements

### The problem

After the portal incident, Northstar joined RSX, a made-up sharing community for research organizations. On Monday, November 9, 2026, RSX sent report RSX-2026-114: seven items about lookalike domains, attacker addresses, a persistence trick, an exfiltration address, a forecast and a warning. Jordan Lee (`jlee`) could forward it to everyone, read all of it carefully, or ignore it. None of those is a plan.

### Start from the decision

**Threat intelligence** is information about threats that has been collected, evaluated and analyzed so that it helps someone make a decision. The last part is what separates it from data. A list of IP addresses is data. "The addresses that replayed stolen portal credentials last week are still active, so a password alone must not open the portal" is intelligence, because it changes what someone does.

An **Intelligence requirement** is a question that intelligence must answer, tied to the decision it supports, the person who makes that decision and the date they need the answer. Military doctrine calls the most important ones priority intelligence requirements (PIRs), and many security teams borrow the name. The 2015 paper by MWR InfoSecurity, a UK security consultancy, written with the UK government's Centre for the Protection of National Infrastructure (CPNI) and its national computer emergency response team (CERT-UK), puts it plainly: "Requirements remain the cornerstone and a good entry point into the cycle."

A useful requirement has five parts:

- a question narrow enough to be answered ("Is the account-verify campaign still targeting our portal?", not "What are the threats?");
- the decision it feeds;
- a decider who will act on the answer;
- a deadline, because an answer after the decision is history;
- collection: places you expect the answer to come from. A requirement with no planned source isn't a requirement yet. It's a hope.

### Worked example: sort a report against requirements

Northstar has three made-up requirements. PIR-1 feeds Pat Walsh's (`pwalsh`) decision about extending C1. PIR-2 feeds Jordan's choice of detection work. PIR-3 feeds Dana's (`dana`) budget question about the vendor of Northstar's LIMS (laboratory information management system, the software that tracks samples and lab results). The triage script matches each report item to requirements by topic tags and reports gaps.

**Linux**

```bash
# Make the lab folder and move into it (-p: no error if it already exists)
mkdir -p ~/m19lab/intel && cd ~/m19lab/intel
# Write requirements.json: the intelligence requirements (who decides, by when, what decision, which sources)
cat > requirements.json <<'EOF'
[
 {"id": "PIR-1", "decider": "pwalsh", "needed_by": "2026-11-18",
  "question": "Is the account-verify campaign still targeting Northstar's portal or staff?",
  "decision": "extend control C1 (security-key sign-in) past November 20?",
  "topics": ["account-verify", "portal"], "collection": ["RSX reports", "proxy logs", "mail gateway"]},
 {"id": "PIR-2", "decider": "jlee", "needed_by": "2026-11-16",
  "question": "Which techniques does the campaign use after access that we might not detect?",
  "decision": "which detection work goes first in the next sprint?",
  "topics": ["persistence", "exfiltration"], "collection": ["RSX reports", "MITRE ATT&CK", "hunt results"]},
 {"id": "PIR-3", "decider": "dana", "needed_by": "2026-12-15",
  "question": "Are research-sector peers reporting attacks on the LIMS software we run?",
  "decision": "pay for the LIMS vendor's hardened release before January?",
  "topics": ["lims"], "collection": []}
]
EOF
# Write rsx-2026-114.json: the made-up RSX sharing-group report and its items
cat > rsx-2026-114.json <<'EOF'
{"id": "RSX-2026-114", "received": "2026-11-09", "tlp": "AMBER",
 "items": [
  {"id": "R1", "kind": "indicator", "topics": ["account-verify", "phishing"],
   "text": "Lookalike domains of the form portal.<org>.account-verify.example registered weekly since October"},
  {"id": "R2", "kind": "indicator", "topics": ["account-verify", "portal"],
   "text": "203.0.113.77, 203.0.113.80 and 203.0.113.84 replayed stolen portal credentials, last seen 2026-11-06"},
  {"id": "R3", "kind": "ttp", "topics": ["persistence"],
   "text": "After access, a scheduled task named after a vendor updater runs PowerShell every 30 minutes"},
  {"id": "R4", "kind": "indicator", "topics": ["exfiltration"],
   "text": "Exports were sent over HTTPS to 198.51.100.20"},
  {"id": "R5", "kind": "trend", "topics": ["account-verify"],
   "text": "The campaign is expected to target more university research portals in early 2027"},
  {"id": "R6", "kind": "ttp", "topics": ["payroll", "phishing"],
   "text": "A member saw invoice-themed phishing against payroll staff"},
  {"id": "R7", "kind": "warning", "topics": ["account-verify", "portal"],
   "text": "A new lookalike aimed at Northstar-type portals is expected around November 12"}
 ]}
EOF
# Write triage.py: matches each report item to the requirements it helps answer
cat > triage.py <<'PY'
"""Match report items to intelligence requirements (teaching tool, made-up records)."""
import json, sys
from datetime import date
reqs = json.load(open(sys.argv[1] if len(sys.argv) > 1 else 'requirements.json'))
report = json.load(open('rsx-2026-114.json'))
received = date.fromisoformat(report['received'])
print('Report %s received %s, %d items' % (report['id'], received, len(report['items'])))
matched = set()
for r in reqs:
    hits = [i['id'] for i in report['items'] if set(i['topics']) & set(r['topics'])]
    matched.update(hits)
    days = (date.fromisoformat(r['needed_by']) - received).days
    print('%s %s decides by %s (%d days): %s' % (r['id'], r['decider'], r['needed_by'], days, r['decision']))
    print('    items: %s' % (', '.join(hits) or 'none'))
    if not r['collection']:
        print('    GAP: no collection source is planned for this requirement')
    elif not hits:
        print('    nothing in this report; still collecting from: %s' % ', '.join(r['collection']))
for i in report['items']:
    if i['id'] not in matched:
        print('Answers no requirement: %s %s' % (i['id'], i['text']))
PY
# Run the triage on the report
python3 triage.py
```
```text
Report RSX-2026-114 received 2026-11-09, 7 items
PIR-1 pwalsh decides by 2026-11-18 (9 days): extend control C1 (security-key sign-in) past November 20?
    items: R1, R2, R5, R7
PIR-2 jlee decides by 2026-11-16 (7 days): which detection work goes first in the next sprint?
    items: R3, R4
PIR-3 dana decides by 2026-12-15 (36 days): pay for the LIMS vendor's hardened release before January?
    items: none
    GAP: no collection source is planned for this requirement
Answers no requirement: R6 A member saw invoice-themed phishing against payroll staff
```

Four items bear on PIR-1, the requirement with the nearest real consequence: C1 expires on November 20, and Pat needs an answer by the 18th. Two items bear on PIR-2. R6, payroll phishing, answers nothing Northstar asked. It may be true and interesting, and it still goes in the archive rather than anyone's inbox. That isn't a judgment that payroll phishing doesn't matter. It's a statement that nobody at Northstar has asked a question it answers, and if that's wrong, the fix is a new requirement.

PIR-3 is the more important finding. Nothing answered it, and nothing could have, because no collection source was ever planned. The report didn't fail PIR-3. Northstar did, by writing a question and never deciding where answers would come from.

Topic tags are a crude matcher, and you'd never trust them alone. Their value here is that they make the requirements explicit enough to check. Real teams do the same matching by reading, against a written list.

A few pieces of the script are new. `set(i['topics']) & set(r['topics'])` keeps only the tags both sets share, so an item matches a requirement when they share at least one tag. `date.fromisoformat('2026-11-18')` turns a YYYY-MM-DD string into a date. Subtracting one date from another gives a length of time, and its `.days` is the whole number of days: that's where 9, 7 and 36 come from (November 9 to December 15 is 21 days left in November plus 15). `', '.join(hits) or 'none'` prints `none` when the list is empty, because an empty string counts as false. `sys.argv[1] if len(sys.argv) > 1 else 'requirements.json'` reads a file name from the command line if you give one, which the Try it uses. Two edge cases are worth knowing. The GAP line appears whenever a requirement has no collection, even if an item happens to match it. An item whose tags match no requirement lands on the final "Answers no requirement" list.

### Check your understanding

1. PIR-1 has an answer date of November 18, not November 20. Why does the deadline sit before the decision date?
2. A colleague treats PIR-3's GAP line as the same as "nothing in this report." Explain the difference.

## Lifecycle and levels

### The problem

Even sorted, RSX-2026-114 mixes content for very different readers. A forecast about early 2027 means nothing to the SOC's blocklist. An IP address means nothing to the board. If everything goes to everyone, each reader has to do the sorting again, and most won't.

### The cycle

The **Intelligence lifecycle** is the repeating process that turns requirements into finished intelligence and back into better requirements. Versions differ in names and step counts. The MWR paper describes five steps:

- Requirements: what decisions need answers, set with the people who make them.
- Collection: gathering material from the sources planned for each requirement.
- Analysis: evaluating the material, comparing it, and drawing conclusions.
- Production and dissemination: writing the result for its audience and getting it to them in time.
- Evaluation: asking the consumers whether it met the requirement, and feeding their answers into the next round.

Evaluation is the step most programs skip, and it's the one that makes the cycle a cycle. Without it, collection keeps flowing to requirements nobody holds anymore.

### Four levels

The same paper sorts threat intelligence into four levels by who consumes it and how long it stays useful:

- **Strategic threat intelligence** is high-level information about changing risk, consumed by the board and senior decision-makers. It changes slowly and supports investment and risk decisions.
- **Operational threat intelligence** is information about a specific impending attack against the organization, consumed first by security managers and heads of incident response.
- **Tactical threat intelligence** describes attackers' tactics, techniques and procedures, consumed by defenders and incident responders who turn it into hunts, detections and hardening.
- **Technical threat intelligence** is data such as IP addresses, domains and file hashes, normally consumed through technical means, like automated matching in a SIEM. The paper warns that it often has a short life, because attackers can change an IP address or a hash easily.

These labels aren't universal. Some vendors use three levels, and some swap the meanings of tactical and operational. Use whichever set your organization agrees on, and define it. What matters is that each level has a known consumer. You'll handle technical intelligence in detail in [Indicators and OSINT](19-02_iocs-and-osint.md) (Lesson 19.2).

### Worked example: route the report and close the loop

The routing script drops items that answer no requirement, assigns each remaining item a level from its kind, and names the consumer. Then it prints the feedback each decider gave on November 12, three days after dissemination.

**Linux**

```bash
# Work in the lab folder
cd ~/m19lab/intel
# Write feedback.json: each decider's verdict on whether their requirement was answered
cat > feedback.json <<'EOF'
[
 {"requirement": "PIR-1", "verdict": "partial", "date": "2026-11-12",
  "reason": "R7 warns about Northstar-type portals but names no source, so it can't justify extending C1",
  "next": "ask RSX who reported R7 and how; search proxy and mail logs for account-verify since November 9"},
 {"requirement": "PIR-2", "verdict": "answered", "date": "2026-11-12",
  "reason": "R3 describes a behavior we can look for in our own telemetry",
  "next": "jlee starts a hunt for scheduled tasks that run PowerShell every 30 minutes"},
 {"requirement": "PIR-3", "verdict": "unanswered", "date": "2026-11-12",
  "reason": "nothing was collected",
  "next": "add the LIMS vendor's advisories and RSX's LIMS channel as collection sources"}
]
EOF
# Write route.py: routes each relevant item to its level and consumer, then shows the feedback
cat > route.py <<'PY'
"""Route relevant report items by level and show consumer feedback (teaching tool, made-up records)."""
import json
LEVELS = {  # level, consumer, typical use (after MWR, CPNI and CERT-UK, 2015)
    'trend':     ('strategic',   'leadership (pwalsh, dana)',    'risk and investment decisions'),
    'warning':   ('operational', 'incident lead (pwalsh, jlee)', 'prepare for a specific attack'),
    'ttp':       ('tactical',    'defenders (jlee)',             'hunts, detections, hardening'),
    'indicator': ('technical',   'SOC tools',                    'automated matching, short life'),
}
reqs = json.load(open('requirements.json'))
topics = {t for r in reqs for t in r['topics']}
report = json.load(open('rsx-2026-114.json'))
print('Dissemination of %s:' % report['id'])
for i in report['items']:
    if topics & set(i['topics']):
        level, who, use = LEVELS[i['kind']]
        print('  %-3s %-11s -> %-29s %s' % (i['id'], level, who, use))
print('Feedback:')
for f in json.load(open('feedback.json')):
    print('  %s %s (%s): %s' % (f['requirement'], f['verdict'].upper(), f['date'], f['reason']))
    print('      next: %s' % f['next'])
PY
# Show who gets which item, and the feedback
python3 route.py
```
```text
Dissemination of RSX-2026-114:
  R1  technical   -> SOC tools                     automated matching, short life
  R2  technical   -> SOC tools                     automated matching, short life
  R3  tactical    -> defenders (jlee)              hunts, detections, hardening
  R4  technical   -> SOC tools                     automated matching, short life
  R5  strategic   -> leadership (pwalsh, dana)     risk and investment decisions
  R7  operational -> incident lead (pwalsh, jlee)  prepare for a specific attack
Feedback:
  PIR-1 PARTIAL (2026-11-12): R7 warns about Northstar-type portals but names no source, so it can't justify extending C1
      next: ask RSX who reported R7 and how; search proxy and mail logs for account-verify since November 9
  PIR-2 ANSWERED (2026-11-12): R3 describes a behavior we can look for in our own telemetry
      next: jlee starts a hunt for scheduled tasks that run PowerShell every 30 minutes
  PIR-3 UNANSWERED (2026-11-12): nothing was collected
      next: add the LIMS vendor's advisories and RSX's LIMS channel as collection sources
```

Three of the six relevant items are technical and go to tools, not people. R3, the scheduled task that runs PowerShell every 30 minutes, is tactical: it describes behavior, which Jordan can look for even when the addresses change. R5 is the only strategic item and R7 the only operational one.

The level comes straight from each item's `kind` through the `LEVELS` table, and a kind the table doesn't list stops the script with a `KeyError`. That's a teaching shortcut. The analyst typed each kind by hand, and in real work you decide the level from what the item says and who can act on it, so one item can feed two levels: R2's addresses go to tools, and the conclusion drawn from them goes to Pat.

The picture puts the three verdicts on the cycle, with where each one sends the next piece of work.

![The five steps of the intelligence cycle in a loop: requirements, collection, analysis, production and dissemination, and evaluation, which feeds the next round. Below them, the three verdicts Northstar's deciders gave on November 12: PIR-1 partial, so jlee asks RSX who reported R7 and searches proxy and mail logs, which is collection again; PIR-2 answered, so jlee starts a hunt for scheduled tasks that run PowerShell every 30 minutes; PIR-3 unanswered, so the LIMS vendor's advisories and RSX's LIMS channel become collection sources](assets/19-01-cycle.svg)

The feedback is where the cycle earns its keep. PIR-2 was answered, and its next step is a hunt: the requirement turned into work. PIR-1 was only partly answered. Pat won't extend a control on a warning with no named source, so the next step goes back to collection, asking RSX where R7 came from. PIR-3 produced a collection plan, three days late. None of these outcomes is a failure. They're the evaluation step working: each decider said what they still need, and the next round of collection is aimed at it.

### Check your understanding

3. R2 lists addresses that replayed stolen credentials. Why route it to SOC tools and not to Pat, even though it bears on Pat's requirement?
4. Explain to a colleague which lifecycle step produced PIR-1's request back to collection, and what would happen without that step.

## Reliability and confidence

### The problem

Pat asked a fair question: who said R7? Every item in the report came from somewhere, and some of those somewheres are better than others. Three news stories saying the same thing might be three confirmations, or one blog post repeated three times. And when Jordan writes the answer for Pat, the words "likely" and "high confidence" have to mean something specific, or Pat will read them however she likes.

### Grading sources and information separately

The **Admiralty Code** is a two-part rating that grades a source's reliability from A (completely reliable) to F (reliability cannot be judged) and the information's credibility from 1 (confirmed by other sources) to 6 (truth cannot be judged). It's also called the NATO system, and the U.S. Army prints the same matrix in Appendix B of its manual FM 2-22.3. This lesson uses the wording of MISP's taxonomy, which the script prints. The two parts are deliberately separate: a usually reliable source can pass on something doubtful, and an unknown source can report something you can confirm yourself.

"Confirmed by other sources" means independent sources. **Circular reporting** is when several reports that seem to confirm each other all trace back to the same original source, so the apparent corroboration is one source counted several times. It happens constantly in threat reporting: a vendor blog appears, news sites write it up, a sharing group cites the news sites, and a later report cites the sharing group.

MISP, the open-source threat-sharing platform, publishes both scales as machine-readable taxonomies. The next block downloads the Admiralty scale and MISP's version of ICD 203's estimative language, which you'll use after the grading. It prints nothing when it succeeds, and its output isn't shown because the files can change. The `curl` options are: `-f` fail on an HTTP error instead of saving the error page, `-s` silent, `-S` still show errors, `-L` follow redirects, and `-O` save under the file's own name. Both taxonomies are called `machinetag.json`, so `mv` renames each one before the next download, and running the block twice is safe. Without a network the block fails with a `curl:` error, and the two scripts that read these files, `assess.py` and `judge.py`, stop with `FileNotFoundError`. In that case read their captured outputs below and carry on with the parts that don't need them.

**Linux**

```bash
# Make the data folder and move into it
mkdir -p ~/m19lab/intel/data && cd ~/m19lab/intel/data
# Download MISP's Admiralty scale taxonomy (-f fail on HTTP error, -s silent, -S show errors, -L follow redirects, -O keep its name), then rename it
curl -fsSLO https://raw.githubusercontent.com/MISP/misp-taxonomies/main/admiralty-scale/machinetag.json && mv machinetag.json admiralty-scale.json
# Download MISP's estimative language taxonomy the same way and rename it, since both files are called machinetag.json
curl -fsSLO https://raw.githubusercontent.com/MISP/misp-taxonomies/main/estimative-language/machinetag.json && mv machinetag.json estimative-language.json
```

The next block prints short hashes of the two files (`sha256sum` hashes each file, and `awk` prints the first 16 hex characters of each hash with its file name), then grades each relevant item. The analyst's draft grades are in `grades.json`. The script traces every cited source back to its origin and reports the strongest origin's reliability letter.

**Linux**

```bash
# Work in the lab folder
cd ~/m19lab/intel
# Hash both taxonomies and print the first 16 hex characters of each hash with the file name
sha256sum data/*.json | awk '{print substr($1, 1, 16), $2}'
# Write sources.json: each source's reliability letter and, for repeats, the source it was copied from
cat > sources.json <<'EOF'
[
 {"id": "S1", "name": "RSX member A, incident telemetry", "reliability": "b"},
 {"id": "S2", "name": "RSX member B, incident report", "reliability": "c"},
 {"id": "S3", "name": "security vendor blog, November 2", "reliability": "f"},
 {"id": "S4", "name": "news site 1", "reliability": "c", "derived_from": "S3"},
 {"id": "S5", "name": "news site 2", "reliability": "c", "derived_from": "S3"},
 {"id": "S6", "name": "news site 3", "reliability": "c", "derived_from": "S3"},
 {"id": "S7", "name": "unattributed post forwarded to RSX", "reliability": "f"}
]
EOF
# Write grades.json: the analyst's draft grade for each item (which sources, what credibility)
cat > grades.json <<'EOF'
[
 {"item": "R1", "sources": ["S1"],             "credibility": "2"},
 {"item": "R2", "sources": ["S1"],             "credibility": "2"},
 {"item": "R3", "sources": ["S1", "S2"],       "credibility": "1"},
 {"item": "R4", "sources": ["S2"],             "credibility": "3"},
 {"item": "R5", "sources": ["S4", "S5", "S6"], "credibility": "1"},
 {"item": "R7", "sources": ["S7"],             "credibility": "6"}
]
EOF
# Write assess.py: grades each item with the Admiralty Code, tracing every source back to its origin
cat > assess.py <<'PY'
"""Grade report items with the Admiralty Code and trace each source to its origin (teaching tool)."""
import json, sys
scale = json.load(open('data/admiralty-scale.json'))
label = {}
for v in scale['values']:
    for e in v['entry']:
        label[(v['predicate'], e['value'])] = e['expanded']
print('Source reliability values in the taxonomy:',
      ' '.join(k[1] for k in label if k[0] == 'source-reliability'))
sources = {s['id']: s for s in json.load(open(sys.argv[1] if len(sys.argv) > 1 else 'sources.json'))}

def origin(sid):
    while sources[sid].get('derived_from'):
        sid = sources[sid]['derived_from']
    return sid

for g in json.load(open('grades.json')):
    origins = sorted({origin(s) for s in g['sources']})
    best = min(sources[o]['reliability'] for o in origins)
    print('%s %s%s  %s / %s' % (g['item'], best.upper(), g['credibility'],
          label[('source-reliability', best)], label[('information-credibility', g['credibility'])]))
    print('    %d source(s) cited, %d independent origin(s): %s' % (len(g['sources']), len(origins),
          ', '.join('%s (%s)' % (o, sources[o]['reliability'].upper()) for o in origins)))
    if g['credibility'] == '1' and len(origins) < 2:
        print('    CHECK: rated "confirmed by other sources" with one origin: circular reporting')
PY
# Grade the items
python3 assess.py
```
```text
2ce14577fe2afc3d data/admiralty-scale.json
1010927d396f66f7 data/estimative-language.json
Source reliability values in the taxonomy: a b c d e f g
R1 B2  Usually reliable / Probably true
    1 source(s) cited, 1 independent origin(s): S1 (B)
R2 B2  Usually reliable / Probably true
    1 source(s) cited, 1 independent origin(s): S1 (B)
R3 B1  Usually reliable / Confirmed by other sources
    2 source(s) cited, 2 independent origin(s): S1 (B), S2 (C)
R4 C3  Fairly reliable / Possibly true
    1 source(s) cited, 1 independent origin(s): S2 (C)
R5 F1  Reliability cannot be judged / Confirmed by other sources
    3 source(s) cited, 1 independent origin(s): S3 (F)
    CHECK: rated "confirmed by other sources" with one origin: circular reporting
R7 F6  Reliability cannot be judged / Truth cannot be judged
    1 source(s) cited, 1 independent origin(s): S7 (F)
```

The hashes are the copies tested for this lesson. If yours differ, MISP has updated the files; compare the values the script prints.

The taxonomy has a seventh reliability value, `g`, labeled "Deliberatly deceptive" (the misspelling is MISP's). FM 2-22.3's scale stops at F; `g` is MISP's addition, and you should know you're using it if you do.

R3 is the strongest item: two independent members saw the same behavior, so B1 is earned. R5's draft grade is the problem. The analyst rated it 1 because three news sites carried it, but all three derive from the vendor blog, S3, whose reliability Northstar can't judge. Three citations, one origin. Its honest credibility is lower, and its reliability is F. The script doesn't fix the digit for you: the 1 in `F1` is still the analyst's draft, and the CHECK line only flags it. Choosing the new digit is your call from the definitions. With one origin and no independent confirmation, 1 is ruled out, and 2 (probably true) needs the claim to be consistent with other information you hold. R7, the warning Pat asked about, is F6: an unattributed post, with nothing to check it against. Pat's instinct was right.

The script's rule of reporting the strongest origin's letter is a simplification. With two origins of different quality, a real analyst would say which part of the claim each one supports.

`origin()` follows the chain one `derived_from` link at a time with a `while` loop until it reaches a source with no `derived_from`, so S4 leads to S3 and stops. It trusts the records completely. If two sources named each other, the loop would never end (press Ctrl+C to stop it), and a `derived_from` that names an id missing from the sources file stops the script with a `KeyError`. A real tool checks for both and reports the broken record. `min()` picks the strongest letter because A sorts before F.

### Saying how sure you are

The U.S. Intelligence Community's analytic standards, ICD 203 (signed January 2, 2015), require products to express uncertainty in two separate ways. Likelihood is how probable the judged event is. Confidence is how much you trust the basis for that judgment: the sources, the assumptions, the reasoning. **Estimative language** is a fixed set of words for likelihood, each tied to a probability range, so that writer and reader mean the same thing. ICD 203's seven terms run from "almost no chance" (01 to 05 percent) to "almost certain" (95 to 99 percent). The directive's rule is exact: "To avoid confusion, products that express an analyst's confidence in an assessment or judgment using a 'confidence level' (e.g., 'high confidence') must not combine a confidence level and a degree of likelihood, which refers to an event or development, in the same sentence." ICD 203 doesn't fix a list of confidence levels. The low, moderate and high you'll use come from MISP's taxonomy, which cites both ICD 203 and the U.S. military's JP 2-0, Joint Intelligence.

### Worked example: write the answer for PIR-1

`judge.py` turns Jordan's two judgments into sentences. The likelihood words come from the downloaded taxonomy's bands, and confidence gets its own sentence with its basis.

**Linux**

```bash
# Work in the lab folder
cd ~/m19lab/intel
# Write judgments.json: two judgments, each with a probability, a confidence level and its basis
cat > judgments.json <<'EOF'
[
 {"id": "J1", "probability": 0.70, "confidence": "moderate",
  "claim": "the account-verify campaign will send Northstar staff new lookalike domains before November 20",
  "basis": "one RSX member's telemetry shows weekly registrations (R1, B2), but our proxy and mail logs show none since November 9"},
 {"id": "J2", "probability": 0.10, "confidence": "low",
  "claim": "the operators will get back into the portal with a stolen password while C1 is in place",
  "basis": "no report describes a way past a security key, and the only warning that names Northstar-type portals (R7) is unsourced (F6)"}
]
EOF
# Write judge.py: turns each probability into an ICD 203 likelihood word, with a separate confidence sentence
cat > judge.py <<'PY'
"""Write judgments with ICD 203 likelihood words and a separate confidence sentence (teaching tool)."""
import json, re, sys
tax = json.load(open('data/estimative-language.json'))
bands, levels = [], set()
for v in tax['values']:
    for e in v['entry']:
        if v['predicate'] == 'likelihood-probability':
            lo, hi = map(int, re.search(r'(\d+)-(\d+)%', e['expanded']).groups())
            bands.append((lo, hi, e['value'].replace('-', ' ')))
        else:
            levels.add(e['value'])

def likelihood(p):
    for lo, hi, term in bands:
        if lo <= p * 100 <= hi:
            return '%s (%02d-%02d%%)' % (term, lo, hi)
    sys.exit('probability %s is outside the scale (0.01 to 0.99)' % p)

if sys.argv[1:2] == ['--lint']:
    terms = [t for _, _, t in bands] + ['almost certainly', 'probably', 'probable',
                                        'improbable', 'nearly certain', 'even odds']
    for n, line in enumerate(open(sys.argv[2]), 1):
        low = line.lower()
        conf = re.search(r'\b(high|moderate|low) confidence\b', low)
        like = [t for t in terms if re.search(r'\b%s\b' % re.escape(t), low)]
        if conf and like:
            print('line %d: MIXES "%s" with "%s"' % (n, conf.group(0), like[0]))
        else:
            print('line %d: ok' % n)
    sys.exit()
print('Confidence levels in the taxonomy:', ', '.join(sorted(levels)))
for j in json.load(open('judgments.json')):
    assert j['confidence'] in levels, j['confidence']
    print('%s: We assess that it is %s that %s.' % (j['id'], likelihood(j['probability']), j['claim']))
    print('    We have %s confidence in this judgment: %s.' % (j['confidence'], j['basis']))
PY
# Write the judgments out in words
python3 judge.py
```
```text
Confidence levels in the taxonomy: high, low, moderate
J1: We assess that it is likely (55-80%) that the account-verify campaign will send Northstar staff new lookalike domains before November 20.
    We have moderate confidence in this judgment: one RSX member's telemetry shows weekly registrations (R1, B2), but our proxy and mail logs show none since November 9.
J2: We assess that it is very unlikely (05-20%) that the operators will get back into the portal with a stolen password while C1 is in place.
    We have low confidence in this judgment: no report describes a way past a security key, and the only warning that names Northstar-type portals (R7) is unsourced (F6).
```

J1 says new lookalike domains are likely. Its confidence is moderate, because the source is decent but Northstar's own logs don't show the activity yet. J2 says a return with a stolen password is very unlikely. Its confidence is low, because the main warning is F6. J2 is also narrow: C1 doesn't stop an intruder who takes over a session that is already signed in. Read together, they give Pat something to decide with: the campaign probably isn't finished, and C1 probably keeps stolen passwords out of the portal. The evidence for both statements is thin. That supports keeping C1 in place past November 20 while collection continues, which is a decision she can defend and revisit.

Notice that J1's likelihood and confidence point in different directions. That's normal, and it's exactly why they need separate sentences.

How `judge.py` works:

- `re.search(r'(\d+)-(\d+)%', ...)` pulls the two numbers out of each taxonomy label, such as `Likely - probable (probably) - 55-80%`, and `map(int, ...)` turns them into integers.
- The word itself comes from the entry's machine value (`likely`, `roughly-even-chance`) with dashes turned into spaces, because MISP's display label has a typo ("Roughly even change").
- ICD 203's ranges share their end points (05, 20, 45 and so on), so a probability of exactly 0.20 fits two bands; the script takes the first one it finds, the lower band. Pick a probability inside a band, or state the range, rather than sitting on a boundary. A probability below 0.01 or above 0.99 is outside ICD 203's scale, and the script stops with a message rather than inventing a word.
- The confidence line prints the levels in alphabetical order because of `sorted`; MISP lists them low, moderate, high.
- `--lint` checks each line for a confidence level and for any likelihood term, using `\b` word boundaries so that `unlikely` doesn't count as `likely`. It's a word check, not a reader: a mixed sentence that uses other words gets through.

### Check your understanding

5. A colleague sees three sources cited on R5 and asks why the script counts only one origin. Explain it.
6. J2 is "very unlikely" with "low confidence". Explain to Pat, in one sentence each, what the two parts mean.

## Common mistakes

**Collecting before asking.** Feeds and reports without written requirements produce volume, not answers. Start from the decision, the decider and the deadline.

**Counting citations as corroboration.** Trace each source to its origin. Three articles quoting one blog are one source.

**Collapsing the two Admiralty axes.** A reliable source can pass on doubtful information. Grade the source and the information separately.

**Mixing confidence and likelihood in one sentence.** "High confidence that it will probably happen" can't be read reliably. State the likelihood, then the confidence and its basis.

**Skipping evaluation.** Without feedback from consumers, nobody learns which requirements were answered, and collection keeps serving questions nobody holds.

## Try it

This exercise takes about 30 minutes. Work in `~/m19lab/intel` for every part. It reuses files the worked examples made: `requirements.json`, `rsx-2026-114.json` and `triage.py` (first worked example); `sources.json`, `grades.json`, `assess.py` and `data/admiralty-scale.json` (the download block and the grading block); and `judge.py` with `data/estimative-language.json` (the last worked example). If any is missing, rerun that worked example's blocks in order. They overwrite their own files, so running them twice is safe. Each part writes a new labeled copy (`requirements-v2.json`, `sources-v2.json`, `requirements-v3.json`, `draft.txt`, `answer.txt`) and never changes the originals, so you can repeat a part, or delete the copy with `rm` to start over. Parts 2, 3 and 5 need the downloaded taxonomies; without a network, read the captured outputs and the answers instead.

**Part 1: Close a collection gap**

Purpose: see the difference between a requirement with no planned source and one whose sources simply had nothing this time.

Do: give PIR-3 one collection source in a copy called `requirements-v2.json` and rerun the triage on the copy. The one-line Python loads the list, sets the `collection` of the third requirement (`r[2]`, because Python counts from 0) and writes the copy. `grep -A2 '^PIR-3'` shows the line that starts with PIR-3 and the two lines after it.

**Linux**

```bash
# Work in the lab folder
cd ~/m19lab/intel
# Copy the requirements to requirements-v2.json with one collection source for PIR-3 (r[2], Python counts from 0)
python3 -c "import json; r = json.load(open('requirements.json')); r[2]['collection'] = ['LIMS vendor advisories']; json.dump(r, open('requirements-v2.json', 'w'))"
# Triage against the copy and show the PIR-3 line plus the two after it (grep -A2)
python3 triage.py requirements-v2.json | grep -A2 '^PIR-3'
```
```text
PIR-3 dana decides by 2026-12-15 (36 days): pay for the LIMS vendor's hardened release before January?
    items: none
    nothing in this report; still collecting from: LIMS vendor advisories
```

Expected: the GAP line is replaced by `nothing in this report; still collecting from: LIMS vendor advisories`, and the item list is still `none`. Ask yourself what changed and what didn't.

If it differs: `FileNotFoundError` for `requirements.json` or `rsx-2026-114.json` means the first worked example hasn't been run in this folder; rerun its block. If nothing prints, `grep` found no line starting with `PIR-3`: run `python3 triage.py requirements-v2.json` without the `grep` and read the whole result.

**Part 2: Regrade after a derivation changes**

Purpose: see that a grade depends on the derivation record, not on the number of citations.

Do: suppose news site 1 (S4) had interviewed a victim itself rather than repeating the vendor blog. The one-line Python deletes the `derived_from` key of the fourth source (`s[3]`, which is S4) in a copy called `sources-v2.json`, and `assess.py` grades with that copy. `grep -A1 '^R5'` shows R5's line and the one after it.

**Linux**

```bash
# Work in the lab folder
cd ~/m19lab/intel
# Copy the sources to sources-v2.json with S4's derived_from link removed (s[3] is the fourth record)
python3 -c "import json; s = json.load(open('sources.json')); del s[3]['derived_from']; json.dump(s, open('sources-v2.json', 'w'))"
# Grade with the copy and show the R5 line plus the one after it (grep -A1)
python3 assess.py sources-v2.json | grep -A1 '^R5'
```
```text
R5 C1  Fairly reliable / Confirmed by other sources
    3 source(s) cited, 2 independent origin(s): S3 (F), S4 (C)
```

Expected: R5 becomes C1 with two independent origins, S3 (F) and S4 (C), and the CHECK line is gone.

If it differs: `FileNotFoundError` for `data/admiralty-scale.json` means the download block hasn't run (it needs the network; without one, read the output above). A `KeyError: 'derived_from'` means the fourth record in your `sources.json` isn't S4; rerun the grading block to rewrite `sources.json`, then try again. The copy is rebuilt from `sources.json` each time, so repeating this part is safe.

**Part 3: Lint a draft**

Purpose: catch sentences that mix confidence and likelihood before a decider reads them.

Do: write a three-line draft with `cat` and a heredoc (`>` replaces the file each time) and run the lint on it.

**Linux**

```bash
# Work in the lab folder
cd ~/m19lab/intel
# Write a three-line draft (> replaces the file each time)
cat > draft.txt <<'EOF'
We assess that the campaign will likely send new lookalike domains before November 20.
We have high confidence that the operators will probably return to the portal.
We have low confidence in this judgment because the warning is unsourced.
EOF
# Check each draft line for a sentence that mixes a confidence level with a likelihood word (--lint)
python3 judge.py --lint draft.txt
```
```text
line 1: ok
line 2: MIXES "high confidence" with "probably"
line 3: ok
```

Expected: lines 1 and 3 are `ok`, and line 2 is reported as mixing `high confidence` with `probably`.

If it differs: `FileNotFoundError` for `data/estimative-language.json` means the download block hasn't run. If line 2 prints `ok`, check that your `judge.py` is the one from the last worked example, which includes `probably` in its list of terms.

**Part 4: Write a requirement for R6**

Purpose: practice the fix the first worked example named. If R6, payroll phishing, matters to Northstar, the answer is a new requirement, not forwarding R6 to everyone.

Do: first write your own requirement on paper with all five parts: a narrow question, the decision it feeds, a decider, a deadline before the decision date, and at least two collection sources. Then compare it with the model below, which Pat would hold. The block adds the model requirement, PIR-4, to a copy called `requirements-v3.json` and reruns the triage on the copy. `python3 -` runs the Python program that follows on standard input, here the heredoc. Before you run it, decide which level and consumer R6 should get: its kind is `ttp`.

**Linux**

```bash
# Work in the lab folder
cd ~/m19lab/intel
# Run the Python below: add requirement PIR-4 (payroll phishing) and save the list as requirements-v3.json
python3 - <<'PY'
import json
reqs = json.load(open('requirements.json'))
reqs.append({"id": "PIR-4", "decider": "pwalsh", "needed_by": "2026-11-20",
  "question": "Is invoice-themed phishing reaching Northstar's payroll staff?",
  "decision": "brief payroll staff and require out-of-band checks on bank-detail changes before the next pay run?",
  "topics": ["payroll"], "collection": ["mail gateway", "staff phishing reports", "RSX reports"]})
json.dump(reqs, open('requirements-v3.json', 'w'), indent=1)
PY
# Triage the report against the new list
python3 triage.py requirements-v3.json
```
```text
Report RSX-2026-114 received 2026-11-09, 7 items
PIR-1 pwalsh decides by 2026-11-18 (9 days): extend control C1 (security-key sign-in) past November 20?
    items: R1, R2, R5, R7
PIR-2 jlee decides by 2026-11-16 (7 days): which detection work goes first in the next sprint?
    items: R3, R4
PIR-3 dana decides by 2026-12-15 (36 days): pay for the LIMS vendor's hardened release before January?
    items: none
    GAP: no collection source is planned for this requirement
PIR-4 pwalsh decides by 2026-11-20 (11 days): brief payroll staff and require out-of-band checks on bank-detail changes before the next pay run?
    items: R6
```

Expected: a fourth requirement line for PIR-4 with an answer date of 2026-11-20 and `items: R6`, and no `Answers no requirement` line at the end. PIR-1 to PIR-3 print as before.

If it differs: if R6 still answers no requirement, PIR-4's `topics` don't share a tag with R6's (`payroll`, `phishing`). The copy is rebuilt from `requirements.json` each time, so repeating this part is safe.

**Part 5: Write the answer to Pat**

Purpose: practice the writing the lesson is for: an answer to PIR-1 that a decider can act on, with likelihood and confidence kept apart.

Do: write your answer as one sentence per line, because the lint checks line by line. Give each judgment's likelihood with its ICD 203 word and range, then the confidence and its basis in a separate sentence, then a recommendation. The block holds a model answer; replace its lines with your own and run it again.

**Linux**

```bash
# Work in the lab folder
cd ~/m19lab/intel
# Write the final answer for pwalsh: two judgments, their confidence and the recommendation
cat > answer.txt <<'EOF'
We assess that it is likely (55-80%) that the account-verify campaign will send Northstar staff new lookalike domains before November 20, and very unlikely (05-20%) that its operators will get back into the portal with a stolen password while C1 is in place.
We have moderate confidence in the first judgment and low confidence in the second, because one RSX member's telemetry supports the first and the only warning about Northstar-type portals (R7) is unsourced.
We recommend keeping C1 in place past November 20 and reviewing it when RSX says who reported R7.
EOF
# Check the answer for mixed confidence and likelihood wording
python3 judge.py --lint answer.txt
```
```text
line 1: ok
line 2: ok
line 3: ok
```

Expected: all three lines print `ok`.

If it differs: a `MIXES` line names the confidence words and the likelihood word it found together; move one of them into its own sentence on its own line and run the block again.

## Summary

- Threat intelligence is information evaluated and analyzed so that it helps someone decide. Without a decision behind it, it's data.
- An intelligence requirement names a question, the decision it feeds, the decider, a deadline and planned collection. A requirement with no collection is a gap.
- The lifecycle runs requirements, collection, analysis, production and dissemination, then evaluation, which feeds the next round.
- Strategic, operational, tactical and technical intelligence differ by consumer and lifespan. Route each item to someone who can use it.
- The Admiralty Code grades source reliability (A to F) and information credibility (1 to 6) separately. Trace sources to origins to catch circular reporting.
- State likelihood with fixed estimative words and confidence in a separate sentence with its basis.

### Key terms

- **Threat intelligence:** Information about threats that has been collected, evaluated and analyzed so that it helps someone make a decision.
- **Intelligence requirement:** A question intelligence must answer, tied to the decision it supports, the person who decides and the date the answer is needed.
- **Intelligence lifecycle:** The repeating process of setting requirements, collecting, analyzing, producing and disseminating, and evaluating, with evaluation feeding the next round.
- **Strategic threat intelligence:** High-level information about changing risk, consumed by senior decision-makers for risk and investment decisions.
- **Operational threat intelligence:** Information about a specific impending attack against the organization, consumed first by security managers and incident leads.
- **Tactical threat intelligence:** Descriptions of attackers' tactics, techniques and procedures, consumed by defenders who turn them into hunts, detections and hardening.
- **Technical threat intelligence:** Data such as IP addresses, domains and file hashes, consumed mainly through automated tools, and often useful only briefly.
- **Admiralty Code:** A rating system that grades a source's reliability from A to F and the information's credibility from 1 to 6, separately.
- **Circular reporting:** Reports that appear to confirm each other but all trace back to the same original source.
- **Estimative language:** A fixed set of words for likelihood, each tied to a probability range, so writer and reader mean the same thing.

## Check your answers

1. **The decision needs time to carry out.** If Pat extends C1, someone has to change the expiry, recheck the control and tell the people affected before November 20. An answer on the 20th leaves no time to act on it.
2. **One is a planning failure, the other is normal.** "Nothing in this report" means sources are watched and this report didn't happen to answer. GAP means no source was ever chosen, so no report could have answered.
3. **Pick the consumer who can act on its form.** As a list of addresses, R2 is data for automated matching. Pat needs the conclusion drawn from it, such as whether the campaign is still active, which comes through analysis and her own requirement's answer.
4. **Evaluation.** Pat's feedback said the warning had no source. Without that step, nobody would ask RSX, the next report would arrive with the same gap, and the C1 decision would be made on an unsourced warning or not at all.
5. **All three derive from S3.** The script follows each source's `derived_from` link to its origin. S4, S5 and S6 all lead to the vendor blog, so there's one independent origin, and "confirmed by other sources" isn't true.
6. **Likelihood: the event has roughly a 5 to 20 percent chance.** We don't expect the operators to get back in with a stolen password while C1 holds. **Confidence: the basis is weak.** That estimate rests on an unsourced warning and no direct reporting, so new evidence could change it quickly.

**Try it answers.**

1. The real run printed `nothing in this report; still collecting from: LIMS vendor advisories`. **The GAP is closed, but the question is still unanswered.** PIR-3 now has a planned source, so an empty result is ordinary. Dana still has no answer, and the next reports need watching before December 15.
2. The real run printed `R5 C1  Fairly reliable / Confirmed by other sources` and `3 source(s) cited, 2 independent origin(s): S3 (F), S4 (C)`. **Two origins make "confirmed" defensible.** The rating changes only because the derivation record changed. That's why recording where each source got its information matters as much as recording the source.
3. The real run printed `line 2: MIXES "high confidence" with "probably"`. **Split the sentence.** Lines 1 and 3 each express one kind of uncertainty. Line 2 should become a likelihood statement followed by a separate confidence statement with its basis.
4. **R6 now answers a requirement.** PIR-4 lists R6, shows 11 days from November 9 to its November 20 answer date, and the `Answers no requirement` line is gone. A good requirement names a decision someone can actually take; "Is payroll phishing a threat?" has no decision, decider or deadline, so it would sort the report without changing anything. As for level, the routing table would send R6, a `ttp`, to defenders as tactical intelligence. That's right for Jordan's mail rules, but the people who act on PIR-4 are Pat and the payroll staff, which is why the table is only a starting point.
5. **Each line carries one kind of uncertainty.** Line 1 gives two likelihoods with their ranges, line 2 gives the two confidence levels and their basis, and line 3 gives the decision. If your own version put "moderate confidence" and "likely" in one sentence, the lint flags it; split it the way the model does.

## Sources and further reading

Sources and facts checked as of November 6, 2026.

- Cybersecurity and Infrastructure Security Agency, [ED 21-01: Mitigate SolarWinds Orion Code Compromise](https://www.cisa.gov/news-events/directives/ed-21-01-mitigate-solarwinds-orion-code-compromise) (December 13, 2020): Required Action 2, "immediately disconnect or power down" the affected Orion versions; disconnection as "the only known mitigation measure currently available"; reports due by 12pm Eastern Standard Time on Monday, December 14, 2020.
- FireEye (now Mandiant, part of Google Cloud), [Highly Evasive Attacker Leverages SolarWinds Supply Chain to Compromise Multiple Global Victims With SUNBURST Backdoor](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor) (December 13, 2020): signatures "a mix of Yara, IOC, and Snort formats", published in the [sunburst_countermeasures](https://github.com/mandiant/sunburst_countermeasures) repository (archived August 6, 2024).
- Brian Ulicny, Christopher J. Matheus, Gerald M. Powell and Mieczyslaw M. Kokar, [Current Approaches to Automated Information Evaluation and their Applicability to Priority Intelligence Requirement Answering](https://ece.northeastern.edu/fac-ece/kokar/publications/FUSION2010_0279.pdf) (FUSION 2010 conference paper): quotes the U.S. Army FM 2-0 definition of priority intelligence requirements as those a commander has stated a priority for in planning and decision making.
- MWR InfoSecurity with CPNI and CERT-UK, David Chismon and Martyn Ruks, [Threat Intelligence: Collecting, Analysing, Evaluating](https://nsarchive.gwu.edu/media/17212/ocr) (2015; text copy of the National Security Archive at George Washington University): requirements as the cornerstone, the five-step cycle, the four subtypes and their consumers, and the short life of technical intelligence.
- Office of the Director of National Intelligence, [ICD 203, Analytic Standards](https://archive.dni.gov/files/documents/ICD/ICD-203.pdf) (signed January 2, 2015; technical amendment January 21, 2022): expressing likelihood and confidence separately, the seven likelihood terms and ranges, and describing source quality.
- MISP Project, [misp-taxonomies](https://github.com/MISP/misp-taxonomies): `admiralty-scale` and `estimative-language` machine tags (downloaded November 6, 2026; hashes printed in the lesson).
- U.S. Army, [FM 2-22.3, Human Intelligence Collector Operations](https://irp.fas.org/doddir/army/fm2-22-3.pdf) (September 6, 2006): Appendix B, Source and Information Reliability Matrix. The FUSION 2010 paper above notes that this appendix prints the same A to F and 1 to 6 matrix, and MISP's `admiralty-scale` taxonomy names the manual as its reference.

---

[Module 19 overview](00_Module_overview.md)

Next: [Indicators and OSINT](19-02_iocs-and-osint.md) (Lesson 19.2)

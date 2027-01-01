# Lesson 27.7: Defense contracts: CUI, CMMC and STIGs

Module 27: Governance, risk and compliance · about 200 minutes · status: reviewed · facts checked 2026-11-15

## Why this matters

A company that builds parts, software or services for the U.S. military holds information the government doesn't classify but still wants protected: drawings, test results, technical manuals, maintenance data. The security rules for that information don't come from the company's own policy. They arrive inside its contracts, clause by clause, and they flow down to every subcontractor that touches the same data. A machine shop with twelve employees can be bound by the same clause as a prime contractor with a hundred thousand.

If you work in security for any company in that supply chain, part of your job is turning those clauses into evidence: this system holds the protected information, these requirements apply to it, this scan shows where it falls short, this plan says who fixes each gap and by when. People who can do that work, and can say plainly what a scan result does and doesn't prove, are hired for it. This lesson teaches the vocabulary, runs the tools on real systems, and has you write the two documents an assessor asks for first.

One caution before you start. This is the fastest-moving topic in the course. The program at its center was partly suspended in July 2026 and was still under review when this lesson was checked on November 19, 2026. Every status in this lesson carries a date, and Try it has you check the official page yourself.

## Before you start

This lesson builds on these:

- Policies, standards, control design, and the read-only OpenSCAP scan with the CIS profile, from [Policies and controls](27-02_policies.md) (Lesson 27.2). You need that lesson's two installs: the `openscap-scanner` package and the SCAP Security Guide 0.1.82 content under `/opt/scap-security-guide-0.1.82`. This lesson adds no install.
- NIST's frameworks and catalogs, control baselines, authorization to operate, and the first mention of CMMC, from [Security frameworks](27-04_security-frameworks.md) (Lesson 27.4).
- Your terminal: WSL2 Ubuntu 24.04 from Module 1, or the Ubuntu lab guest, as an ordinary user. No block here needs `sudo`. The outputs shown were captured in WSL2 Ubuntu 24.04 (oscap 1.3.9, Python 3.12.3) on November 15, 2026.
- For one Try it part: a Windows 11 lab VM you may administer (the PC & lab setup page "Windows 11 lab VM" builds one). The checks only read settings.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain what CUI is, which contract clause requires its protection, and how NIST SP 800-171 and CMMC relate to that clause.
- State the current status of CMMC with a date, and say where to check it.
- Run a STIG profile with OpenSCAP, read the result by severity category, and check five Windows STIG items by hand.
- Write one POA&M entry and one SSP control statement from your own results.

## CUI, DFARS and CMMC

### The problem

"Compliance" in a defense company is a stack of four documents written by four different bodies, each pointing at the next. People who know only one layer give wrong answers: they say "we follow CMMC" when the contract in front of them never mentions it, or they quote a NIST revision the contract doesn't use. You need the whole stack, in order.

### The information: CUI and FCI

**Controlled Unclassified Information (CUI)** is information the U.S. government creates or possesses, or that someone holds for it, that isn't classified but that a law, regulation or government-wide policy requires to be safeguarded or to have its sharing controlled. Executive Order 13556 created the program, the regulation is 32 CFR part 2002, and the National Archives and Records Administration (NARA) runs it and keeps the public registry of CUI categories. Export-controlled technical data and controlled technical information are typical categories in defense work.

**Federal contract information (FCI)** is the lower tier: information provided by or generated for the government under a contract that isn't meant for public release. Every company with a federal contract has some. Far fewer have CUI.

The first question on any system is therefore not "is it secure?" but "what is on it?". The answer sets everything that follows, and it is written in the contract, not guessed from the look of a file.

### The clause: DFARS 252.204-7012

The Defense Federal Acquisition Regulation Supplement (DFARS) is the Department of Defense's own addition to the federal purchasing rules. Its clause 252.204-7012, "Safeguarding Covered Defense Information and Cyber Incident Reporting", is the one that binds a contractor. **Covered defense information** is the clause's name for the CUI it protects: unclassified controlled technical information or other registry information that is marked or identified in the contract, or that the contractor collects, develops, receives, transmits, uses or stores in support of the contract. Read from the clause text in November 2026 (dated May 2024), it requires four things you will meet in practice:

- **Adequate security.** For the contractor's own systems, that means meeting NIST SP 800-171 as "in effect at the time the solicitation is issued or as authorized by the Contracting Officer". The clause names the publication, not a revision.
- **Reporting.** A cyber incident affecting that information must be reported to the Department within 72 hours of discovery, through its reporting site, which needs a certificate the company must already hold. Seventy-two hours is not long if nobody has obtained the certificate.
- **Preservation.** Images of affected systems and relevant monitoring and packet capture data must be kept for at least 90 days after the report. That is a forensics requirement (Module 17) written into a contract.
- **Flowdown.** The clause must be included in subcontracts that involve the information, which is how the twelve-person machine shop comes to be bound by it. A cloud provider that holds the information must meet requirements equivalent to the FedRAMP Moderate baseline.

### The requirements: NIST SP 800-171

NIST SP 800-171, "Protecting Controlled Unclassified Information in Nonfederal Systems and Organizations", is the list of security requirements the clause points to. It is derived from the SP 800-53 catalog you met in [Security frameworks](27-04_security-frameworks.md) (Lesson 27.4), cut down to what protects confidentiality on a contractor's system. Two revisions matter, and mixing them up is a common error. Revision 2 has 110 requirements, with IDs such as 3.3.1. Revision 3 was published on May 14, 2024, supersedes Revision 2 on NIST's site, and is organized into 17 families. The Department's CMMC page, read on November 19, 2026, still bases its Level 2 on the 110 requirements of Revision 2. When someone says "we're assessed against 800-171", the next question is "which revision, and who says so?".

### The verification: CMMC

For years the clause relied on contractors saying they complied. The Cybersecurity Maturity Model Certification (CMMC) program exists to verify it. Its rules are in 32 CFR part 170, and since November 10, 2025 a second clause, DFARS 252.204-7021, can make a CMMC status a condition of winning a contract. Level 1 covers FCI: 15 requirements from the basic federal clause FAR 52.204-21, self-assessed every year. Level 2 covers CUI: the 110 requirements of SP 800-171 Revision 2, either self-assessed or certified by an accredited third-party assessment organization (a C3PAO). A Level 3, assessed by the government itself, exists for the most sensitive work. Self-assessment results go into a government database, the Supplier Performance Risk System (SPRS), and a company official must affirm them every year.

Here is the status, with its date. The program was to roll out in four yearly phases. Phase 1, self-assessments, began on November 10, 2025. Phase 2, which would have made third-party Level 2 certification a condition of award for most contracts involving CUI, was scheduled for November 10, 2026. On July 13, 2026 the Department, which now calls itself the Department of War, suspended Phase 2, set up a CMMC reform task force and began a comprehensive review of the program; a law firm's summary of the memorandum adds that Phases 3 and 4 were put on hold. As of November 19, 2026 the official page says implementation is paused in Phase 1, self-assessment requirements remain, and it reports no results from the review. The same page says in plain words that the pause does not remove the duty to protect information under DFARS 252.204-7012.

Read that last sentence twice, because it is the point of the whole stack. The verification program changed. The clause, the requirements and the information did not. A contractor who stopped work on July 13 misread which layer moved.

This lesson leaves out two neighbors of this topic. Export-control rules such as the International Traffic in Arms Regulations (ITAR) restrict who may see certain technical data at all, and personnel security clearances govern classified work. Both are run by other offices under other rules, and an employer will train you on them.

The picture stacks the four layers this section described and lists the three CMMC levels.

![The four layers of defense-contract compliance from the lesson, each pointing at the next. The information: CUI, unclassified information a law, regulation or government-wide policy requires to be protected, set by the contract, and the lower tier FCI. The clause: DFARS 252.204-7012, which requires adequate security under NIST SP 800-171, a report within 72 hours, 90 days of preserved images and capture data, and flowdown to subcontractors. The requirements: SP 800-171, Revision 2 with 110 requirements, Revision 3 published May 14, 2024 in 17 families. The verification: CMMC under 32 CFR part 170 and DFARS 252.204-7021. Its levels: Level 1, 15 requirements of FAR 52.204-21, self-assessed every year, no POA&M; Level 2, the 110 requirements of SP 800-171 Revision 2, self-assessed or certified by a C3PAO, a POA&M closed within 180 days; Level 3, assessed by the government. When the verification layer moves, the clause and the requirements stay in force](assets/27-07-stack.svg)

### Worked example: reading one contract's stack

Northstar is asked to quote for a subcontract: machining drawings for a naval valve, sent by a prime contractor. The request says the drawings are "CUI//SP-CTI" and that DFARS 252.204-7012 and 252.204-7021 apply, with "CMMC Level 2 (Self)" required at award. Work through the stack from the top.

1. **The information.** The marking says CUI, in the controlled technical information category. Northstar must find every place the drawings will be stored, opened or sent: the engineer's workstation, the file server, the email system, the backup. That set of systems is the scope. A laptop that never touches the drawings is outside it.
2. **The clause.** 7012 applies by flowdown from the prime. Northstar needs the incident-reporting certificate before it needs anything else, and its backup and monitoring must be able to keep 90 days of evidence.
3. **The requirements.** SP 800-171, in the revision the solicitation and the Department's current direction name. Today that is Revision 2's 110 requirements.
4. **The verification.** A Level 2 self-assessment against those 110, scored and entered in SPRS, with an affirmation by a company official. No third-party certificate is being asked for, which matches the paused state of the program.

What Northstar can say honestly, if it has gaps: which requirements are met, which are not, and for the gaps the rule allows, a dated plan. The next concept is how that plan is written.

### Check your understanding

1. A colleague says the 800-171 work can wait because CMMC was suspended in July. Explain which layer was suspended and which still bind the company.
2. A manager thinks the 72-hour reporting rule only matters once an incident happens. Explain the work it creates long before that.
3. A solicitation names "NIST SP 800-171" with no revision. Explain to a colleague what to check before starting an assessment.

## STIGs, POA&Ms and SSPs

### The problem

SP 800-171 says what must be true ("create and retain system audit logs"). It doesn't say which setting on Windows 11 makes it true. Someone has to turn each requirement into exact, checkable settings for each product, check thousands of machines against them, and then write down, in a form an assessor accepts, what was found and what will be done. Three artifacts carry that work.

### STIGs

A **Security Technical Implementation Guide (STIG)** is a configuration standard published by the Defense Information Systems Agency (DISA) for one product: one for Windows 11, one for Ubuntu 24.04, one for a database, and so on. Each rule has an ID (`WN11-AU-000050`), a check procedure, a fix procedure and a severity category: CAT I for the weaknesses that lead most directly to loss, CAT II, and CAT III for the least severe. A rule that fails its check is called a finding. STIGs are public, and DISA publishes a free STIG Viewer for reading them and recording results. They are stricter and more specific than the CIS Benchmarks from [Policies and controls](27-02_policies.md) (Lesson 27.2), and on defense systems they are usually the required baseline.

A STIG is released on a schedule and changes several times a year. The Ubuntu 24.04 profile in the SCAP content you installed is labeled V1R5; on November 19, 2026 the same mirror listed V1R5 (April 7, 2026) as the newest Ubuntu 24.04 release. The Windows items below are from the Windows 11 STIG V2R8 (July 10, 2026 on the mirror's release list), read from a public mirror that itself notes a newer version exists; on November 19, 2026 the five rules read the same in V2R11 (October 5, 2026). In real work you record which release you checked against, because "compliant" means nothing without it.

### Worked example: a STIG scan and five checks by hand

The scan is the one from [Policies and controls](27-02_policies.md) (Lesson 27.2) with a different profile. It runs as an ordinary user, changes nothing, and took 50 seconds in the course's run. The block runs in a subshell, `( ... )`, with `set -eu`, so a missing tool stops the block with a message and leaves your terminal open.

**Linux**

```bash
# Run the block in a subshell: its settings and variables end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Make the lab folder ~/m27lab/defense if it is not there yet and work in it
mkdir -p ~/m27lab/defense && cd ~/m27lab/defense
# Path of the SCAP data stream (the benchmark content) installed in Lesson 27.2
DS=/opt/scap-security-guide-0.1.82/ssg-ubuntu2404-ds.xml
# The profile inside it to scan against: the Ubuntu 24.04 STIG
PROFILE=xccdf_org.ssgproject.content_profile_stig
# Stop with a message if the oscap scanner is not installed
command -v oscap > /dev/null || { echo "oscap not found: install openscap-scanner first (Lesson 27.2)"; exit 1; }
# Stop with a message if the data stream file is missing or unreadable
[ -r "$DS" ] || { echo "SCAP content not found at $DS: download it first (Lesson 27.2)"; exit 1; }
# Start the saved exit code at 0
rc=0
# Scan this system with the STIG profile (read only), save stig-results.xml and the screen output in two files; keep the exit code in rc
oscap xccdf eval --profile "$PROFILE" --results stig-results.xml "$DS" > stig-stdout.txt 2> stig-stderr.txt || rc=$?
# Print oscap's exit code (2 means the scan ran and at least one rule failed)
echo "oscap exit code: $rc"
)
```

```text
oscap exit code: 2
```

Exit code 2 means the scan ran and at least one rule failed, as in [Policies and controls](27-02_policies.md) (Lesson 27.2). The screen output is 959 lines, so a small teaching tool summarizes the results file. This block writes it to `stigsum.py` in the same folder:

**Linux**

```bash
# Work in the lab folder
cd ~/m27lab/defense
# Write stigsum.py: counts the scan's results and lists the failures in one category with their STIG IDs
cat > stigsum.py <<'PY'
#!/usr/bin/env python3
"""stigsum.py: summarize an OpenSCAP STIG scan (teaching tool).
Usage: python3 stigsum.py RESULTS.xml DATASTREAM.xml ["CAT II"]
Counts the results, counts the failures by DISA severity category, and lists the failures in one
category (CAT I unless you name another) with their STIG IDs, which come from the datastream
because the results file leaves them out."""
import collections, re, sys
import xml.etree.ElementTree as ET

X = '{http://checklists.nist.gov/xccdf/1.2}'
CAT = {'high': 'CAT I', 'medium': 'CAT II', 'low': 'CAT III'}

results, datastream = sys.argv[1], sys.argv[2]
wanted = sys.argv[3] if len(sys.argv) > 3 else 'CAT I'
stig_id, title = {}, {}
for rule in ET.parse(datastream).iter(X + 'Rule'):
    title[rule.get('id')] = ' '.join((rule.findtext(X + 'title') or '').split())
    for ref in rule.findall(X + 'reference'):
        if re.fullmatch(r'UBTU-24-\d+', (ref.text or '').strip()):
            stig_id[rule.get('id')] = ref.text.strip()

counts, by_cat, listed = collections.Counter(), collections.Counter(), []
for rr in ET.parse(results).iter(X + 'rule-result'):
    result = rr.findtext(X + 'result')
    if result == 'notselected':
        continue
    counts[result] += 1
    if result == 'fail':
        cat = CAT.get(rr.get('severity'), 'no category')
        by_cat[cat] += 1
        if cat == wanted:
            listed.append((stig_id.get(rr.get('idref'), 'no STIG ID'), title.get(rr.get('idref'), rr.get('idref'))))

print('results: ' + ', '.join('%s %d' % (k, counts[k]) for k in sorted(counts)))
print('failures by category: ' + ', '.join('%s %d' % (k, by_cat[k]) for k in sorted(by_cat)))
print(wanted + ' failures:')
for sid, text in sorted(listed):
    print('  %-15s %s' % (sid, text[:90]))
PY
```

How the code works. An OpenSCAP results file records each rule's ID, result and severity, but not DISA's own STIG ID, so the script first reads the datastream (the content file) and builds two dictionaries from each `Rule` element: its title, and the reference whose text looks like `UBTU-24-` followed by digits. It then walks the `rule-result` elements, skips rules the profile didn't select, counts each result, and for failures translates SCAP's `high`, `medium` and `low` into CAT I, II and III. `collections.Counter` is a dictionary that counts. The optional third argument chooses which category to list.

**Linux**

```bash
# Work in the lab folder
cd ~/m27lab/defense
# Path of the SCAP data stream, the same file the scan used
DS=/opt/scap-security-guide-0.1.82/ssg-ubuntu2404-ds.xml
# Count the results and the failures by category, and list the CAT I failures with their STIG IDs
python3 stigsum.py stig-results.xml "$DS"
```

```text
results: error 1, fail 9, notapplicable 201, notchecked 2, pass 26
failures by category: CAT I 2, CAT II 6, CAT III 1
CAT I failures:
  UBTU-24-300028  Prevent Login to Accounts With Empty Password
  UBTU-24-600090  Encrypt Partitions
```

Read all five result types, not only `fail`. The profile selected 239 rules. Twenty-six passed and nine failed. Two hundred and one are `notapplicable`: as [Policies and controls](27-02_policies.md) (Lesson 27.2) found, most of this content's rules apply only to a full machine, and a WSL2 distribution isn't one in the scanner's terms, so this run says almost nothing about kernel settings, the SSH server or auditing. Two are `notchecked`, which means the rule has no automated check and a person must do it ("Only Allow DoD PKI-established CAs" is one). One ended in `error`, which is a rule the scanner could not evaluate, and an unevaluated rule is unknown, not passed. A report that says "9 findings" and stops has hidden 204 rules nobody has an answer for.

The two CAT I findings need opposite treatment. The first is real and local: this system's `/etc/pam.d/common-auth` contains `pam_unix.so nullok`, which lets an account with an empty password sign in. The second is true and misplaced: WSL2's disk is a file on the Windows host, so encryption at rest is the host's job (BitLocker), and the honest record says where the control lives, not that it is missing. Telling those two apart is what a scanner cannot do for you.

On Windows there is no free scanner in this course's lab, so five items are checked by hand, in an Administrator PowerShell window on the Windows 11 lab VM. Each command only reads a setting:

**Windows PowerShell**

```powershell
# Show the account policy and keep only the minimum password length and lockout threshold lines
net accounts | Select-String -Pattern 'Minimum password length|Lockout threshold'
# Show the audit setting for Process Creation events and keep only that line
auditpol /get /subcategory:"Process Creation" | Select-String 'Process Creation'
# Print True if the PowerShell script block logging policy key exists in the registry, False if not
Test-Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
# List the running system's optional features, keep SMB1Protocol and show its name and state
Get-WindowsOptionalFeature -Online | Where-Object FeatureName -eq SMB1Protocol | Format-List FeatureName, State
```

On the course's VM (Windows 11 Pro, build 26300, a default install) the answers were a minimum password length of 0, a lockout threshold of 10, `Process Creation  No Auditing`, `False` for the registry key, and `SMB1Protocol` with state `Disabled`. Against the STIG:

| STIG ID | Requires | Found | Result |
| --- | --- | --- | --- |
| WN11-AC-000035 (CAT II) | passwords of at least 14 characters | 0 | finding |
| WN11-AC-000010 (CAT II) | lockout after 3 or fewer bad attempts, and not 0 | 10 | finding |
| WN11-AU-000050 (CAT II) | audit Process Creation successes | No Auditing | finding |
| WN11-CC-000326 (CAT II) | PowerShell script block logging enabled | key absent | finding |
| WN11-00-000160 (CAT II) | SMB version 1 disabled | Disabled | not a finding |

Four findings in five checks on a freshly installed, fully updated Windows 11. That is normal: a default install is built to be convenient, and a STIG describes a machine built to be defended. The third finding is one you have met twice already in this course, as the reason Windows recorded so few process-start events in Module 7 and the reason Sysmon was installed in Module 14.

### POA&Ms and SSPs

A **plan of action and milestones (POA&M)** is the record of each requirement not yet met: what the weakness is, how it was found, who owns the fix, what it needs, the dated steps, and the completion date. It turns "we failed nine rules" into nine commitments someone can be held to. CMMC limits it. According to the Department's page, Level 1 allows no POA&M at all, and a Level 2 self-assessment may carry one under 32 CFR 170.21 only if every item is closed within 180 days. The rule also sets a minimum score and bars some requirements from ever being on a POA&M; read section 170.21 itself for those numbers before you rely on them.

A **system security plan (SSP)** is the document that describes the system's boundary, its environment, and how each requirement is implemented. SP 800-171 itself requires both documents. An SSP statement for one requirement says what is done, by what mechanism, on which systems, and how anyone can verify it. "We comply with 3.3.1" is not a statement. This is:

```text
3.3.1 Create and retain system audit logs and records.
Status: partially implemented (see POA&M item 2026-014).
Implementation: Windows 11 workstations in the CUI boundary (NS-ENG-01 to NS-ENG-06) forward the
Security and Sysmon event logs to the log server NS-LOG-01, which keeps them for 400 days.
Process-creation auditing (STIG WN11-AU-000050) is not yet enabled; Sysmon Event ID 1 currently
supplies process starts on the six workstations.
Verification: auditpol /get /subcategory:"Process Creation" on each workstation; a saved search on
NS-LOG-01 showing events from all six hosts within the last 24 hours.
```

And the matching POA&M entry:

```text
Item: 2026-014
Weakness: Process Creation auditing is "No Auditing" on six Windows 11 workstations.
Found by: manual check against Windows 11 STIG V2R8, WN11-AU-000050 (CAT II), November 15, 2026.
Requirement: NIST SP 800-171 Rev. 2, 3.3.1 and 3.3.2.
Owner: J. Lee, IT lead.
Resources: 4 hours; no purchase.
Milestones: Group Policy setting tested on NS-ENG-01 by November 22, 2026; applied to all six by
November 29, 2026; verified with auditpol and a log search by December 2, 2026.
Scheduled completion: December 2, 2026 (17 days; the limit is 180).
Status: open.
Interim measure: Sysmon Event ID 1 already records process starts on these hosts.
```

Notice what makes these usable. Each names hosts, a mechanism, a person, dates, and a way to check. Each says "partially" where that is the truth. And the two documents point at each other, so an assessor who reads one can find the other.

### Check your understanding

4. A colleague summarizes the scan as "9 findings" when it reported 9 failures and 201 not-applicable rules. Explain why that summary misleads.
5. Of the two CAT I findings in the worked example, which would you fix on this system and which would you document as handled elsewhere? Say why.
6. Explain to the SSP's author what's missing from the statement "3.5.7: Password complexity is enforced on all systems."

## Common mistakes

**Treating the verification program as the requirement.** CMMC checks compliance; DFARS 252.204-7012 and SP 800-171 create the duty. When the program's schedule moves, the duty stays where it was.

**Quoting a status without a date.** "Level 2 certification is required" was a plan for November 2026 and was not true on that date. Write the date you checked and the page you read.

**Counting only failures.** Not-applicable, not-checked and error results are rules with no answer yet. Report all five numbers and say what will be done about the unknowns.

**Calling a scan result compliance.** A scan checks settings on the machine it ran on, against one release of one guide. It says nothing about the systems it didn't reach, the manual checks, or the policies and people the requirements also cover.

**Writing a POA&M item nobody owns.** An entry without a named owner, dated milestones and a way to verify the fix is a list of problems, not a plan.

## Try it

Parts 1, 2, 4 and 5 are required and take about two and a half hours; Part 3 needs a Windows 11 lab VM. Work in `~/m27lab/defense`. Nothing here needs `sudo` or changes a setting: you are measuring and writing, not fixing.

**Part 1: Run the STIG scan and read all five numbers**

Purpose: produce your own scan evidence and describe it without overstating it.

Do: run the scan block from "Worked example: a STIG scan and five checks by hand", then the block that writes `stigsum.py`, then the block that runs it. Then write four sentences: how many rules the profile selected, how many have a pass or fail answer, what the largest group is and why, and what you would have to do to get answers for that group.

Expected: `oscap exit code: 2` and a summary in the same shape as the worked example's. In WSL2 the course's run printed `results: error 1, fail 9, notapplicable 201, notchecked 2, pass 26`. Your numbers differ if your packages or settings do, and differ a great deal on the Ubuntu lab VM, where most rules apply.

If it differs: `oscap not found` or `SCAP content not found` means [Policies and controls](27-02_policies.md) (Lesson 27.2)'s installs are missing. A `stig-stderr.txt` with a few warnings is expected on Ubuntu; the course's run had 11 lines: two about RPM's `rpmrc` file, a blank line, and eight about a filesystem tree cycle at `/bin/X11` and `/usr/bin/X11`. If `stigsum.py` prints `no STIG ID` for a rule, the content version differs from 0.1.82.

**Part 2: List the CAT II findings and sort them**

Purpose: practice the judgment a scanner can't supply.

Do: list another category, then decide for each finding whether you would fix it on this system, document it as handled elsewhere, or mark it as not applicable to how the system is used, with one line of reason each.

**Linux**

```bash
# Work in the lab folder
cd ~/m27lab/defense
# Path of the SCAP data stream, the same file the scan used
DS=/opt/scap-security-guide-0.1.82/ssg-ubuntu2404-ds.xml
# Summarize the scan again, this time listing the CAT II failures
python3 stigsum.py stig-results.xml "$DS" "CAT II"
```

Expected: the course's run printed six lines after the two summary lines:

```text
CAT II failures:
  UBTU-24-100510  Ensure AppArmor is Active and Configured
  UBTU-24-100600  Install pam_pwquality Package
  UBTU-24-100650  Install nss-sss Package
  UBTU-24-100650  Install pam-sss Package
  UBTU-24-200680  Enable the SSH login confirmation banner
  UBTU-24-700010  Verify permissions of log files
```

If it differs: `No such file or directory` for `stig-results.xml` means the scan in Part 1 didn't finish; run it again. A different list is fine; sort your own.

**Part 3: Check five Windows items by hand**

Purpose: apply a STIG the way it is applied where no scanner is allowed: rule, check, evidence, result.

Do: on your Windows 11 lab VM, in an Administrator PowerShell window, run the four read-only commands from the worked example. Look up each of the five rules in the current Windows 11 STIG, in DISA's STIG Viewer or a public copy, and confirm the requirement still reads as in the lesson's table. Build your own table with one more column: the STIG release you checked against.

Expected: your five results, each with the command output as evidence. On a default install, expect the same four findings as the course's VM.

If it differs: if `auditpol` says a required privilege is not held, the window isn't elevated. If your lockout threshold shows `Never`, that is the value 0, which the rule also counts as a finding. If a rule's text has changed in a newer release, use the newer text and note the difference: that is the job.

**Part 4: Write one POA&M entry and one SSP statement**

Purpose: turn a finding into the two records an assessor reads.

Do: choose one finding of your own from Part 1, 2 or 3. Write a POA&M entry with the ten fields of the lesson's example, for a made-up company of your own with made-up host names, and an SSP statement for the requirement it falls under, with the four parts: status, implementation, the gap, and verification. Keep each under 120 words. Use no real names, addresses or host names.

Expected: two short records that point at each other, with a named owner, dates inside 180 days, and a verification step someone else could run.

If it differs: if you can't name a verification command, you don't yet understand the finding well enough to plan its fix. Go back to the rule's check text.

**Part 5: Date the status yourself**

Purpose: practice the habit this topic demands.

Do: open the Department's "About CMMC" page from this lesson's sources. Write three sentences, each beginning with today's date: which phase the program is in, what a contractor handling CUI must do today, and one thing that has changed since November 19, 2026 or the statement that nothing has. If the review's results have been published, read the announcement and add what changed for Level 2.

Expected: three dated sentences and the address of the page you read.

If it differs: if the page has moved, search for it on the Department CIO's site and don't rely on a vendor's summary; the worked status in this lesson came from the official page, and commercial summaries read the same week disagreed with each other on details.

## Summary

- CUI is unclassified government information that a law, regulation or policy requires to be protected; the contract says what is CUI, and that sets the scope.
- DFARS 252.204-7012 is the clause that binds a defense contractor: SP 800-171 security, incident reports within 72 hours, 90 days of preserved evidence, and flowdown to subcontractors.
- NIST SP 800-171 is the requirement list; Revision 2 has 110 requirements and is what CMMC Level 2 used on November 19, 2026, though Revision 3 has been published since May 2024.
- CMMC verifies compliance; its Phase 2 was suspended on July 13, 2026 and was still paused in Phase 1 on November 19, 2026, while the clause and the requirements stayed in force.
- A STIG turns requirements into exact settings for one product, each with a check, a fix and a severity category from CAT I to CAT III.
- Read a scan by all five results: the course's run answered 35 of 239 rules, and the other 204 were not applicable, not checked or in error.
- A POA&M entry and an SSP statement name hosts, a mechanism, an owner, dates and a way to verify, and say "partially" when that is true.

### Key terms

- **Controlled Unclassified Information (CUI):** Unclassified government information that a law, regulation or government-wide policy requires to be safeguarded or to have its sharing controlled.
- **Federal contract information (FCI):** Information provided by or generated for the government under a contract that isn't intended for public release.
- **Covered defense information:** DFARS 252.204-7012's term for the CUI a defense contractor must protect under that clause.
- **Security Technical Implementation Guide (STIG):** A DISA configuration standard for one product, made of rules with a check, a fix and a severity category.
- **Plan of action and milestones (POA&M):** The record of each unmet requirement with its owner, resources, dated steps and completion date.
- **System security plan (SSP):** The document describing a system's boundary and how each security requirement is implemented and verified.

## Check your answers

1. **Only the verification layer.** The July 13, 2026 action suspended CMMC Phase 2, the schedule for third-party certification. DFARS 252.204-7012, SP 800-171 and the Phase 1 self-assessment requirements still apply, and the Department's page says so directly.
2. **Because the report needs things that take time to get:** a certificate for the reporting site, a way to detect and scope an incident, and the ability to preserve 90 days of images and capture data. None can be arranged inside 72 hours.
3. **Which revision the solicitation and the contracting officer mean,** since the clause says "in effect at the time the solicitation is issued or as authorized by the Contracting Officer", and which revision the CMMC level in the solicitation is assessed against. In November 2026 that was Revision 2 for CMMC Level 2.
4. **Because it reports 9 of 239 and is silent on 204.** The not-applicable rules were never tested on this kind of system, two rules need a manual check, and one errored. The accurate summary gives all five counts and says the scan covers little of the STIG in this environment.
5. **Fix the empty-password setting; document the encryption.** `nullok` is a setting on this system that this system's owner can remove. Disk encryption for a WSL2 distribution is provided, or not, by the Windows host, so the record should point to the host's BitLocker status as the control, and that claim then needs its own evidence.
6. **Everything that makes it checkable:** which systems, what mechanism enforces it, what the configured values are, whether any system is an exception, and how to verify it. As written, nobody could test the sentence or find it false.

**Try it answers.**

1. The profile selected 239 rules. Thirty-five have a pass or fail answer (26 and 9). The largest group is `notapplicable` with 201, because most rules in this content are written for a full machine and WSL2 isn't treated as one. To get answers you would scan a real Ubuntu 24.04 machine or VM that is in scope, and check the two `notchecked` rules by hand.
2. A sound sorting of the course's six: AppArmor and log-file permissions are settings on this system, so fix; `pam_pwquality` is a small package install that enforces password quality, so fix; the two SSSD packages matter only if the system joins a central directory, so not applicable to a standalone lab system, with that reason written down; the SSH banner matters only if an SSH server runs, and WSL2 here has none, so not applicable. Each "not applicable" is a claim someone can check, which is why the reason is part of the record.
3. The course's VM gave four findings and one pass, as in the lesson's table. Your table should name the STIG release. If a newer release changed a rule, the newer text governs.
4. Compare yours with the lesson's pair. The usual gaps are no named owner, a completion date with no steps before it, and a verification line that says "confirm it works".
5. On November 19, 2026 the three sentences were: the program is paused in Phase 1; a contractor handling CUI must protect it under DFARS 252.204-7012, self-assess against SP 800-171 Revision 2 where its contracts require CMMC Level 2 (Self), and enter and affirm the result in SPRS; the task force's results had not been published. Yours should carry your own date.

## Sources and further reading

Sources and facts checked as of November 19, 2026 (Module 27 review; first checked November 15, 2026).

- U.S. Department of War (Department of Defense) CIO, [About CMMC](https://dodcio.defense.gov/CMMC/About/) (no date on the page; read November 19, 2026): Phase 1 from November 10, 2025; Phase II suspended July 13, 2026, the reform task force and a comprehensive review; "paused in Phase 1"; Level 1 with 15 requirements from FAR 52.204-21; Level 2 with 110 requirements from SP 800-171 Revision 2; SPRS and annual affirmation; no POA&M at Level 1, and 180-day closeout at Level 2 under 32 CFR 170.21; the statement that the pause does not remove the DFARS 252.204-7012 requirement.
- Acquisition.gov, [DFARS 252.204-7012, Safeguarding Covered Defense Information and Cyber Incident Reporting](https://www.acquisition.gov/dfars/252.204-7012-safeguarding-covered-defense-information-and-cyber-incident-reporting.) (clause dated May 2024): covered defense information, adequate security and SP 800-171 "in effect at the time the solicitation is issued", reporting within 72 hours, 90 days of image preservation, FedRAMP Moderate equivalence for cloud providers, flowdown.
- Electronic Code of Federal Regulations, [32 CFR part 170, CMMC Program](https://www.ecfr.gov/current/title-32/subtitle-A/chapter-I/subchapter-G/part-170) (up to date as of November 18, 2026): Level 3 (DIBCAC), Level 2 (C3PAO), and section 170.21 on POA&Ms (the 0.8 score ratio, the requirements barred from a POA&M, closeout within 180 days). Acquisition.gov, [DFARS 252.204-7021](https://www.acquisition.gov/dfars/252.204-7021-contractor-compliance-cybersecurity-maturity-model-certification-level-requirements.) (clause dated November 2025).
- NIST, [SP 800-171 Rev. 3, Protecting Controlled Unclassified Information in Nonfederal Systems and Organizations](https://csrc.nist.gov/pubs/sp/800/171/r3/final): published May 14, 2024, supersedes Revision 2, 17 families, companion SP 800-171A.
- National Archives, [About Controlled Unclassified Information](https://www.archives.gov/cui/about): the definition, Executive Order 13556, 32 CFR part 2002, NARA as executive agent.
- Inside Government Contracts (a law-firm blog), [CMMC Reform Task Force Updates September 2026](https://www.insidegovernmentcontracts.com/2026/09/cmmc-reform-task-force-updates-september-2026/) (September 21, 2026): the July 13, 2026 memorandum, Phases 3 and 4 placed on hold, and the task force's report, due September 11, 2026 and not yet public. Read with two other law-firm summaries from July 2026; where they differed in detail, this lesson follows the official page.
- DISA, Windows 11 STIG V2R8, rules WN11-AC-000035, WN11-AC-000010, WN11-AU-000050, WN11-CC-000326 and WN11-00-000160, read from the public mirror [stigaview.com](https://stigaview.com/products/win11/v2r8/WN11-AU-000050), which marks V2R8 as no longer the latest release; its [Windows 11 release list](https://stigaview.com/products/win11/) dates V2R8 July 10, 2026 and V2R11 October 5, 2026, and its [Ubuntu 24.04 list](https://stigaview.com/products/ubuntu2404/) shows V1R5 (April 7, 2026) as the newest. DISA's own copies and its STIG Viewer are on its Cyber Exchange site.
- ComplianceAsCode, [content release 0.1.82](https://github.com/ComplianceAsCode/content/releases/tag/v0.1.82): the Ubuntu 24.04 datastream whose STIG profile is labeled V1R5, as `oscap info` reports.

---

Previous: [Audits and metrics](27-06_audits.md) (Lesson 27.6)

[Module 27 overview](00_Module_overview.md)

Next: [Security awareness programs](27-08_security-awareness-programs.md) (Lesson 27.8)

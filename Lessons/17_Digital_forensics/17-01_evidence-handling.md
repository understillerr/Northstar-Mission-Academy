# Lesson 17.1: Handling evidence you can defend

Module 17: Digital forensics · about 90 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

On April 23, 2021, the Court of Appeal of England and Wales quashed the convictions of 39 former sub-postmasters who had been prosecuted for theft, fraud and false accounting. The prosecutions rested on figures from the Post Office's Horizon accounting system, and the court found that the Post Office knew there were serious issues about Horizon's reliability. In England and Wales, courts start from a common-law presumption that a computer was operating correctly unless there's evidence to the contrary, and Horizon's figures were treated as if they spoke for themselves. They don't. A record is only as good as what you can show about where it came from, how it was produced and who could have changed it.

That's the standard your evidence will meet if an incident ends up in front of a court, a regulator, an insurer or a partner who wants proof. In the United States, Federal Rule of Evidence 902(14), in force since December 1, 2017, lets data copied from a device, storage medium or file be accepted as authentic without a witness testifying to it, if a qualified person certifies in writing that it was authenticated by "a process of digital identification". The committee note that explains the rule says such data is ordinarily authenticated by hash value. The certificate settles only authenticity: the other side can still object on other grounds, such as hearsay or relevance. The rule rewards the habits this lesson teaches: record where evidence came from, keep it unchanged, prove copies are identical, and collect only what the investigation needs. This lesson is about those habits, not the law of any one country. When a case might go to court, your organization's legal counsel decides what's required.

## Before you start

This lesson builds on these:

- Hash functions and digests, from [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1): the same input always gives the same digest, and any change to the input gives a different one.
- Evidence, observations and inferences, from [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5), and evidence notes, from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6).
- Legal holds, from [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1).
- Northstar's portal incident, from [Scoping and building a timeline](../16_Incident_response/16-02_incident-scoping.md) (Lesson 16.2), and need-to-know, from [Incident communication](../16_Incident_response/16-04_incident-communication.md) (Lesson 16.4).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 and GNU coreutils; nothing in this lesson needs root or the network. Tested on Ubuntu 24.04 under WSL2 with Python 3.12.3.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Record where each piece of evidence came from and who held it, and find the gaps in a custody record.
- Preserve evidence and its metadata, and recognize actions that destroy it.
- Make working copies and prove with hashes that they match the original.
- Limit a collection to what the investigation needs, and handle the personal data it sweeps in.

## Provenance and custody

### The problem

On November 4, before ws21 was reimaged and portal01 rebuilt ([Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5)), Northstar's IT administrator Joe Doe (`jdoe`) collected evidence: Maya Patel's (`mpatel`) phishing email, portal01's application log, the web shell file `thumb.aspx`, and a capture of ws21's memory. Northstar's legal counsel, Rosa Morales (`rmorales`), warned that the case might be referred to law enforcement and that research partners would want proof of what was taken. Each of those items will be questioned. "Where did this file come from? How do you know it's the same file? Who had it last week?" If the answers aren't written down, they depend on someone's memory, and the computers the evidence came from no longer exist in that state.

### Where it came from, and who held it

**Evidence provenance** is the documented origin of a piece of evidence: what system it came from, where on that system, who collected it, when, with what tool or method, and the hash recorded at that moment. Provenance answers "what is this, really?" A log file with no provenance is just a file somebody has; the same file with provenance is a record of portal01 as it was at 13:25 UTC on November 4.

The **chain of custody** is the documented, unbroken record of everyone who has held or examined a piece of evidence from collection onward: each handoff, its time, its purpose and where the evidence was stored. RFC 3227, the IETF's long-standing guide to evidence collection, lists what it should show: where, when and by whom evidence was discovered, collected, handled and examined; who had custody during what period; how it was stored; and the details of every transfer.

Custody records fail in predictable ways:

- **Gaps.** Someone handed evidence on without ever being recorded as receiving it. Between the last recorded holder and the next, nobody can say who had it.
- **Missing hashes.** Without a digest recorded at collection, nothing shows that today's file is the one collected. Integrity rests on someone's word.
- **No secure storage.** Evidence sitting in a person's downloads folder is in custody only in name.

Write the record when things happen, like [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6)'s evidence notes, not afterward from memory.

### Worked example: checking Northstar's custody record

The files below are made up for this lesson. `acquired.csv` is Joe's acquisition record (the hashes are real, computed from the files when the record was written), and `custody.csv` is the transfer log. One more thing happened, recorded by the comment in the script: at 14:30, Jordan Lee (`jlee`) opened `thumb.aspx` in a text editor that saved it with different line endings. A teaching tool then re-hashes every file and walks each item's transfers:

**Linux**

```bash
# Make the lab folder with an evidence subfolder and move into the lab folder
mkdir -p ~/m17lab/handling/evidence && cd ~/m17lab/handling
# Write evidence item E1: the phishing email (made up)
cat > evidence/phishing.eml <<'EOF'
From: Northstar IT Support <it-support@account-verify.example>
To: mpatel@lab.test
Date: Tue, 03 Nov 2026 08:40:12 +0000
Subject: Action required: confirm your portal password

Your portal session will expire today. Confirm your password here:
https://portal.lab.test.account-verify.example/login
EOF
# Write evidence item E2: the portal's application log
cat > evidence/portal01-app.log <<'EOF'
2026-11-03 02:13:40-07:00 user=mpatel ip=203.0.113.77 action=search query="sequencing 2026"
2026-11-03 02:19:02-07:00 user=mpatel ip=203.0.113.77 action=export dataset=arctic-seq rows=48211
2026-11-03 04:44:10-07:00 user=tgray ip=203.0.113.77 action=export dataset=lims-samples rows=9930
EOF
# Write evidence item E3: a harmless placeholder for the web shell, with Windows line endings (\r\n)
printf 'lab placeholder for the web shell found on portal01\r\nno working code is included\r\n' > evidence/thumb.aspx
# Write evidence item E4: 64 KiB of repeated text standing in for a memory capture (yes repeats the line; head -c keeps the first 64 KiB)
yes 'ws21 memory page (lab data)' | head -c 65536 > evidence/ws21-mem.raw
# The acquisition record: what jdoe wrote down when collecting each item (E4 was copied without a hash).
{
# The header row
echo 'item,file,source,collector,time,tool,sha256'
# E1's record; $(sha256sum ... cut -d' ' -f1) fills in the file's hash (first field only)
echo "E1,phishing.eml,mpatel mailbox export,jdoe,2026-11-04T13:20Z,mail admin export,$(sha256sum evidence/phishing.eml | cut -d' ' -f1)"
# E2's record, with its hash
echo "E2,portal01-app.log,portal01 D:\\logs\\app.log,jdoe,2026-11-04T13:25Z,copy over admin share,$(sha256sum evidence/portal01-app.log | cut -d' ' -f1)"
# E3's record, with its hash
echo "E3,thumb.aspx,portal01 D:\\web\\thumb.aspx,jdoe,2026-11-04T13:28Z,copy over admin share,$(sha256sum evidence/thumb.aspx | cut -d' ' -f1)"
# E4's record: the last field is empty because no hash was taken
echo "E4,ws21-mem.raw,ws21 physical memory,jdoe,2026-11-04T13:10Z,memory capture tool,"
} > acquired.csv
# Write custody.csv: every hand-over of each item (time, from, to, purpose)
cat > custody.csv <<'EOF'
item,time,from,to,purpose
E1,2026-11-04T13:40Z,jdoe,jlee,analysis
E1,2026-11-04T15:30Z,jlee,locker,storage
E2,2026-11-04T13:45Z,jdoe,jlee,analysis
E2,2026-11-04T15:10Z,pwalsh,locker,storage
E3,2026-11-04T13:50Z,jdoe,jlee,analysis
E3,2026-11-04T15:20Z,jlee,locker,storage
E4,2026-11-04T13:55Z,jdoe,jlee,analysis
E4,2026-11-04T15:25Z,jlee,locker,storage
EOF
# 14:30: jlee opened thumb.aspx in an editor that saved it with Linux line endings.
sed -i 's/\r$//' evidence/thumb.aspx
# Write custody.py: re-hashes each item and reports missing hashes, mismatches and gaps in the custody chain
cat > custody.py <<'EOF'
#!/usr/bin/env python3
"""Check evidence provenance and chain of custody (teaching tool).
Reads acquired.csv (one acquisition record per item) and custody.csv (transfers),
re-hashes each evidence file, and reports missing hashes, mismatches and custody gaps."""
import csv, hashlib

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()

acquired = {r['item']: r for r in csv.DictReader(open('acquired.csv'))}
moves = sorted(csv.DictReader(open('custody.csv')), key=lambda r: (r['item'], r['time']))
for item, a in acquired.items():
    problems = []
    print('%s %s' % (item, a['file']))
    print('  %s  acquired by %s from %s (%s)' % (a['time'], a['collector'], a['source'], a['tool']))
    if not a['sha256']:
        problems.append('no hash recorded at acquisition: integrity rests on testimony alone')
    elif sha256('evidence/' + a['file']) != a['sha256']:
        problems.append('hash MISMATCH: this file is not what was acquired')
    holder, since = a['collector'], a['time']
    for m in (m for m in moves if m['item'] == item):
        print('  %s  %s -> %s (%s)' % (m['time'], m['from'], m['to'], m['purpose']))
        if m['from'] != holder:
            problems.append('custody gap: %s received it at %s, but %s handed it on at %s'
                            % (holder, since, m['from'], m['time']))
        holder, since = m['to'], m['time']
    if holder != 'locker':
        problems.append('not in secured storage: last held by %s' % holder)
    for p in problems:
        print('  PROBLEM: ' + p)
    if not problems:
        print('  OK: hash verified, custody continuous, in secured storage')
EOF
# Check provenance and custody for every item
python3 custody.py
```

```text
E1 phishing.eml
  2026-11-04T13:20Z  acquired by jdoe from mpatel mailbox export (mail admin export)
  2026-11-04T13:40Z  jdoe -> jlee (analysis)
  2026-11-04T15:30Z  jlee -> locker (storage)
  OK: hash verified, custody continuous, in secured storage
E2 portal01-app.log
  2026-11-04T13:25Z  acquired by jdoe from portal01 D:\logs\app.log (copy over admin share)
  2026-11-04T13:45Z  jdoe -> jlee (analysis)
  2026-11-04T15:10Z  pwalsh -> locker (storage)
  PROBLEM: custody gap: jlee received it at 2026-11-04T13:45Z, but pwalsh handed it on at 2026-11-04T15:10Z
E3 thumb.aspx
  2026-11-04T13:28Z  acquired by jdoe from portal01 D:\web\thumb.aspx (copy over admin share)
  2026-11-04T13:50Z  jdoe -> jlee (analysis)
  2026-11-04T15:20Z  jlee -> locker (storage)
  PROBLEM: hash MISMATCH: this file is not what was acquired
E4 ws21-mem.raw
  2026-11-04T13:10Z  acquired by jdoe from ws21 physical memory (memory capture tool)
  2026-11-04T13:55Z  jdoe -> jlee (analysis)
  2026-11-04T15:25Z  jlee -> locker (storage)
  PROBLEM: no hash recorded at acquisition: integrity rests on testimony alone
```

The picture lays the same records on one clock, one lane per item, with each problem where it happened.

![Custody of evidence items E1 to E4 on November 4 in UTC, one lane each: E1 passes from jdoe to jlee to the locker with its hash verified; E2 has a gap because jlee received it at 13:45 but pwalsh handed it to the locker at 15:10; E3's hash no longer matches after jlee's editor changed its line endings at 14:30; E4 was acquired with no hash](assets/17-01-custody-lanes.svg)

Here's how to read the record. `acquired.csv` has one line per item: the item number, the file's name in `evidence/`, the source system and location, the collector, the time (the `Z` means UTC), the tool or method, and the SHA-256 digest. `$(sha256sum evidence/phishing.eml | cut -d' ' -f1)` hashes the file and keeps only the digest, the text before the first space. `custody.csv` has one line per handoff: the item, the time, who handed it over (`from`), who received it (`to`) and why. `locker` stands for the evidence locker. The `printf` line writes `thumb.aspx` with Windows line endings: each line ends with a carriage return and a line feed (`\r\n`), where Linux files end each line with a line feed (`\n`) alone. The `sed -i 's/\r$//'` line plays the part of Jordan's editor: it deletes the carriage return at the end of each line, in the file itself. `yes ... | head -c 65536` writes 64 KiB of repeated filler to stand in for the memory capture.

Only E1, the phishing email, survives. Each of the others fails in a different way:

- **E2, the portal log:** the record says Jordan received it at 13:45, then Pat Walsh (`pwalsh`) handed it to the evidence locker at 15:10. When did Pat get it from Jordan? The record doesn't say. The file's hash still matches, so its content is probably fine, but a challenger can fairly ask who else touched it in that hour and a half.
- **E3, the web shell file:** the hash no longer matches. Nothing malicious happened; an editor changed the line endings. But the file in the locker is no longer the file collected from portal01, and portal01 has since been rebuilt, so it can't be collected again. The honest record now says exactly that: what changed, when, by whom, and the hash before and after.
- **E4, the memory capture:** Joe never recorded a hash. The file may well be intact, but nothing in the record proves it. The only support for it is Joe's testimony.

None of these problems is about the attacker. They're all things the defenders did, and all were preventable.

Know what the checker does and doesn't do. It sorts each item's transfers by time, starts with the collector as the holder at acquisition, and flags any transfer whose `from` isn't the person who received the item last. It compares each file's hash today only with the hash recorded at acquisition. It's a teaching model with shortcuts. It treats a final holder named `locker` as secured storage without knowing anything about the locker. It doesn't check that transfers come after acquisition, or that anyone re-verified the hash at each handoff, and a missing evidence file stops it with a Python error rather than a report. A real custody form or evidence management system also records signatures, seal or bag numbers and where the evidence was stored during each period, which is what RFC 3227 means by how it was stored.

### Check your understanding

1. E2's hash matches. Why is its custody gap still a problem, and what record would close it?
2. E3 changed because of an editor, not an attacker. Why can't Northstar simply fix it by collecting `thumb.aspx` from portal01 again, and what should its record say now?

## Evidence preservation

### The problem

Evidence isn't only lost to attackers. It's lost to log rotation, to well-meaning cleanup, to reimaging a machine before anyone captured it, and to copying files in a way that quietly changes them. Most of the damage happens in the first hours of an incident, when everyone is in a hurry.

### Keeping it as it was

**Evidence preservation** is protecting evidence from change, loss or destruction from the moment it's identified, both its content and the metadata around it (timestamps, file names, locations). It starts before collection: telling an administrator "don't reboot, don't delete, don't log in to it yet" is preservation.

**Spoliation** is the destruction, alteration or failure to preserve evidence when it's reasonably expected to be needed for legal proceedings or an investigation. It's a legal term, and the consequences can be serious. In US federal civil cases, Rule 37(e) covers lost electronic information: if information that should have been preserved for the case is lost because a party failed to take reasonable steps to preserve it, and it can't be restored or replaced from other sources, a court that finds the other side was harmed can order measures no greater than needed to cure that harm. Only if the party meant to deprive the other side of the information can the court presume it was unfavorable, tell the jury it may or must presume that, or dismiss the case or enter a default judgment. Carelessness can be enough for the first; letting a log rotate away after a legal hold ([What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1)) is the classic example.

What tends to destroy evidence during an incident:

- **Retention running out.** Every log source has a retention limit. If DHCP leases are kept for two days, the mapping of `10.20.30.41` to ws21 on the morning of November 3 is gone on the morning of November 5. Northstar found the attack at 12:10 UTC on November 4, so less than a day was left to save it. Find each source's limit on day one and preserve the shortest-lived first.
- **Reimaging, rebuilding or rebooting** before collection. Rebuilding portal01 was right ([Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5)), but only after its disk and logs were collected.
- **Investigating on the original.** Opening files, running tools on the suspect machine, even browsing it, changes timestamps and can overwrite deleted data. RFC 3227 says it plainly: don't trust the programs on the system, and bring your own tools on read-only media.
- **Copying carelessly.** A plain file copy keeps the content but not necessarily the metadata.

### Worked example: what a copy keeps

Content and metadata are preserved separately. The example below sets a file's modification time to 09:30 on November 4, then copies it twice: once with plain `cp`, once with `cp -p`, which preserves timestamps, ownership and permissions. `export TZ=UTC` makes this shell read and show times in UTC. `touch -d` sets a file's access and modification times to the date you give. `stat -c '%y  %n'` prints the modification time and the name, and `stat -c %Y` prints the modification time as seconds since January 1, 1970, which is easy to compare in a test:

**Linux**

```bash
# Make a folder for this test and move into it
mkdir -p ~/m17lab/handling/preserve && cd ~/m17lab/handling/preserve
# Show times in UTC for the rest of this shell
export TZ=UTC
# Make a one-line test file
printf 'portal log line\n' > app.log
# Set its modification time to a known past time (-d: this date)
touch -d '2026-11-04 09:30:00' app.log
# Copy it the plain way
cp app.log copy-plain.log
# Copy it with -p, which keeps the modification time, mode and owner
cp -p app.log copy-p.log
# Hash all three: the content is the same
sha256sum app.log copy-plain.log copy-p.log
# Show the modification time (%y) and name (%n) of the original and the -p copy
stat -c '%y  %n' app.log copy-p.log
# Compare the original's modification time (%Y, seconds since 1970) with the plain copy's
if [ "$(stat -c %Y app.log)" = "$(stat -c %Y copy-plain.log)" ]; then
  # Same time
  echo "copy-plain.log: modification time kept"
else
  # Different time
  echo "copy-plain.log: modification time changed to the time of copying"
fi
```

```text
c8ec9eec96e2f5ceebecba048ef7e3752d0eca503b9ec0a6ccdba5315503a04b  app.log
c8ec9eec96e2f5ceebecba048ef7e3752d0eca503b9ec0a6ccdba5315503a04b  copy-plain.log
c8ec9eec96e2f5ceebecba048ef7e3752d0eca503b9ec0a6ccdba5315503a04b  copy-p.log
2026-11-04 09:30:00.000000000 +0000  app.log
2026-11-04 09:30:00.000000000 +0000  copy-p.log
copy-plain.log: modification time changed to the time of copying
```

All three hashes are identical: a hash covers the file's bytes, nothing else. But the plain copy's modification time is now the time it was copied. If an analyst later built a timeline from the plain copy, the portal log would appear to have been last written when Joe copied it. The hash can't warn you about that, because the hash doesn't cover it.

Even `cp -p` keeps only part of the metadata. It sets the copy's access and modification times to the original's, but the copy is a new file: its change time (ctime) is set when the copy is written, its birth time (btime) is the moment of copying, and `cp -p` doesn't carry the original's ctime or btime across.

So record metadata at collection, not just a hash, and copy with tools that preserve it. Better still, collect the whole disk or volume as an image, which keeps the filesystem's own record of every file's metadata. That's [Acquiring disks and memory](17-02_acquisition.md) (Lesson 17.2)'s subject, [Acquiring disks and memory](17-02_acquisition.md) (Lesson 17.2).

### Check your understanding

3. A plain copy of a log has the same hash as the original. What has it still lost, and why does that matter for a timeline?
4. Northstar's DHCP server keeps lease records for two days and its proxy keeps logs for seven. On the afternoon of November 4, which records of November 3 should be preserved first, and why?

## Hashes and copies

### The problem

Examination changes things. Tools write index files, analysts add notes, editors re-save. If that happens to the only copy, Northstar is back to E3's problem. The fix is never to examine the original at all.

### Originals, working copies and verification

Collected evidence should exist as a protected original, stored where nobody works on it, plus copies made from it:

- A **working copy** is a duplicate of original evidence, verified to be identical by hash, that analysts examine so the original is never touched. If a working copy gets damaged, you make another one from the original.
- **Hash verification** is computing the digest of a copy or of the stored original and comparing it with the digest recorded at acquisition. A match shows the bytes are identical; a mismatch shows they aren't, though not what changed or why.

Verify when a copy is made, when evidence changes hands, before an important analysis, and before anything is handed to someone outside the team. Which algorithm? NIST IR 8387, NIST's guide for digital evidence handlers, calls a NIST-approved algorithm best practice and says MD5 or SHA-1 are acceptable if needed but newer algorithms are preferred. Both older algorithms have known collision attacks: someone who prepares two files in advance can give them the same MD5. Record SHA-256. Some forensic tools still report MD5 and SHA-1 alongside it, which is harmless as long as SHA-256 is there too.

Also keep more than one copy of the original itself, on separate storage. NIST IR 8387 notes that solid-state drives (SSDs) need occasional power, in some cases monthly, to keep their data, so they aren't suitable for long-term evidence storage on their own.

### Worked example: verifying working copies

Jordan makes working copies of E1 and E2 and checks them against the digests in Joe's acquisition record. Then Jordan does something analysts do all the time: adds a note to the end of the working copy of the portal log. Finally, the originals are checked again:

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/handling
# Make a folder for working copies (never analyze the originals)
mkdir -p work
# Copy E1 and E2 there, keeping their times (-p)
cp -p evidence/phishing.eml evidence/portal01-app.log work/
# From the acquisition record (-F, means split on commas), write E1's and E2's hash and work/ path in sha256sum's check format
awk -F, '$1=="E1" || $1=="E2" {print $7 "  work/" $2}' acquired.csv > expected.sha256
# Check the working copies against the recorded hashes
sha256sum -c expected.sha256
# Later, jlee adds a note to the end of the working copy of the portal log.
echo '# jlee: both exports came from 203.0.113.77' >> work/portal01-app.log
# Check again after the note was added
sha256sum -c expected.sha256
# Point the list at the originals instead (# is sed's separator here) and check those
sed 's#work/#evidence/#' expected.sha256 | sha256sum -c
```

```text
work/phishing.eml: OK
work/portal01-app.log: OK
work/phishing.eml: OK
work/portal01-app.log: FAILED
sha256sum: WARNING: 1 computed checksum did NOT match
evidence/phishing.eml: OK
evidence/portal01-app.log: OK
```

The first check shows both working copies are identical to what Joe acquired. After the note, the portal log's working copy fails, and `sha256sum` warns that one checksum didn't match. That's fine: it's a working copy, the note is Jordan's own, and the original in `evidence/` still verifies. This is the whole point of working copies. The mistake that destroyed E3's value cost nothing here.

Here's what the commands did. `awk -F,` splits each line of `acquired.csv` at the commas; for E1 and E2 it prints field 7 (the digest), two spaces, and `work/` followed by field 2 (the file name). That's the same layout `sha256sum` prints, and `sha256sum -c` reads it back: for each line it re-hashes the named file and prints `OK` or `FAILED`, adds a warning if any failed, and exits with a non-zero status when anything fails. The last line uses `sed 's#work/#evidence/#'` to point the names at the originals and pipes the list straight into `sha256sum -c`, which reads it from the pipe. Keep `expected.sha256` with the custody record; it's how anyone, including a challenger's expert, can repeat your verification.

### Check your understanding

5. A colleague panics because the working copy failed verification after Jordan's note. Explain whether that hurts the investigation and what would make it a real problem.
6. An analyst wants to record only MD5 hashes because the tool shows them first. Explain to them what to record and why.

## Scope and privacy

### The problem

A mailbox, a laptop or a file share holds far more than the incident. Maya's mailbox contains the phishing email, but also benefits enrollment messages, a medical appointment reminder and lunch plans. Copying everything "just in case" feels thorough. It also puts other people's personal information in the hands of investigators who have no reason to see it, makes every later copy a privacy risk, and can be challenged as an investigation going beyond its authority.

### Collecting what the investigation needs

**Collection scope** is the defined set of sources, accounts, date ranges and data types an investigation is authorized and justified to collect, written down before collection starts. It ties each collection to a question: "Maya's mailbox, November 2 to 4, messages from or linking to the lookalike domain, to establish how the link was delivered."

**Incidental data** is information swept into a collection that isn't relevant to the investigation, often personal data about the subject or about other people. Some is unavoidable: a disk image contains everything on the disk. What matters is what happens next. Incidental data should be seen by as few people as possible (the need-to-know rule from [Incident communication](../16_Incident_response/16-04_incident-communication.md) (Lesson 16.4)), never copied into reports, and handled under the same protections as the evidence it sits beside.

RFC 3227's privacy section makes the same points: follow your organization's and your jurisdiction's privacy rules, don't expose information collected alongside the evidence to people who wouldn't normally see it, and don't go into areas you normally wouldn't, such as personal file stores, without sufficient indication that there's a real incident. Its collection steps pull the other way: when in doubt about what's relevant, it says, err on the side of collecting too much rather than not enough. The two fit together once the scope is written down: a whole-disk image can be justified and then searched only within scope, and a narrow export can be widened on purpose when the facts call for it. The laws themselves, such as GDPR and HIPAA, and what they require of security teams belong to [Privacy and regulations](../27_Governance_risk_and_compliance/27-05_regulations.md) (Lesson 27.5). Here the rule is practical: decide scope first, collect narrowly where you can, and record what you left out.

### Worked example: a scoped mailbox collection

The mailbox below is made up for this lesson: six messages to Maya. The teaching tool exports only messages inside a date range that contain a search string, hashes each export, and reports how many it left out without copying or showing them:

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/handling
# Write mpatel.mbox: mpatel's made-up mailbox, several messages in one mbox file
cat > mpatel.mbox <<'EOF'
From projects@lab.test Tue Oct 20 15:02:00 2026
From: dana@lab.test
To: mpatel@lab.test
Date: Tue, 20 Oct 2026 15:02:00 +0000
Subject: arctic-seq sample sheet

Updated sample sheet attached to the project folder.

From hr@lab.test Mon Oct 26 09:15:00 2026
From: hr@lab.test
To: mpatel@lab.test
Date: Mon, 26 Oct 2026 09:15:00 +0000
Subject: Your benefits enrollment

Your enrollment closes on November 13.

From clinic@dental.example Mon Nov  2 17:44:00 2026
From: reminders@dental.example
To: mpatel@lab.test
Date: Mon, 02 Nov 2026 17:44:00 +0000
Subject: Appointment reminder for Thursday

This is a reminder of your appointment on Thursday at 10:00.

From it-support@account-verify.example Tue Nov  3 08:40:12 2026
From: Northstar IT Support <it-support@account-verify.example>
To: mpatel@lab.test
Date: Tue, 03 Nov 2026 08:40:12 +0000
Subject: Action required: confirm your portal password

Your portal session will expire today. Confirm your password here:
https://portal.lab.test.account-verify.example/login

From tgray@lab.test Tue Nov  3 10:05:00 2026
From: tgray@lab.test
To: mpatel@lab.test
Date: Tue, 03 Nov 2026 10:05:00 +0000
Subject: Lunch?

Thai place at 12:30?

From pwalsh@lab.test Wed Nov  4 12:40:00 2026
From: pwalsh@lab.test
To: mpatel@lab.test
Date: Wed, 04 Nov 2026 12:40:00 +0000
Subject: Please don't click the portal password email

We're investigating a phishing message. Don't click the link.
EOF
# Write collect.py: exports only messages dated in the window that contain the match text, each with its SHA-256
cat > collect.py <<'EOF'
#!/usr/bin/env python3
"""Export only in-scope messages from a mailbox file (teaching tool).
Usage: collect.py MBOX --after YYYY-MM-DD --before YYYY-MM-DD [--match TEXT]
Exports messages dated in [after, before) that contain TEXT to export/, with SHA-256
hashes (first 16 hex digits shown), and counts what it left out without showing it."""
import argparse, hashlib, mailbox, os
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

p = argparse.ArgumentParser()
p.add_argument('mbox')
p.add_argument('--after', required=True)
p.add_argument('--before', required=True)
p.add_argument('--match', default='')
a = p.parse_args()
lo = datetime.fromisoformat(a.after).replace(tzinfo=timezone.utc)
hi = datetime.fromisoformat(a.before).replace(tzinfo=timezone.utc)
os.makedirs('export', exist_ok=True)
outside = nomatch = 0
for i, msg in enumerate(mailbox.mbox(a.mbox), 1):
    when = parsedate_to_datetime(msg['Date'])
    if not lo <= when < hi:
        outside += 1
        continue
    raw = msg.as_bytes()
    if a.match.encode() not in raw:
        nomatch += 1
        continue
    name = 'export/msg-%02d.eml' % i
    open(name, 'wb').write(raw)
    print('exported %s  %s  sha256 %s' % (name, when.strftime('%Y-%m-%d %H:%M UTC'),
                                          hashlib.sha256(raw).hexdigest()[:16]))
print('left out: %d outside the dates, %d inside the dates without "%s" (not copied or shown)'
      % (outside, nomatch, a.match))
EOF
# Export only messages from November 2 up to (not including) November 5 that mention the phishing domain
python3 collect.py mpatel.mbox --after 2026-11-02 --before 2026-11-05 --match account-verify.example
```

```text
exported export/msg-04.eml  2026-11-03 08:40 UTC  sha256 f0bf738d2eb8b300
left out: 2 outside the dates, 3 inside the dates without "account-verify.example" (not copied or shown)
```

A few things to know about the input and the tool. An mbox file stores a whole mailbox as one text file: each message starts with a line beginning `From ` (the word From and a space, no colon), then the message's headers, a blank line and the body. `collect.py` uses Python's `mailbox` module to split it and reads each message's `Date:` header. It keeps messages dated from midnight UTC at the start of `--after` up to, but not including, midnight UTC at the start of `--before`, so `--after 2026-11-02 --before 2026-11-05` covers November 2, 3 and 4, matching the written scope. `--match` is a plain, case-sensitive search of the headers and body as stored; without it, every message in the dates matches. An encoded body or an attachment wouldn't match a plain-text search, which real collection tools handle by decoding first. Exports are numbered by position in the mailbox, so `msg-04.eml` is the fourth message, and the hash is of the exported file, the copy that goes into custody.

One message is exported, with its hash for the custody record. Five were left out: two outside the date range and three inside it that don't mention the lookalike domain. Those three include the dental appointment reminder and Pat's warning. The examiner's notes say only that they were reviewed by the tool and excluded, not what they said.

Narrow collection has a cost: if the scope is wrong, you miss evidence. Suppose the attacker also sent a second phishing message from a different domain: the search string wouldn't find it. A list of people can be too short in the same way: one mailbox was searched, and three accounts were used. That's not a reason to collect everything; it's a reason to write the scope down, so that when new facts appear, someone can widen it on purpose and record why.

Northstar's case has such facts. Theo's workstation ws09 opened the lookalike page on November 3 too, and on November 4 at 12:31:02 UTC someone signed in as `bcole` from the attacker's address, although no proxy line shows that user on the lookalike page. So first ask the mail server which mailboxes received the sender, the domain or the link. Then write one line per person or computer, each with its reason:

| Added November 4 | What to collect | Why |
| --- | --- | --- |
| Mailbox of Theo Gray (`tgray`) | November 2 to 4, messages from or linking to the lookalike domain | ws09 opened the page; the account was used from 203.0.113.77 |
| Mailbox of `bcole` | October 1 to November 4, every outside message with a link or an attachment, no fixed domain | The account was used from the same address, and nothing ties it to the lookalike page, so the Maya search would be the wrong question |
| ws09 | Browser history and file list of November 3. No full image so far | A search on November 4 found no unknown process or task. The computer will be reimaged, which destroys the rest, so the commander signs that decision first |

If the search of `bcole`'s mailbox finds nothing, the record says so, and the question stays open: the password may have been taken another way. The reset and the ended sessions don't wait for that answer ([Containment](../16_Incident_response/16-03_containment.md) (Lesson 16.3)). This lesson has no copy of either mailbox, so it can't tell you the result.

### Check your understanding

7. The search collected one message out of six. What would you say to someone who argues the investigation should have copied the whole mailbox to be safe?
8. Explain to a new examiner how the team should handle Maya's personal files inside the full disk image of ws21.

## Common mistakes

**Writing the custody record afterward.** Memory fills gaps with what should have happened. Record collection and every transfer at the time, with hashes.

**Analyzing the original.** Every tool and every editor can change what it opens. Store the original, verify it, and work only on copies.

**Trusting a hash to cover metadata.** A matching hash proves the content is identical. It says nothing about timestamps, names or locations, which a careless copy changes.

**Letting short-lived sources expire.** DHCP leases, proxy logs and memory disappear first. Find each source's retention on day one and preserve the shortest-lived first.

**Collecting everything just in case.** Overcollection exposes other people's data and is harder to defend. Write the scope down, collect to it, and widen it on purpose when the facts call for it.

## Try it

This exercise takes about 35 minutes. Every part works in `~/m17lab/handling` and uses files the worked examples made there: `evidence/`, `acquired.csv`, `custody.csv`, `custody.py`, `work/`, `expected.sha256`, `mpatel.mbox` and `collect.py`. If any are missing, or you've changed them while experimenting, rerun the three worked-example blocks that work in `~/m17lab/handling` (checking the custody record, verifying working copies, and the scoped mailbox collection), in that order. Every part that changes something does it in a labeled `tryit-...` folder or on a working copy, and says how to start again.

**Part 1: Close E2's custody gap with a marked late entry**

Purpose: correct a custody record in a way you can defend: add what really happened, say it was added later, and never rewrite the original lines.

Do: suppose Jordan's notes, written at the time, show that Jordan handed E2 to Pat at 14:50 for a briefing, and nobody logged it. The block copies the record, the checker and the evidence into a labeled folder, appends the missing handoff there with a late-entry note in the purpose field, and reruns the checker. `sed -n '/^E2/,/^E3/p'` prints only the lines from the one starting `E2` to the next one starting `E3`.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/handling
# Start a fresh practice folder (removes any earlier one)
rm -rf tryit-custody && mkdir tryit-custody
# Copy the records and the checker into it
cp -p acquired.csv custody.csv custody.py tryit-custody/
# Copy the evidence folder too (-r: the whole folder, -p: keep times)
cp -rp evidence tryit-custody/
# Work in the practice copy
cd tryit-custody
# Append a late custody entry for E2, marked as late and saying where it came from
echo 'E2,2026-11-04T14:50Z,jlee,pwalsh,briefing (LATE ENTRY added 2026-11-05 by jlee from notes made at the time)' >> custody.csv
# Check again; sed -n prints only from the E2 line up to the E3 line
python3 custody.py | sed -n '/^E2/,/^E3/p'
```

```text
E2 portal01-app.log
  2026-11-04T13:25Z  acquired by jdoe from portal01 D:\logs\app.log (copy over admin share)
  2026-11-04T13:45Z  jdoe -> jlee (analysis)
  2026-11-04T14:50Z  jlee -> pwalsh (briefing (LATE ENTRY added 2026-11-05 by jlee from notes made at the time))
  2026-11-04T15:10Z  pwalsh -> locker (storage)
  OK: hash verified, custody continuous, in secured storage
E3 thumb.aspx
```

Expected: E2 now lists three transfers in time order, including the 14:50 handoff with its late-entry note, and ends with the `OK` line instead of the custody gap. The last line is the `E3 thumb.aspx` heading, where `sed` stops. The `custody.csv` in `~/m17lab/handling` itself is unchanged.

If it differs: if E2 shows a new custody gap naming Pat at 14:50, the handoff went in twice. The block starts from a fresh copy every time, so run the whole block again, not just the `echo` line. If `custody.py` stops with `FileNotFoundError`, the evidence files are missing: rerun the custody worked example first. To start again, run the block again; `rm -rf tryit-custody` only deletes that copy folder inside your lab folder.

**Part 2: Change a working copy's metadata, not its content**

Purpose: see for yourself that hash verification covers a file's bytes, not its timestamps.

Do: `touch -d` sets the access and modification times of the working copy of the phishing email to a fixed date, `stat` shows the new modification time, and `sha256sum -c` re-checks both working copies against the acquisition digests. Only the working copy in `work/` changes; the original in `evidence/` isn't touched.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/handling
# Change only the working copy's modification time
touch -d '2026-11-06 10:00:00 UTC' work/phishing.eml
# Show its new modification time in UTC
TZ=UTC stat -c '%y  %n' work/phishing.eml
# Check the hashes: a time change does not change the content
sha256sum -c expected.sha256
```

```text
2026-11-06 10:00:00.000000000 +0000  work/phishing.eml
work/phishing.eml: OK
work/portal01-app.log: FAILED
sha256sum: WARNING: 1 computed checksum did NOT match
```

Expected: `stat` shows the modification time as 10:00 UTC on November 6, 2026. `sha256sum -c` prints `work/phishing.eml: OK`, `work/portal01-app.log: FAILED` and the warning that one checksum didn't match.

If it differs: if the portal log shows `OK`, its working copy no longer has Jordan's note; if you see `No such file or directory`, the working copies or `expected.sha256` are missing. Either way, rerun the "verifying working copies" block, which recopies both files with `cp -p` and adds the note once, then run this part again.

**Part 3: An unfiltered month-long export**

Purpose: measure what over-collection sweeps in.

Do: run `collect.py` with a month-long window and no `--match`, inside a labeled folder so its export doesn't mix with the worked example's. The `..` in `../collect.py` means the folder one level up. `ls export` lists what it wrote.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/handling
# Start a fresh practice folder and move into it
rm -rf tryit-month && mkdir tryit-month && cd tryit-month
# Export everything from October 1 to November 5, with no match text
python3 ../collect.py ../mpatel.mbox --after 2026-10-01 --before 2026-11-05
# List what was exported
ls export
```

```text
exported export/msg-01.eml  2026-10-20 15:02 UTC  sha256 6003809fc355c586
exported export/msg-02.eml  2026-10-26 09:15 UTC  sha256 0d20e356317c75b1
exported export/msg-03.eml  2026-11-02 17:44 UTC  sha256 194507e2c52b8e47
exported export/msg-04.eml  2026-11-03 08:40 UTC  sha256 f0bf738d2eb8b300
exported export/msg-05.eml  2026-11-03 10:05 UTC  sha256 ed6cb0bb54d67529
exported export/msg-06.eml  2026-11-04 12:40 UTC  sha256 771186b320a1274d
left out: 0 outside the dates, 0 inside the dates without "" (not copied or shown)
msg-01.eml
msg-02.eml
msg-03.eml
msg-04.eml
msg-05.eml
msg-06.eml
```

Expected: six `exported` lines, `msg-01.eml` to `msg-06.eml`, dated October 20 to November 4, then a `left out:` line with 0 and 0 and an empty search string. `ls` lists the same six files.

If it differs: if Python says it can't open `../collect.py` or `../mpatel.mbox`, rerun the mailbox worked example. If you get fewer than six, check the dates you typed. To start again, run the block again; `rm -rf tryit-month` only deletes that folder inside your lab folder.

**Part 4: Test the tool's date bounds and search**

Purpose: know exactly what a scope like "November 3" includes before you rely on a tool to apply it.

Do: run the collection for November 3 only, once with the domain in lowercase and once with capitals.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/handling
# Start a fresh practice folder and move into it
rm -rf tryit-bounds && mkdir tryit-bounds && cd tryit-bounds
# A one-day window: November 3 only
python3 ../collect.py ../mpatel.mbox --after 2026-11-03 --before 2026-11-04 --match account-verify.example
# The same window with the match text in different capitals
python3 ../collect.py ../mpatel.mbox --after 2026-11-03 --before 2026-11-04 --match Account-Verify.example
```

```text
exported export/msg-04.eml  2026-11-03 08:40 UTC  sha256 f0bf738d2eb8b300
left out: 4 outside the dates, 1 inside the dates without "account-verify.example" (not copied or shown)
left out: 4 outside the dates, 2 inside the dates without "Account-Verify.example" (not copied or shown)
```

Expected: the first run exports only `msg-04.eml`, the phishing email. The second run exports nothing. Compare the two `left out:` lines.

If it differs: check the dates you typed. `--before` is exclusive, so `--before 2026-11-04` stops at midnight UTC at the start of November 4. To start again, run the block again.

**Part 5: Write the E3 correction**

Purpose: practice the examiner's writing: a custody correction that keeps observation and inference apart and states a confidence.

Do: print E3's acquisition digest and its digest now, then test the line-ending explanation without changing any file. `cut -d, -f7` keeps the seventh comma-separated field. `sed 's/$/\r/'` adds a carriage return at the end of every line and sends the result down the pipe to `sha256sum`, which hashes it and shows `-` (standard input) as the name.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/handling
# Show the hash recorded for E3 (cut -d, -f7: the seventh comma-separated field)
grep '^E3,' acquired.csv | cut -d, -f7
# Hash the file as it is now
sha256sum evidence/thumb.aspx
# Test the line-ending explanation without changing the file: add a carriage return at every line end and hash the result (- = standard input)
sed 's/$/\r/' evidence/thumb.aspx | sha256sum
```

```text
26d790d696e2e331ad8e9192103c6a44f43f27a077b3c12aacb968d2e6285f8a
8e12c07d499663c666826273c34e78e42c099a8f1ac4b0e3c2cce6f1eaf7346e  evidence/thumb.aspx
26d790d696e2e331ad8e9192103c6a44f43f27a077b3c12aacb968d2e6285f8a  -
```

Then, in a notes file of your own (never inside `evidence/`), write a correction entry for E3 of five to eight lines: what changed, when, by whom and how you know; both digests; at least one observation; one inference with its confidence; and what the stored file can and can't be used for now.

Expected: the first and third digests are the same and the second is different. Compare your entry with the model answer.

If it differs: if the third digest doesn't match the first, `evidence/thumb.aspx` has been changed again. Rerun the custody worked example, which rebuilds it, and run this part again.

## Summary

- Evidence provenance records what each item is and where, when, how and by whom it was collected, including its hash at that moment.
- A chain of custody is an unbroken, written record of every holder and transfer; gaps and missing hashes are what challengers look for.
- Preservation protects content and metadata from the first hour: stop rotation, rebuilds and well-meant cleanup until evidence is collected.
- Spoliation, losing evidence that's reasonably expected to be needed, can carry legal consequences even when unintended.
- Keep the original untouched and stored securely, examine verified working copies, and record SHA-256 digests.
- Define collection scope before collecting, keep incidental data on a need-to-know basis, and record what you left out.

### Key terms

- **Evidence provenance:** The documented origin of a piece of evidence: the system and location it came from, who collected it, when, how, and its hash at collection.
- **Chain of custody:** The documented, unbroken record of everyone who has held or examined a piece of evidence, with each transfer's time, purpose and storage.
- **Evidence preservation:** Protecting evidence and its metadata from change, loss or destruction from the moment it's identified.
- **Spoliation:** The destruction, alteration or failure to preserve evidence that is reasonably expected to be needed for legal proceedings or an investigation.
- **Working copy:** A duplicate of original evidence, verified identical by hash, that analysts examine so the original is never touched.
- **Hash verification:** Computing the digest of a copy or stored original and comparing it with the digest recorded at acquisition.
- **Collection scope:** The written set of sources, accounts, date ranges and data types an investigation is justified to collect.
- **Incidental data:** Information swept into a collection that isn't relevant to the investigation, often personal data.

## Check your answers

1. **Because nobody can say who held it between 13:45 and 15:10.** The content probably didn't change, but the record can't show who had access, so a challenger can suggest someone else did. The missing record is the handoff from Jordan to Pat, with its time and purpose, written when it happened (or, if it's added later, clearly marked as added later and by whom).
2. **portal01 has been rebuilt, so the file as it was on November 4 no longer exists there.** The record should say what happened: at 14:30 Jordan opened E3 in an editor that changed its line endings, with the acquisition hash, the new hash, and the fact that only line endings changed. Disclosing it honestly keeps it usable for some purposes; hiding it would destroy trust in everything else.
3. **Its modification time, and possibly ownership and permissions.** A timeline built from the copy would show the log as last written at the time it was copied, not when portal01 last wrote to it. Record metadata at collection, copy with tools that preserve it, or image the whole volume.
4. **The DHCP lease records.** They're kept for two days, so the record that ties `10.20.30.41` to ws21 on the morning of November 3 would be gone the next morning, November 5. The proxy log of November 3 stays until November 10. Preserve the shortest-lived source first.
5. **No, because it's a working copy and the original still verifies.** It would be a problem if it were the only copy, or if Jordan's note were later mistaken for portal01's own content. Notes belong in the analyst's records, not inside evidence files; if they end up in one, it's a working copy and should be labeled as changed.
6. **Record SHA-256.** MD5 (and SHA-1) have practical collision attacks, so someone could prepare two different files with the same MD5. NIST IR 8387 treats older algorithms as acceptable only if needed and prefers newer ones. Keeping MD5 alongside SHA-256 is harmless; relying on it alone isn't.
7. **The whole mailbox would expose five irrelevant messages, including personal ones, to everyone who handles the evidence, and every extra copy is a privacy risk.** The written scope ties the collection to a question. If new facts suggest other phishing messages, widen the scope on purpose and record why. Ask the same about people: three accounts were used, so Theo's and `bcole`'s mailboxes belong in the scope, `bcole`'s with wider dates and no fixed domain. That's more defensible than collecting everything.
8. **Treat it as incidental data.** Keep the image in the same protected storage as all evidence, restrict access to the examiners who need it, search only for what the scope covers, and never copy personal files into notes or reports. If something unrelated but serious turns up, take it to legal counsel rather than acting on it.

**Try it answers.**

1. The run lists the 14:50 handoff with its late-entry note and prints `OK: hash verified, custody continuous, in secured storage` for E2. **Adding it is legitimate only if it records what really happened, from a record made at the time (here, Jordan's notes), and is clearly marked as added later, with who added it and when.** That's why the line says LATE ENTRY and the original lines stay as they were. A custody record that's silently fixed afterward is worth less than one that shows the correction. On a real custody form the note goes in its own signed and dated field; the teaching CSV has no such column, so it rides in the purpose field.
2. The run prints `work/phishing.eml: OK` and `work/portal01-app.log: FAILED`. **`touch` changes only the file's timestamps (its access and modification times, and its change time as a side effect), which the hash doesn't cover, so the email still verifies.** The portal log still fails because of the note Jordan added in the worked example; that copy's bytes really changed.
3. The run exports all six messages, `msg-01.eml` to `msg-06.eml`, and leaves nothing out. **Four are incidental:** the arctic-seq sample sheet, the benefits enrollment message, the dental appointment reminder and the lunch message. The phishing email (message 4) is evidence; Pat's warning (message 6) is arguably relevant context because it shows when users were warned. A month-long, unfiltered export collects four irrelevant messages, two of them personal, to find one.
4. **`--after` is inclusive and `--before` is exclusive, both at midnight UTC, and the search is case-sensitive.** The first run exports only `msg-04.eml` and reports four messages outside November 3 and one inside it without the domain, the lunch message (the real run printed `4 outside the dates, 1 inside the dates`). The second run exports nothing, because the message spells the domain in lowercase, so both November 3 messages are left out as not matching (the real run printed `4 outside the dates, 2 inside the dates`). Before you trust a scoped collection, test the tool's bounds and matching on data whose answer you already know, and write the exact bounds into the scope.
5. **The first and third commands print the same digest, so putting the carriage returns back reproduces the acquired file exactly.** A good entry separates what you saw from what you conclude, for example: "E3 correction, written 2026-11-05 by Jordan. Observation: at 14:30 UTC on 2026-11-04 I opened E3 (thumb.aspx) in a text editor and saved it. SHA-256 at acquisition: (first digest). SHA-256 now: (second digest). Observation: adding a carriage return to the end of every line of the current file gives the acquisition digest. Inference, high confidence: the only change since acquisition is the line endings, from CRLF to LF. Limit: the stored file is not the file collected from portal01, which has been rebuilt; it can show what the file contained, with this correction attached, but it must not be presented as an unaltered original." The reconstruction supports the inference strongly, but it doesn't turn the changed file back into original evidence. Only the honest correction record keeps it usable.

## Sources and further reading

Sources and facts checked as of November 5, 2026.

- IETF, [RFC 3227: Guidelines for Evidence Collection and Archiving](https://www.rfc-editor.org/rfc/rfc3227) (BCP 55, February 2002): order of volatility, what a chain of custody documents, privacy considerations, "Don't trust the programs on the system", and the collection step "When in doubt err on the side of collecting too much rather than not enough."
- NIST, [IR 8387: Digital Evidence Preservation: Considerations for Evidence Handlers](https://doi.org/10.6028/NIST.IR.8387) (September 2022): NIST-approved hash algorithms preferred, MD5 or SHA-1 acceptable if needed; verified copies are identical to the original; keep more than one copy; SSDs not suitable for long-term storage.
- Cornell Legal Information Institute, [Federal Rules of Evidence, Rule 902](https://www.law.cornell.edu/rules/fre/rule_902): 902(14), its certification requirement, and its 2017 committee note on hash values and on what a certification does and doesn't settle. The American Bar Association, [New Rules for Self-Authenticating Electronic Evidence](https://www.americanbar.org/groups/litigation/resources/newsletters/trial-evidence/new-rules-self-authenticating-electronic-evidence/), confirms the December 1, 2017 effective date.
- Linux man-pages project, [inode(7) - Linux manual page](https://man7.org/linux/man-pages/man7/inode.7.html): the change time (ctime) changes when inode information is set, and the birth time (btime) is set on file creation and not changed afterward. [touch(1) - Linux manual page](https://man7.org/linux/man-pages/man1/touch.1.html): `touch` updates a file's access and modification times, and `-d` uses a given date instead of the current time.
- Cornell Legal Information Institute, [Federal Rules of Civil Procedure, Rule 37](https://www.law.cornell.edu/rules/frcp/rule_37): Rule 37(e), failure to preserve electronically stored information; presumptions and jury instructions only on a finding of intent to deprive.
- Court of Appeal of England and Wales, Josephine Hamilton and others v Post Office Limited, [2021] EWCA Crim 577 (April 23, 2021): [summary of the judgment](https://www.judiciary.uk/wp-content/uploads/2022/07/Hamilton-Others-v-Post-Office-summary-230421.pdf) and [full judgment](https://www.judiciary.uk/wp-content/uploads/2022/07/Hamilton-Others-v-Post-Office-judgment-230421.pdf): 42 appellants, 39 convictions quashed, and the court's conclusion that the Post Office knew there were serious issues about the reliability of Horizon.
- Ministry of Justice, [Use of evidence generated by software in criminal proceedings: Call for Evidence](https://www.gov.uk/government/calls-for-evidence/use-of-evidence-generated-by-software-in-criminal-proceedings/use-of-evidence-generated-by-software-in-criminal-proceedings-call-for-evidence) (January 21, 2025): the common-law presumption in England and Wales that a computer was operating correctly unless there is evidence to the contrary.

---

[Module 17 overview](00_Module_overview.md)

Next: [Acquiring disks and memory](17-02_acquisition.md) (Lesson 17.2)

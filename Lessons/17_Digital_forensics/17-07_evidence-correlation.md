# Lesson 17.7: Correlating evidence

Module 17: Digital forensics · about 135 minutes · status: reviewed · facts checked 2026-11-08

## Why this matters

On March 11, 2004, bombs on Madrid commuter trains killed nearly 200 people. Eight days later, the FBI Laboratory matched a fingerprint from a plastic bag found in the investigation to Brandon Mayfield, a lawyer in Portland, Oregon. Spanish police reported on April 13 that their own comparison was negative. Mayfield was arrested on May 6 and held for about two weeks, until Spanish police identified another man as the print's source and the FBI withdrew its identification. The Justice Department's Inspector General later named circular reasoning among the causes: examiners let features they saw in Mayfield's known prints shape what they reported seeing in the crime-scene print. One recommendation was to document what the evidence shows before comparing it with a suspect.

Fingerprints aren't digital evidence, but correlation fails the same way. Once one theory is in place, it can decide how every other record gets read: a clock is "corrected" until events line up, or a shared address is taken as the same actor.

Northstar now has disk findings, Windows events, a memory teaching model and network questions. Combining them can narrow an investigation, or turn a mistaken assumption into a polished-looking timeline. Your job is to record what each source says before deciding what it means, and to make the joins, transformations and limits visible enough for a second analyst to check them.

## Before you start

This lesson builds on these:

- [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5): observations, inferences and confidence.
- [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6): evidence notes and recording time zones.
- [Scoping and building a timeline](../16_Incident_response/16-02_incident-scoping.md) (Lesson 16.2): incident timelines.
- [Handling evidence you can defend](17-01_evidence-handling.md) (Lesson 17.1): working copies and hash verification.
- [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3): JSON and deterministic output.
- [Filesystem artifacts and timelines](17-03_filesystem-artifacts.md) (Lesson 17.3), [Windows and application artifacts](17-04_windows-artifacts.md) (Lesson 17.4), [Memory forensics](17-05_memory-forensics.md) (Lesson 17.5) and [Network forensics](17-06_network-forensics.md) (Lesson 17.6): the findings this lesson's records summarize.

You need a terminal: WSL2 Ubuntu 24.04 (or the Ubuntu 24.04 lab guest from Module 1) as an ordinary user, with Python 3. Nothing in this lesson needs root or the network. Tested on Ubuntu 24.04 under WSL2 with Python 3.12.3.

You don't need to rerun those earlier labs. This lesson builds clearly made-up, normalized teaching records from their stated findings. It doesn't parse the original images or confirm the findings independently. The commands use only the Python standard library and ordinary file-comparison tools. Plaso is described from its documentation; there's no invented output for it.

## What you'll be able to do

- Merge findings into a UTC timeline without losing source references or original times.
- Apply a justified clock correction separately from timezone conversion.
- Keep observations, inferences and unrelated lab data distinct.
- Record an analysis so another examiner can repeat it and explain a difference.

## Correlation and reproducibility

### The problem

Jordan Lee (`jlee`) needs to explain whether the portal activity, the files02 archive and portal01's persistence belong in one account of the incident. Several tempting shortcuts give an answer too fast. An external address appears in more than one source, but that doesn't prove one person controlled it. A file was deleted after an export, but "after" doesn't mean "caused by." The successful exchange in 17.6 used the scenario's endpoint addresses, but it was generated on November 6 and has nothing to do with the incident.

Start with a question small enough to test: what does each source say happened, when, and what does that tell you about the archive? Preserve the sources before you decide how to display them. A timeline is a derived view. It doesn't replace the records it was built from.

### A timeline with inspectable joins

A **super timeline** combines events from several kinds of evidence into one time-ordered view and keeps track of where each event came from. More sources make relationships easier to examine. They don't make each event more reliable. A browser-history row and a proxy request may describe related activity; a report copied from that proxy log isn't a second independent witness.

Give every row a source name and a stable reference. Keep the original timestamp, the normalized UTC time, the event description, the claim type and the reason for the confidence. Where a source has a real event ID, inode or record offset, keep that too. The teaching merger uses source/ref pairs because its inputs are simplified; a real examination keeps the original offsets and record IDs.

Correlate on meaningful attributes, not just nearby times. For portal01's connection, match both address/port pairs, the protocol and the process association at event time. For an account event, check which account identifier and host recorded it. For a file, prefer a content digest when the claim is about identical bytes; a matching filename is weaker. IP reassignment, PID reuse, shared accounts and copied logs all produce joins that look right and are wrong.

Keep contradictory rows. The PortalSync definition's claimed registration date and the Windows creation event should stay distinguishable even when you judge one less reliable. Dropping the inconvenient claim makes the final table cleaner and the analyst's decision harder to audit. Explain why you prefer a source and what would change your mind.

### Convert a timezone; justify a clock correction

A timezone offset describes how a timestamp is written. A clock error describes how far the clock was from reference time. Converting `02:19:02-07:00` to `09:19:02Z` changes how the same instant is written. Subtracting 120 seconds because a sensor ran two minutes fast changes the estimated instant. Record the two operations separately.

The example adds a known 120-second error to a teaching copy of two proxy records, so the injection itself is the basis for the correction; the times in [Scoping and building a timeline](../16_Incident_response/16-02_incident-scoping.md) (Lesson 16.2)'s scenario don't change. In an investigation, the basis has to be an independently measured offset or other documented timing evidence. Moving clocks until the story lines up is circular reasoning, the same failure as in the Mayfield case: the agreement comes from your adjustment.

RFC 3227, the IETF's guidelines for evidence collection, asks collectors to note the difference between the system clock and UTC, to record the extent of the clock's drift, and to say for each timestamp whether it is UTC or local time.

Clock drift is a clock gaining or losing time gradually, so an offset measured at collection describes the clock near that moment, not across the whole incident. Time services change the error too. They either slew a clock, running it slightly fast or slow until the error is gone, or step it, setting the right time at once. chrony's `makestep` directive and the Windows Time service's `MaxAllowedPhaseOffset` setting each decide when a step replaces a slew.

So if the clock drifted, was stepped or was set by hand between the events and your measurement, one constant correction can be wrong for part of the timeline. Look for time-change and time-sync records in that interval before you apply one offset across it. Record when the offset was measured, against what reference and by whom, and treat an event far from that moment as less certain. A source with no measured offset gets no correction, and that is a gap to state, not evidence that its clock was right.

Keep precision and accuracy apart. The merger prints milliseconds, but adding `.000` to a whole-second record doesn't make it accurate to the millisecond. Here precision means how finely a time is written, not the detection measure from [Measuring a detection: precision and recall](../15_Detection_engineering/15-03_precision-and-recall.md) (Lesson 15.3); accuracy means how close the time is to the true instant. The corrected proxy GET prints as `08:43:51.000Z` and the browser visit as `08:43:51.208Z`, so the table lists the proxy first. But the proxy records only whole seconds, and the correction is only as good as its basis, so the true order of those two events within that second is unresolved. The proxy and browser observations are close enough to investigate together. They aren't precise enough to prove every action in between. If uncertainty intervals overlap, report the order as unresolved instead of insisting the sorted table proves which came first. The fifth Try it runs that check on this timeline.

### Worked example: normalize the Northstar findings

The builder writes fourteen records. Thirteen describe the incident teaching scenario, including one clearly labeled interpretation. One records the unrelated 17.6 training capture, so the merger can show how it's excluded. The memory row is a finding from 17.5's model, not a real Volatility result. High confidence means confidence that the supplied record contains the stated observation. It isn't certainty that every real-world claim behind it is true.

The merger checks the input against the baseline, rejects missing timezone information and duplicate source/ref pairs, applies recorded offsets, and sorts by UTC with source/ref as a tie-breaker, so the order never depends on the input order. It keeps every retained field. The confidence labels come from the author; the program doesn't calculate a probability of compromise.

A few pieces of the code are new. Files ending in `.jsonl` are JSON Lines: one complete JSON object on each line, so a program can read, check and reject one record at a time. `json.dumps(r, sort_keys=True)` writes each record's keys in alphabetical order, so the same record always becomes the same bytes. `Path.read_text()` reads a file as text and `read_bytes()` reads its raw bytes; `write_text()` replaces the whole file, so rerunning the block rewrites these files instead of adding to them. `records.sha256` follows the `sha256sum` checksum-file format: the digest, two spaces, the filename. Its digest covers the file's bytes, the same value `sha256sum records.jsonl` prints. Hashing the string `'records.jsonl'` would give an unrelated value.

**Linux**

```bash
# Make the lab folder and move into it (-p: no error if it already exists)
mkdir -p ~/m17lab/correlation && cd ~/m17lab/correlation
# Write make-inputs.py: writes the made-up normalized records, their hash and the clock corrections
cat > make-inputs.py <<'PY'
"""Made-up normalized teaching records, not exports from real forensic tools."""
import hashlib, json
from pathlib import Path

def row(source, ref, time, detail, kind='observation', confidence='high', dataset='incident'):
    return dict(source=source, ref=ref, original_time=time, detail=detail,
                kind=kind, confidence=confidence, dataset=dataset)

records = [
    row('proxy-retimed', 'P1', '2026-11-03T08:45:51Z', 'ws21 GET lookalike; teaching copy has +120 second clock error'),
    row('proxy-retimed', 'P2', '2026-11-03T08:46:19Z', 'ws21 POST lookalike; body and operator unknown'),
    row('browser', 'B1', '2026-11-03T08:43:51.208Z', 'ws21 History visit to lookalike /login'),
    row('portal', 'A1', '2026-11-03T02:19:02-07:00', 'arctic-seq export under mpatel from 203.0.113.77'),
    row('windows', 'W1', '2026-11-03T11:38:53Z', '4698 PortalSync created; subject svc-backup2'),
    row('windows', 'W2', '2026-11-03T11:40:03Z', '7045 PortalUpdater service installed'),
    row('portal', 'A2', '2026-11-03T04:44:10-07:00', 'lims-samples export under tgray from 203.0.113.77'),
    row('files02', 'F1', '2026-11-03T11:46:05Z', 'stage-0311.tar creation time in supplied filesystem findings'),
    row('files02', 'F2', '2026-11-03T11:52:07.950Z', 'cleanup.sh ctime; earlier mtime inconsistent with birth time'),
    row('analyst', 'I1', '2026-11-03T11:52:07.950Z', 'Possible timestamp manipulation; supported by 17.3 metadata comparison', 'inference', 'medium'),
    row('files02', 'F3', '2026-11-03T11:53:02Z', 'stage-0311.tar deletion in supplied findings'),
    row('memory-model', 'M1', '2026-11-04T13:10:04Z', 'Exited PowerShell 5208 in 17.5 teaching model; not a real Volatility finding'),
    row('host-snapshot', 'N1', '2026-11-04T13:20:41Z', 'portal01:51544 -> 203.0.113.77:443 SYN_SENT; PID 4412'),
    row('training-pcap', 'L1', '2026-11-06T04:46:19.627526Z', '17.6 live synthetic lab exchange; unrelated to incident', dataset='lab'),
]
Path('records.jsonl').write_text(''.join(json.dumps(r, sort_keys=True) + '\n' for r in records))
Path('clocks.json').write_text(json.dumps({'proxy-retimed': {
    'error_seconds': 120, 'basis': 'Explicit injected teaching offset, not inferred from matching events'
}}, sort_keys=True) + '\n')
Path('records.sha256').write_text(hashlib.sha256(Path('records.jsonl').read_bytes()).hexdigest() + '  records.jsonl\n')
print('wrote 14 made-up records: 13 incident, 1 separate lab')
PY
# Make the inputs
python3 make-inputs.py
# Write merge.py: checks the input's hash, refuses times with no timezone, applies each source's clock correction, and writes one UTC timeline plus an analysis log
cat > merge.py <<'PY'
"""Teaching merger of normalized records; not an EVTX, disk or memory parser."""
import argparse, hashlib, json, platform
from datetime import datetime, timedelta, timezone
from pathlib import Path

def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

p = argparse.ArgumentParser()
p.add_argument('--input', default='records.jsonl')
p.add_argument('--baseline', default='records.sha256')
p.add_argument('--clocks', default='clocks.json')
p.add_argument('--out', default='timeline.jsonl')
p.add_argument('--log', default='analysis-log.json')
a = p.parse_args()
if digest(a.input) != Path(a.baseline).read_text().split()[0]:
    raise SystemExit('STOP: input hash differs from baseline')
clocks = json.loads(Path(a.clocks).read_text())
rows, excluded, seen = [], 0, set()
for line in Path(a.input).read_text().splitlines():
    r = json.loads(line)
    key = (r['source'], r['ref'])
    if key in seen:
        raise SystemExit('STOP: duplicate source/ref')
    seen.add(key)
    if r['dataset'] == 'lab':
        excluded += 1
        continue
    if r['dataset'] != 'incident' or r['kind'] not in ('observation', 'inference'):
        raise SystemExit('STOP: unknown dataset or claim type')
    dt = datetime.fromisoformat(r['original_time'].replace('Z', '+00:00'))
    if dt.utcoffset() is None:
        raise SystemExit('STOP: timestamp has no timezone')
    correction = clocks.get(r['source'], {'error_seconds': 0, 'basis': 'No correction supplied; not proof of clock accuracy'})
    r['clock_error_seconds'] = correction['error_seconds']
    r['clock_basis'] = correction['basis']
    r['utc'] = (dt.astimezone(timezone.utc) - timedelta(seconds=correction['error_seconds'])).isoformat(timespec='milliseconds').replace('+00:00', 'Z')
    rows.append(r)
rows.sort(key=lambda r: (r['utc'], r['source'], r['ref']))
Path(a.out).write_text(''.join(json.dumps(r, sort_keys=True) + '\n' for r in rows))
log = dict(tool='stdlib teaching merger', python=platform.python_version(),
           inputs={name: digest(name) for name in (a.input, a.baseline, a.clocks, 'merge.py')},
           arguments=vars(a), output_sha256=digest(a.out), rows=len(rows), excluded_lab=excluded,
           limitations='Confidence labels are supplied by the author, not computed from timestamps.')
Path(a.log).write_text(json.dumps(log, indent=2, sort_keys=True) + '\n')
print('merged %d incident records; excluded %d lab record' % (len(rows), excluded))
for r in rows:
    print('%s %s:%s %s/%s' % (r['utc'], r['source'], r['ref'], r['kind'], r['confidence']))
PY
# Merge with the defaults (records.jsonl, records.sha256, clocks.json)
python3 merge.py
```

```text
wrote 14 made-up records: 13 incident, 1 separate lab
merged 13 incident records; excluded 1 lab record
2026-11-03T08:43:51.000Z proxy-retimed:P1 observation/high
2026-11-03T08:43:51.208Z browser:B1 observation/high
2026-11-03T08:44:19.000Z proxy-retimed:P2 observation/high
2026-11-03T09:19:02.000Z portal:A1 observation/high
2026-11-03T11:38:53.000Z windows:W1 observation/high
2026-11-03T11:40:03.000Z windows:W2 observation/high
2026-11-03T11:44:10.000Z portal:A2 observation/high
2026-11-03T11:46:05.000Z files02:F1 observation/high
2026-11-03T11:52:07.950Z analyst:I1 inference/medium
2026-11-03T11:52:07.950Z files02:F2 observation/high
2026-11-03T11:53:02.000Z files02:F3 observation/high
2026-11-04T13:10:04.000Z memory-model:M1 observation/high
2026-11-04T13:20:41.000Z host-snapshot:N1 observation/high
```

The picture separates the two operations the merger performs, using rows from this run.

![Two time operations on the merged timeline: the portal export written 02:19:02-07:00 converts to 09:19:02Z, the same instant written differently, while the proxy's GET logged at 08:45:51Z moves back 120 seconds to 08:43:51Z because of a known clock error, 0.208 seconds before the browser visit B1, closer than the proxy's whole-second precision](assets/17-07-convert-correct.svg)

The real run kept thirteen incident records and excluded the separate lab record. The proxy's first event becomes `08:43:51.000Z`; the portal export becomes `09:19:02.000Z`. The inference and the filesystem observation at `11:52:07.950Z` share a time. Their printed order comes from the tie-breaker. It isn't evidence that the interpretation came before the filesystem event. An inference's timestamp here anchors it to the event it discusses, not to when the examiner wrote it.

Here's how the merger does each check. `argparse` gives it options such as `--input` and `--clocks`, each with a default, so `python3 merge.py` alone reads `records.jsonl`, `records.sha256` and `clocks.json`. `raise SystemExit('STOP: ...')` prints the message on standard error and ends the program with exit status 1, before any output file is written. `datetime.fromisoformat()` reads each ISO 8601 time; a time written without `Z` or an offset gives a datetime whose `utcoffset()` is `None`, which is how a missing timezone is caught. That check matters. Python's `astimezone()` treats a time with no offset as the analysis machine's own local time, so the same record would convert differently on two examiners' machines. And a local wall-clock time can name two instants: when clocks fall back at the end of daylight saving time, an hour repeats, and Python's `fold` attribute exists to say which of the two is meant. Two separate steps then share one line: `astimezone(timezone.utc)` is the timezone conversion, and subtracting `timedelta(seconds=...)` is the clock correction. `isoformat(timespec='milliseconds')` always writes three decimal places; that's display, not measurement. Rows are sorted by the tuple `(utc, source, ref)`.

The two kinds of missing offset are handled differently, on purpose. A time with no timezone is refused, because any conversion would be a guess. A source with no entry in `clocks.json` is kept with a correction of 0 and the basis `No correction supplied; not proof of clock accuracy`, so the gap travels with the row. The next block shows both. It copies the records with W2's `Z` removed, gives that labeled derived copy its own baseline so the hash check passes, and runs the merger on it. Then `naive-demo.py` converts a time with no offset the way the merger would have without its check. `TZ=zone` in front of a command sets the time zone for that one command, standing in for two examiners' machines. The last two lines use 01:30 on November 1, 2026 in New York, a wall-clock time that happened twice that night; the script's second argument is the `fold` value. `grep -c` counts the timeline rows that carry the no-correction basis.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/correlation
# Run the Python below: copies the records with W2's Z removed (naive.jsonl) and gives that copy its own hash file
python3 - <<'PY'
import hashlib
from pathlib import Path
data = Path('records.jsonl').read_text()
assert data.count('2026-11-03T11:40:03Z') == 1
Path('naive.jsonl').write_text(data.replace('2026-11-03T11:40:03Z', '2026-11-03T11:40:03'))
Path('naive.sha256').write_text(hashlib.sha256(Path('naive.jsonl').read_bytes()).hexdigest() + '  naive.jsonl\n')
PY
# Merge the copy that has a time with no timezone, then print the exit status
python3 merge.py --input naive.jsonl --baseline naive.sha256 --out naive-timeline.jsonl --log naive-log.json; echo "exit $?"
# Say so if no timeline was written (test -e: the file exists)
test -e naive-timeline.jsonl || echo 'no naive-timeline.jsonl written'
# Write naive-demo.py: converts a time with no offset to UTC the way Python would without the check (second argument = fold)
cat > naive-demo.py <<'PY'
import sys
from datetime import datetime, timezone
dt = datetime.fromisoformat(sys.argv[1]).replace(fold=int(sys.argv[2]))
print(dt.astimezone(timezone.utc).isoformat())
PY
# Convert it on a machine set to UTC (TZ= sets the zone for this one command)
TZ=UTC python3 naive-demo.py 2026-11-03T11:40:03 0
# The same time on a machine set to Phoenix time
TZ=America/Phoenix python3 naive-demo.py 2026-11-03T11:40:03 0
# 01:30 on the night New York's clocks fell back, the first time around (fold 0)
TZ=America/New_York python3 naive-demo.py 2026-11-01T01:30:00 0
# The same wall-clock time, the second time around (fold 1)
TZ=America/New_York python3 naive-demo.py 2026-11-01T01:30:00 1
# Count timeline rows from sources with no clock correction
grep -c 'No correction supplied' timeline.jsonl
```

```text
STOP: timestamp has no timezone
exit 1
no naive-timeline.jsonl written
2026-11-03T11:40:03+00:00
2026-11-03T18:40:03+00:00
2026-11-01T05:30:00+00:00
2026-11-01T06:30:00+00:00
11
```

The merger stopped with exit status 1 and wrote no timeline. Without the check, the same text would have become 11:40:03 UTC on one machine and 18:40:03 UTC on a machine set to Phoenix time, seven hours apart, and the repeated New York time is 05:30 or 06:30 UTC depending on `fold`. Eleven of the thirteen rows carry the no-correction basis: every source except the retimed proxy. That is eleven clocks nobody measured, not eleven clocks known to be right. If the zone-name lines print the same UTC time, your system lacks the time zone database (the `tzdata` package).

### Record the reasoning alongside the result

An **analysis log** records the inputs, commands, tool versions, transformations, outputs and decisions used in an examination. It lets a reviewer tell what the data said from what the examiner changed or concluded. Here, `analysis-log.json` stores the input digests, the merger's digest, its arguments, the Python version and the output digest. NIST SP 800-61r3 lists this as an incident response outcome, RS.AN-06: "Actions performed during an investigation are recorded, and the records' integrity and provenance are preserved." The next outcome, RS.AN-07, covers the incident data and metadata themselves. Preserving the original sources and their custody still belongs in the evidence record.

The generated log is a minimal run manifest. Keep the analyst's name, the actual run time, the reason for each experiment and review decisions in a separate case notebook. The manifest leaves out wall-clock time on purpose, so reruns can be compared byte for byte. Neither the file nor its hash is a signed or protected audit record.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/correlation
# Run the Python below: print what the analysis log recorded (inputs, output hash) and four of the timeline rows
python3 - <<'PY'
import json
from pathlib import Path
log = json.loads(Path('analysis-log.json').read_text())
print('Recorded inputs:', ', '.join(sorted(log['inputs'])))
print('Output SHA256:', log['output_sha256'])
for r in map(json.loads, Path('timeline.jsonl').read_text().splitlines()):
    if r['ref'] in ('P1', 'A1', 'I1', 'N1'):
        print(r['source'] + ':' + r['ref'], r['original_time'], '->', r['utc'])
        print(' ', r['detail'])
print('Claim: stage-0311.tar left files02 -> unresolved; no transfer evidence supplied')
PY
```

```text
Recorded inputs: clocks.json, merge.py, records.jsonl, records.sha256
Output SHA256: 3039bc888c07b84aa637df9dd8c33c99d808b93a35b6883a3364dd3e68653f27
proxy-retimed:P1 2026-11-03T08:45:51Z -> 2026-11-03T08:43:51.000Z
  ws21 GET lookalike; teaching copy has +120 second clock error
portal:A1 2026-11-03T02:19:02-07:00 -> 2026-11-03T09:19:02.000Z
  arctic-seq export under mpatel from 203.0.113.77
analyst:I1 2026-11-03T11:52:07.950Z -> 2026-11-03T11:52:07.950Z
  Possible timestamp manipulation; supported by 17.3 metadata comparison
host-snapshot:N1 2026-11-04T13:20:41Z -> 2026-11-04T13:20:41.000Z
  portal01:51544 -> 203.0.113.77:443 SYN_SENT; PID 4412
Claim: stage-0311.tar left files02 -> unresolved; no transfer evidence supplied
```

Notice what's missing: no row shows `stage-0311.tar` arriving on another machine. The portal exports happened earlier, and the archive is a later object on files02. Reusing the attacker's address or seeing a large byte count wouldn't identify a transferred file. Keep the archive question unresolved and request files02's address mapping, sensor coverage and transfer or destination records for the right interval.

Two mailbox searches, a sign-in and a workstation are missing too, so say why. [Handling evidence you can defend](17-01_evidence-handling.md) (Lesson 17.1) added the mailboxes of `tgray` and `bcole` to the scope, and these records hold no result for either. Theo's account has a row, the export A2, but nothing shows how the password was taken. For `bcole` there isn't even a row for the sign-in from 203.0.113.77 on November 4 at 12:31:02 UTC. How that password was taken stays open too: write both down as gaps, not as "nothing found". Theo's workstation ws09 is the other case. It opened the lookalike page. Its process list was read on November 4 and showed no unknown process, no new task and no connection to 203.0.113.77. That's a result to report, with its limit: it doesn't prove that ws09 is clean.

The hash check means something just as narrow. It detects a change relative to the stored baseline. If an examiner edits both the data and its baseline, this simple local check can't authenticate the earlier version. Preserve originals and baseline records separately, and label derived experiments as derived. The third Try it makes a new baseline only for a deliberately reordered teaching copy.

### Repeatable computation and defensible interpretation

**Reproducible analysis** means another examiner can follow the recorded procedure with the specified inputs and environment and get the stated result. That's stronger than saying the script ran once. It's narrower than saying the conclusion is right: a mistaken timezone assumption reproduces perfectly.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/correlation
# Keep the first run's timeline
cp timeline.jsonl timeline-first.jsonl
# Keep the first run's analysis log
cp analysis-log.json analysis-first.json
# Run the merge again, saving its messages
python3 merge.py > repeat.txt
# Compare the timelines byte by byte; print a line only if they are identical
cmp timeline-first.jsonl timeline.jsonl && echo 'timeline identical'
# Same for the analysis logs
cmp analysis-first.json analysis-log.json && echo 'analysis log identical'
# Hash the timeline
sha256sum timeline.jsonl
```

```text
timeline identical
analysis log identical
3039bc888c07b84aa637df9dd8c33c99d808b93a35b6883a3364dd3e68653f27  timeline.jsonl
```

`cmp` compares two files byte by byte. When they match it prints nothing and exits with status 0, so `&&` runs the `echo` only then; when they differ it names the first differing byte and exits with status 1. `cmp -s` makes the same check without printing, and `||` runs the next command only when the check fails.

Both the timeline and the deterministic manifest matched in this run. The output digest starts `3039bc88`. Sorted keys, stable tie-breakers and fixed inputs make the comparison meaningful. A different Python version can change the recorded version field without changing the timeline; a changed parser can change both. Work out which component differs before you treat a hash mismatch as tampering.

The example records the merger's bytes because a tool's name isn't enough. Someone could change its exclusion rule and keep the filename `merge.py`. The teaching merger hashes the file named `merge.py` in the current folder, not whatever script actually ran, so running a copy from another folder would record the wrong bytes; a real tool records its own version and build. In the same way, don't quietly swap an unavailable library or parser for a teaching approximation and present the output as equivalent. Keep environment notes with the result.

### Where Plaso fits

Plaso's documented workflow separates extraction from later processing. `log2timeline.py --storage-file timeline.plaso image.dd` extracts supported events into a storage file. `psort.py -w timeline.txt timeline.plaso` exports processed events in its default `dynamic` format, a delimited text table; by default it writes times in UTC and merges detected duplicates (`-a` keeps every event). These are documented command forms, not commands run here, and `image.dd` must be a verified working copy. Plaso isn't installed in this lab, so you don't run them.

Our teaching merger starts after extraction, with small normalized JSON records. It doesn't parse a disk image, Windows event log, registry hive or memory image. Plaso can parse supported sources, but parser selection, warnings, timezone choices and duplicate handling still need review. Preserve the extraction configuration and event counts as well as the exported table. A tool's duplicate removal is a transformation to explain. It isn't permission to throw away conflicting evidence.

### Check your understanding

1. Explain to a colleague why converting a `-07:00` timestamp is a different kind of change from subtracting a measured two-minute clock error, and what must stay in the record.
2. A colleague says the byte-identical timeline proves the files02 archive was transferred. Explain why it doesn't.
3. Two rows share a timestamp and an external address, and a colleague merges them as one activity. Explain what else they need to establish first.

## Common mistakes

**Adjusting time to fit a theory.** Record independent support for a correction and keep the original value. A convenient alignment isn't that support.

**Counting a copied report as independent evidence.** Trace each claim back to its originating record before you count corroborating sources.

**Treating a sorted row as a causal link.** Time order guides a hypothesis. It doesn't show which action caused another.

**Calling deterministic output verified truth.** Repeating the computation is one check. Test the assumptions, source coverage and interpretation separately.

**Mixing teaching datasets with incident evidence.** Keep the label and the exclusion reason. Shared addresses don't turn the November 6 practice capture into a November 3 transfer record.

## Try it

Parts 1 to 5 take about 60 minutes, and Part 6, in a folder of its own, 30 to 45 minutes more. Work in `~/m17lab/correlation` for Parts 1 to 5, after the worked examples. If `merge.py`, `records.jsonl` or `timeline.jsonl` is missing, run the worked examples' blocks again first; the first one rewrites the inputs and the timeline. Every part writes derived files under new names with `>`, so you can repeat a part safely, and none of them changes `records.jsonl`, `records.sha256` or `clocks.json`. To start the Try it over, delete the derived files (`rm clocks-zero.json uncorrected* changed* reordered* finding.txt shared-event.jsonl uncertainty.json measure-offset.py order-check.py order-note.txt`); the worked example's files stay. The exact results are in "Try it answers" at the end of the lesson, so run each part before you look.

**Part 1: Remove the clock correction in a derived run**

Purpose: see exactly what the 120-second correction does to P1, without changing the original clock file.

Do: the block writes `clocks-zero.json` holding `{}`, an empty JSON object, which means no corrections (`printf '{}\n'` prints those two characters and a newline). It runs the merger with that file and new output names, then prints P1's UTC time from both timelines. `next(r for r in ... if r['ref'] == 'P1')` returns the first row whose ref is P1.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/correlation
# Write a clock file with no corrections at all
printf '{}\n' > clocks-zero.json
# Merge again with no clock corrections, into separate output files
python3 merge.py --clocks clocks-zero.json --out uncorrected.jsonl --log uncorrected-log.json > uncorrected.txt
# Run the Python below: print P1's UTC time from both timelines
python3 - <<'PY'
import json
from pathlib import Path
for filename in ('timeline.jsonl', 'uncorrected.jsonl'):
    r = next(r for r in map(json.loads, Path(filename).read_text().splitlines()) if r['ref'] == 'P1')
    print(filename, r['utc'])
PY
```

Expected: two lines, one for `timeline.jsonl` and one for `uncorrected.jsonl`, each with P1's UTC time; the times differ by exactly 120 seconds. Then answer: what assumption changed?

If it differs: `STOP: input hash differs from baseline` means `records.jsonl` or `records.sha256` changed after the worked example; run the worked example's first block again. `StopIteration` means one file has no P1 row; rerun the worked examples.

**Part 2: Change a derived copy and keep the original baseline**

Purpose: see what the baseline check does when the input no longer matches it.

Do: the Python lines copy `records.jsonl` to `changed.jsonl` with `ws21 GET` replaced by `ws09 GET`. `assert data.count('ws21 GET') == 1` stops with an `AssertionError` unless that text appears exactly once, so the replacement can't silently change nothing. Then `if command; then ... else ... fi` runs the merger and checks its exit status: 0 runs the `then` line, anything else runs the `else` line. The merger still uses the original `records.sha256`.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/correlation
# Run the Python below: make changed.jsonl, a copy of the records with one host name changed (ws21 to ws09)
python3 - <<'PY'
from pathlib import Path
data = Path('records.jsonl').read_text()
assert data.count('ws21 GET') == 1
Path('changed.jsonl').write_text(data.replace('ws21 GET', 'ws09 GET'))
PY
# Merge the changed copy (still checked against the original hash) and say whether it was accepted
if python3 merge.py --input changed.jsonl --out changed-timeline.jsonl --log changed-log.json; then
    # Accepted
    echo 'UNEXPECTED success'
else
    # Refused
    echo 'changed input rejected'
fi
```

Expected: the merger's STOP message, then `changed input rejected`, and no `changed-timeline.jsonl` is written. Then answer: does the merger go ahead, and why should you keep the original file?

If it differs: `UNEXPECTED success` means the merger was given a baseline that matches the changed copy; check that the command has no `--baseline` option. An `AssertionError` means `records.jsonl` no longer holds `ws21 GET` exactly once; run the worked example's first block again.

**Part 3: Reorder the records and compare the run records**

Purpose: separate what a reproducible result depends on from what the run record captures.

Do: the Python lines write the records in reverse order to `reordered.jsonl` and give that labeled derived copy its own baseline. The merger runs on the copy, then `cmp` compares the two timelines and the two analysis logs. Explain why one can match while the other differs.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/correlation
# Run the Python below: write the records in reverse order (reordered.jsonl) with its own hash file, as a labeled experiment
python3 - <<'PY'
import hashlib, json
from pathlib import Path
rows = Path('records.jsonl').read_text().splitlines()
Path('reordered.jsonl').write_text('\n'.join(reversed(rows)) + '\n')
Path('reordered.sha256').write_text(hashlib.sha256(Path('reordered.jsonl').read_bytes()).hexdigest() + '  reordered.jsonl\n')
print('Experiment only: new baseline for deliberately reordered derived input')
PY
# Merge the reordered copy into separate output files
python3 merge.py --input reordered.jsonl --baseline reordered.sha256 --out reordered-timeline.jsonl --log reordered-log.json > reordered.txt
# Compare its timeline with the original's; print a line if identical
cmp timeline.jsonl reordered-timeline.jsonl && echo 'same timeline from reordered records'
# Compare the analysis logs silently (-s); print a line if they differ
cmp -s analysis-log.json reordered-log.json || echo 'analysis logs differ: different input bytes and arguments'
```

Expected: the experiment line, `same timeline from reordered records` and `analysis logs differ: different input bytes and arguments`.

If it differs: if `cmp` reports `timeline.jsonl reordered-timeline.jsonl differ`, your `timeline.jsonl` didn't come from the default run; run `python3 merge.py` and repeat this part. A STOP message means `reordered.sha256` doesn't match `reordered.jsonl`; repeat the whole block, which rewrites both.

**Part 4: Write the archive finding**

Purpose: practice the examiner's decision: say what the records show, what you infer and how confident you are, what stays unresolved and what to request next, with the lab capture kept out.

Do: run the block. It counts the kept rows and any lab rows in the timeline, then lists the files02 rows and the analyst's inference. Then write a short finding in `finding.txt` with any text editor, in four labeled lines: Observation, Inference (with its confidence), Unresolved, Request next. Cite each row as source:ref.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/correlation
# Run the Python below: count the timeline rows and lab rows kept, then print the files02 and analyst rows
python3 - <<'PY'
import json
from pathlib import Path
rows = [json.loads(line) for line in Path('timeline.jsonl').read_text().splitlines()]
print('kept rows:', len(rows), '| lab rows kept:', sum(r['dataset'] == 'lab' for r in rows))
for r in rows:
    if r['source'] in ('files02', 'analyst'):
        print(r['utc'], r['source'] + ':' + r['ref'], r['kind'] + '/' + r['confidence'], r['detail'])
PY
```

Expected: a count line, then four rows, F1, I1, F2 and F3, with I1 the only inference. Compare your note with the model in "Try it answers".

If it differs: if the counts aren't 13 kept and 0 lab, `timeline.jsonl` didn't come from the default run; run `python3 merge.py` again. If your note says the archive was transferred, or cites the November 6 capture, reread the paragraph that starts "Notice what's missing".

**Part 5: Carry clock uncertainty into the order**

Purpose: measure one clock's offset from an event that two sources both recorded, state how uncertain each clock is, and find the adjacent rows whose order the times can't support. The sorted table always prints an order. This part shows where it has none to give.

Do: this part needs `timeline.jsonl`, `analysis-log.json` and `clocks.json` from the worked example's first block (the default `python3 merge.py` run). Parts 1 to 4 change none of them, so you can do this part before or after those. It changes none of them either, and each file it writes is replaced whole, so you can repeat it. The block does three things.

First, `measure-offset.py` writes two made-up rows to `shared-event.jsonl`. They describe one event seen by two clocks: on November 4, during collection, Jordan sends one test request through the proxy and reads the send time from a reference clock (R0), and the proxy logs that request (P0). The offset is P0's time minus R0's. The script compares it with the correction `clocks.json` applies, then writes `uncertainty.json`: the measured offset, when it was measured, against what reference, by whom, and a stated uncertainty in seconds. The uncertainty is 1.0 because the proxy writes whole seconds, so its reading can be up to a second away from the instant it logged. That figure is the examiner's stated judgment. No program computed it.

Second, `order-check.py` reads the timeline and `uncertainty.json`. It stops unless `timeline.jsonl` has the digest that `analysis-log.json` recorded, so it can't quietly run on the output of some other merge. It keeps the observations and leaves out the inference row, because I1's time is an anchor to the event it discusses, not a clock reading. `zip(rows, rows[1:])` pairs each row with the next one. A pair from one source is skipped, because both times carry the same clock's error. For a pair from two sources, each time becomes an interval: the time plus or minus its source's uncertainty. Two intervals overlap when the gap between the times is no larger than the two uncertainties added together, and then the script prints `order unresolved`. In the format strings, `%g` prints a number without trailing zeros.

Third, only the proxy has a measurement. The script won't invent a figure for the other sources: `--unmeasured` is required, so you have to say how many seconds you are assuming for them. The block runs the check twice, assuming 60 seconds and then 10, and labels every figure `measured` or `assumed`.

When the block has run, fix this draft sentence from a report: "The proxy GET (proxy-retimed:P1) came before the browser visit (browser:B1), and the lims-samples export (portal:A2) happened before stage-0311.tar was created (files02:F1)." Rewrite it in `order-note.txt` with any text editor so that each half claims only what the intervals support, and add one line saying what you would request to settle it.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/correlation
# Write measure-offset.py: measures the proxy clock's offset from one event that a reference clock also recorded, and saves it in uncertainty.json
cat > measure-offset.py <<'PY'
"""One clock offset from one event that two sources both recorded. Made-up teaching rows."""
import json
from datetime import datetime
from pathlib import Path

def when(text):
    return datetime.fromisoformat(text.replace('Z', '+00:00'))

shared = [
    dict(source='reference', ref='R0', original_time='2026-11-04T15:02:10.400Z',
         detail='jlee sends one test request through the proxy; send time read from a reference clock'),
    dict(source='proxy-retimed', ref='P0', original_time='2026-11-04T15:04:10Z',
         detail='proxy log line for that test request'),
]
Path('shared-event.jsonl').write_text(''.join(json.dumps(r, sort_keys=True) + '\n' for r in shared))
ref, seen = shared
offset = (when(seen['original_time']) - when(ref['original_time'])).total_seconds()
applied = json.loads(Path('clocks.json').read_text())['proxy-retimed']['error_seconds']
stated = 1.0
record = {'proxy-retimed': dict(
    measured_offset_seconds=offset, measured_at=ref['original_time'],
    reference='reference clock read by the examiner; its own error was not measured',
    measured_by='jlee', uncertainty_seconds=stated,
    basis='one shared event (reference:R0, proxy-retimed:P0); the proxy logs whole seconds')}
Path('uncertainty.json').write_text(json.dumps(record, indent=2, sort_keys=True) + '\n')
print('measured offset: %s minus %s = %.1f s' % (seen['ref'], ref['ref'], offset))
print('clocks.json applies %d s; difference %.1f s; stated uncertainty %.1f s: %s' % (
    applied, abs(applied - offset), stated, 'consistent' if abs(applied - offset) <= stated else 'NOT consistent'))
PY
# Measure the offset
python3 measure-offset.py
# Show the saved measurement
cat uncertainty.json
# Write order-check.py: compares neighboring timeline rows from different sources as time intervals and says whether their order is resolved
cat > order-check.py <<'PY'
"""Order check on the merged timeline: adjacent observations from different sources, compared as intervals."""
import argparse, hashlib, json
from datetime import datetime
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument('--timeline', default='timeline.jsonl')
p.add_argument('--log', default='analysis-log.json')
p.add_argument('--uncertainty', default='uncertainty.json')
p.add_argument('--unmeasured', type=float, required=True, help='assumed +/- seconds for a source with no measurement')
a = p.parse_args()
if hashlib.sha256(Path(a.timeline).read_bytes()).hexdigest() != json.loads(Path(a.log).read_text())['output_sha256']:
    raise SystemExit('STOP: timeline differs from the one the analysis log records')
measured = json.loads(Path(a.uncertainty).read_text())
rows = [r for r in map(json.loads, Path(a.timeline).read_text().splitlines()) if r['kind'] == 'observation']

def when(r):
    return datetime.fromisoformat(r['utc'].replace('Z', '+00:00'))

def plus_minus(source):
    if source in measured:
        return measured[source]['uncertainty_seconds'], 'measured'
    return a.unmeasured, 'assumed'

print('sources with no measurement: assumed +/- %g s' % a.unmeasured)
for first, second in zip(rows, rows[1:]):
    if first['source'] == second['source']:
        continue
    gap = (when(second) - when(first)).total_seconds()
    (u1, how1), (u2, how2) = plus_minus(first['source']), plus_minus(second['source'])
    verdict = 'order unresolved' if gap <= u1 + u2 else '%s before %s' % (first['ref'], second['ref'])
    print('%s (+/- %g s %s) | %s (+/- %g s %s) | gap %.3f s | %s' % (
        first['ref'], u1, how1, second['ref'], u2, how2, gap, verdict))
PY
# Check the order assuming plus or minus 60 seconds for any source with no measurement
python3 order-check.py --unmeasured 60
# The same assuming plus or minus 10 seconds
python3 order-check.py --unmeasured 10
```

Expected: two lines from the measurement, the record in `uncertainty.json`, then two tables of eight pairs, one for each assumption. Count the `order unresolved` lines in each table. Then answer: which pair stays unresolved under both assumptions, and why can't a smaller assumed figure rescue it? What the result doesn't prove: `order unresolved` means these times can't order the pair, not that the events were simultaneous or unrelated, and a resolved order still isn't a cause. The 1.0 is an estimate from one event read against a reference whose own error nobody measured; the 60 and the 10 are assumptions. The offset was measured on November 4 and applied to November 3. If the proxy's clock drifted or was stepped in between, the constant correction and its uncertainty are both wrong for the earlier rows, and the same is true of a same-source pair the script skipped. The script also compares only neighbors, so with a large uncertainty a row can overlap one further away.

If it differs: `STOP: timeline differs from the one the analysis log records` means `timeline.jsonl` or `analysis-log.json` didn't come from the same default run; run `python3 merge.py` and repeat the block. A `FileNotFoundError` names a file from the worked example's first block; run that block again. If a verdict differs from the answer, `uncertainty.json` was edited after the measurement; repeat the block, which rewrites it.

**Part 6: Write it from blank: a timeline that says what it can't place.**

Purpose: write the program an examiner needs when several clocks are involved: it applies the documented corrections, states the uncertainty of every time, and refuses the records it has no basis to place. Mission 17 asks for a small timeline with one clock that ran fast; this program is the first step to it, on another case and with other rules.

Do: start from an empty file and type the code yourself. You may look at `merge.py` and `order-check.py` in this lesson and at Python's own help; don't paste from them, and don't ask an AI assistant to write it, because the point is to find out what you can produce alone. Compare with "Check your answers" only when you're done. Allow 30 to 45 minutes. Python's standard library is enough.

`merge.py` stops at the first time without an offset, and it keeps a source nobody measured with a correction of 0. Your program decides both differently, so read the rules closely. Write `place.py`, run as `python3 place.py FOLDER`. FOLDER holds two files:

- `records.jsonl`: one JSON object on each line with `source`, `ref`, `time` and `detail`, all text. Times that can be read are whole seconds.
- `clocks.json`: one JSON object with an entry for each source whose clock was measured. `fast_seconds` is how far the clock ran ahead of the true time, so a clock that ran behind has a negative number. `uncertainty_seconds` is a whole number, and `basis` says how the error was measured.

What it does:

- A record can be placed when its time can be read, the time has an offset or a `Z`, and its source has an entry in `clocks.json` whose `basis` isn't empty. Its place is the corrected time in UTC.
- It prints one line for each placed record, the earliest first; records of the same second are ordered by `source:ref`. A line has five parts with one space between them: the time, `+/-` with the uncertainty of its source, `source:ref`, a word about the order, and the detail. Example: `2026-11-18T08:43:54Z +/-5 door:D1 open badge 17 opened the server room`.
- The word is about the record and the line above it: `first` on the first line; `open` if both show the same second, or if they come from two sources and the gap between them is no larger than their two uncertainties together; otherwise `sure`. Two records of one source share one clock, so any gap between them is enough.
- After that, it prints one line for each record it can't place, ordered by `source:ref`: `NOT PLACED`, `source:ref` and the reason. The reason is the first of these that fits: `bad time` if the time can't be read, `no offset`, or `no measured clock`.
- It exits with 0 if every record was placed and with 1 if at least one wasn't. If it didn't get exactly one argument, or can't read one of the two files as JSON, it prints a message to standard error, prints nothing else and exits with 2.

This block writes a small made-up case, which has nothing to do with November 3. Place two of its records by hand before you write code:

**Linux**

```bash
# Make a folder for this part with a folder for the case, and move into it (-p: no error if it exists)
mkdir -p ~/m17own/case && cd ~/m17own
# Write clocks.json: the clock errors that were measured, and one that somebody only guessed
cat > case/clocks.json <<'EOF'
{"proxy":   {"fast_seconds": 120, "uncertainty_seconds": 1, "basis": "one test request, read against a reference clock"},
 "door":    {"fast_seconds": -45, "uncertainty_seconds": 5, "basis": "display compared with a reference clock"},
 "portal":  {"fast_seconds": 0, "uncertainty_seconds": 2, "basis": "one test sign-in, read against a reference clock"},
 "browser": {"fast_seconds": 0, "uncertainty_seconds": 1, "basis": "time service log of the workstation"},
 "camera":  {"fast_seconds": 30, "uncertainty_seconds": 1, "basis": ""}}
EOF
# Write records.jsonl: eight records from six sources (<<'EOF': text taken exactly as typed)
cat > case/records.jsonl <<'EOF'
{"source": "proxy", "ref": "P2", "time": "2026-11-18T08:46:44Z", "detail": "ws40 POST files.example"}
{"source": "door", "ref": "D1", "time": "2026-11-18T08:43:09Z", "detail": "badge 17 opened the server room"}
{"source": "proxy", "ref": "P1", "time": "2026-11-18T08:45:51Z", "detail": "ws40 GET files.example"}
{"source": "portal", "ref": "A1", "time": "2026-11-18T01:44:40-07:00", "detail": "export under rkhan"}
{"source": "vpn", "ref": "V1", "time": "2026-11-18T08:40:00Z", "detail": "rkhan connected"}
{"source": "browser", "ref": "B1", "time": "2026-11-18T08:43:52", "detail": "visit to files.example"}
{"source": "camera", "ref": "C1", "time": "2026-11-18T08:44:02Z", "detail": "a person at the server room"}
{"source": "portal", "ref": "A2", "time": "18/11/2026 08:50", "detail": "note typed by the help desk"}
EOF
# Write check-place.py: runs your program on the case above and on further cases it makes itself
cat > check-place.py <<'PY'
"""Test place.py (Lesson 17.7, Part 6). It changes nothing outside a temporary folder."""
import json, os, random, shutil, subprocess, sys, tempfile
from datetime import datetime, timedelta, timezone

PROGRAM = os.path.abspath('place.py')
PARTS = ('time', 'uncertainty', 'source:ref', 'word about the order', 'detail')
# What the case on the page must give
CASE = '''2026-11-18T08:43:51Z +/-1 proxy:P1 first ws40 GET files.example
2026-11-18T08:43:54Z +/-5 door:D1 open badge 17 opened the server room
2026-11-18T08:44:40Z +/-2 portal:A1 sure export under rkhan
2026-11-18T08:44:44Z +/-1 proxy:P2 sure ws40 POST files.example
NOT PLACED browser:B1 no offset
NOT PLACED camera:C1 no measured clock
NOT PLACED portal:A2 bad time
NOT PLACED vpn:V1 no measured clock'''

def compare(got, want):
    """What kind of thing is wrong in the first wrong line, or None."""
    got, want = got.splitlines(), want.splitlines()
    for n, (g, w) in enumerate(zip(got, want), 1):
        if g == w:
            continue
        if g.startswith('NOT PLACED') != w.startswith('NOT PLACED'):
            return 'line %d: a record is placed that can\'t be, or the other way around' % n
        if sorted(got) == sorted(want):
            return 'the lines are right, but their order is not (see line %d)' % n
        if w.startswith('NOT PLACED'):
            return 'line %d: the reference or the reason is not right' % n
        a, b = g.split(' ', 4), w.split(' ', 4)
        if len(a) != 5:
            return 'line %d does not have five parts with one space between them' % n
        return 'line %d: the %s is not right' % (n, PARTS[[x == y for x, y in zip(a, b)].index(False)])
    if len(got) != len(want):
        return '%d lines, and there must be %d' % (len(got), len(want))

def problem(args, status, want):
    """Run the program and say what is wrong, or None."""
    try:
        r = subprocess.run([sys.executable, PROGRAM] + args, stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
    except subprocess.TimeoutExpired:
        sys.exit('FAIL  place.py was still running after 5 seconds: look for a loop that never ends')
    out, err = r.stdout.decode('utf-8', 'replace'), r.stderr.decode('utf-8', 'replace')
    if 'Traceback' in err or 'SyntaxError' in err or 'IndentationError' in err:
        return 'Python stopped with: ' + err.strip().splitlines()[-1][:150]
    wrong = compare(out, want)
    if wrong:
        return wrong
    if r.returncode != status:
        return 'exit status %d, and it must be %d' % (r.returncode, status)
    if status == 2 and not err.strip():
        return 'no message on standard error'

def further(rnd, kind, folder):
    """Write one more case. Returns the exit status and the output it must give."""
    names = rnd.sample(['alarm', 'dns', 'files', 'mail', 'portal', 'proxy', 'vpn'], 5)
    clocks = {n: {'fast_seconds': rnd.choice([-3700, -61, -8, 7, 95, 4000]) if kind == 'clocks that ran fast or slow' else 0,
                  'uncertainty_seconds': rnd.randint(1, 20), 'basis': 'test event %d' % rnd.randint(1, 9)} for n in names[:4]}
    records, lines, count = [], [], {}
    def record(source, time):
        count[source] = count.get(source, 0) + 1
        records.append({'source': source, 'ref': 'R%d' % count[source], 'time': time, 'detail': 'event  %d: a=b' % rnd.randint(1, 99)})
        return '%s:R%d' % (source, count[source]), records[-1]['detail']
    def written(source, moment):
        offset = timezone(timedelta(minutes=rnd.choice([0, -420, 120, 330])))
        text = (moment + timedelta(seconds=clocks[source]['fast_seconds'])).astimezone(offset).isoformat()
        return text.replace('+00:00', 'Z')
    moment, before = datetime(2026, 11, rnd.randint(18, 27), 21, rnd.randint(0, 59), 7, tzinfo=timezone.utc), None
    for _ in range(9):
        source = rnd.choice(names[:4])
        reach = clocks[source]['uncertainty_seconds'] + (clocks[before]['uncertainty_seconds'] if before else 0)
        near = rnd.random() < (0.7 if kind == 'records close to each other' else 0.2)
        # Sometimes the record shows the same second as the one before it, from the same source or from a later name
        same = kind == 'records close to each other' and before and source >= before and rnd.random() < 0.5
        if before and not same:
            moment += timedelta(seconds=rnd.choice([1, reach]) if near else reach + rnd.choice([1, 2, 400, 9000]))
        word = 'first' if not before else 'open' if same or near and source != before else 'sure'
        label, detail = record(source, written(source, moment))
        lines.append(' '.join([moment.strftime('%Y-%m-%dT%H:%M:%SZ'), '+/-%d' % clocks[source]['uncertainty_seconds'], label, word, detail]))
        before = source
    lost = []
    if kind == 'records that cannot be placed':
        clocks['camera'] = {'fast_seconds': 5, 'uncertainty_seconds': 1, 'basis': ''}
        for source, time, reason in ((names[0], rnd.choice(['', 'unknown', '2026-11-18T25:10:00Z']), 'bad time'), (names[1], '2026-11-18T07:00:00', 'no offset'),
                                     (names[4], '2026-11-18T07:00:00+02:00', 'no measured clock'), ('camera', '2026-11-18T07:00:00Z', 'no measured clock'),
                                     ('camera', '2026-11-18T07:00:00', 'no offset'), (names[4], 'yesterday', 'bad time')):
            lost.append('NOT PLACED %s %s' % (record(source, time)[0], reason))
    rnd.shuffle(records)
    with open(os.path.join(folder, 'records.jsonl'), 'w') as f:
        f.writelines(json.dumps(r) + '\n' for r in records)
    with open(os.path.join(folder, 'clocks.json'), 'w') as f:
        json.dump(clocks, f)
    return 1 if lost else 0, '\n'.join(lines + sorted(lost))

def main():
    if not os.path.isfile(PROGRAM):
        sys.exit('FAIL  there is no place.py in this folder yet')
    if not os.path.getsize(PROGRAM):
        sys.exit('FAIL  place.py is empty')
    if not all(os.path.isfile(os.path.join('case', n)) for n in ('records.jsonl', 'clocks.json')):
        sys.exit('FAIL  the folder case is not complete: run the block that writes it again')
    tmp = tempfile.mkdtemp()
    try:
        missing = damaged = None
        for name in ('clocks.json', 'records.jsonl'):
            folder = os.path.join(tmp, name)
            shutil.copytree('case', folder)
            with open(os.path.join(folder, name), 'a') as f:
                f.write('{"source": "proxy", "ref":\n')
            damaged = damaged or problem([folder], 2, '')
            os.remove(os.path.join(folder, name))
            missing = missing or problem([folder], 2, '')
        results = [('not exactly one argument: status 2', problem([], 2, '') or problem(['case', 'case'], 2, '')),
                   ('a case with one file missing: status 2', missing),
                   ('a case with a damaged file: status 2', damaged),
                   ('the case on the page', problem(['case'], 1, CASE))]
        rnd = random.Random(1707)
        for kind in ('clocks that were right', 'clocks that ran fast or slow', 'records close to each other', 'records that cannot be placed'):
            wrong = None
            for n in range(6):
                folder = os.path.join(tmp, '%s %d' % (kind, n))
                os.mkdir(folder)
                status, want = further(rnd, kind, folder)
                wrong = wrong or problem([folder], status, want)
            results.append(('6 further cases, %s' % kind, wrong))
    finally:
        shutil.rmtree(tmp)
    for name, w in results:
        print('FAIL  %s: %s' % (name, w) if w else 'PASS  %s' % name)
    good = sum(not w for _, w in results)
    print('%d of %d passed' % (good, len(results)))
    sys.exit(0 if good == len(results) else 1)

main()
PY
```

Run the checker once before you have written a line, then write `place.py` and run it until everything passes:

**Linux**

```bash
# Go to this part's folder
cd ~/m17own
# Test your program
python3 check-place.py
```

Expected: the first run prints `FAIL  there is no place.py in this folder yet`. When your program is right, the last line is `8 of 8 passed`. Note which line held out longest, because that is what to practice.

If it differs: each `FAIL` names the first part that's wrong, and your own run on the folder `case` shows you the line. A wrong time only in "clocks that ran fast or slow" means the correction goes in the wrong direction, which two minutes on paper settle: a clock that runs fast shows a later time than the true one. A wrong word about the order often means you compared with the next line, or before the records were corrected and sorted. If a case with a damaged file prints part of a timeline, read both files completely before you print anything. If the timeline is right but the exit status isn't, check what your program does after its last line.

## Summary

- Combine sources while retaining original times, source references and provenance limits.
- Convert timezone representation separately from a justified clock correction.
- State each clock's uncertainty and report overlapping intervals as order unresolved.
- Use event-time identifiers and independent records to test a proposed relationship.
- Keep observations and inferences labeled, with reasons for confidence.
- Record inputs, tool bytes, arguments, environment and outputs in the analysis log.
- Repeat the computation and review its assumptions separately.
- Leave unsupported transfer claims unresolved and request specific missing evidence. Name the accounts and computers in scope that have no row, and say whether nothing was found or no result exists.

### Key terms

- **Super timeline:** A time-ordered view combining several evidence types while retaining each event's origin.
- **Analysis log:** A record of the inputs, tools, commands, transformations, outputs and decisions used in an examination.
- **Reproducible analysis:** Analysis another examiner can repeat from specified inputs, procedures and environment to obtain the stated result.

## Check your answers

1. **One changes how the time is written; the other corrects the estimated time.** Keep the original timestamp, the timezone, the correction amount and its basis. Don't assume a clock was accurate just because no correction was supplied.
2. **Reproduction tests the computation, not the missing evidence.** The same input and assumptions gave the same output. No supplied record identifies an archive transfer or a destination receipt.
3. **Establish meaningful shared context.** Check the protocol, endpoint pairs, address assignment at event time, and process or account mapping as appropriate. Assess source independence and timing uncertainty before you treat adjacency as corroboration.

**Try it answers.**

1. The real run printed `timeline.jsonl 2026-11-03T08:43:51.000Z` and `uncorrected.jsonl 2026-11-03T08:45:51.000Z`. **The second run left out the injected two-minute correction.** It didn't discover a later event. The merger checks `records.jsonl` against its baseline but not `clocks.json`, so the dropped correction shows only in the clocks digest in `uncorrected-log.json` and the `clock_basis` field in `uncorrected.jsonl`.
2. The real run printed `STOP: input hash differs from baseline` and then `changed input rejected`. **The changed copy failed the integrity check.** Keep the original evidence and the failed experiment; don't replace the baseline to hide the change.
3. The real run printed `Experiment only: new baseline for deliberately reordered derived input`, `same timeline from reordered records` and `analysis logs differ: different input bytes and arguments`. **The full sort key keeps the result the same, while the run record keeps the different provenance.** Every row sorts by UTC, then source, then ref, and no two rows share a source and ref, so input order can't affect the output. Stability alone wouldn't do it: a stable sort keeps tied rows in their input order, so reversing the input would reverse them. The experimental baseline applies only to the derived copy, not to the original evidence.
4. The block prints `kept rows: 13 | lab rows kept: 0`, then F1, I1, F2 and F3 in that order. **A defensible note keeps what the records show apart from what you conclude.** For example: Observation: the supplied files02 findings record `stage-0311.tar` created at 11:46:05Z and deleted at 11:53:02Z on November 3 (files02:F1, files02:F3), and `cleanup.sh` with an mtime earlier than its birth time (files02:F2). Inference, medium confidence: `cleanup.sh`'s timestamps may have been changed (analyst:I1, from the 17.3 metadata comparison). Unresolved: no supplied record shows the archive leaving files02 or arriving anywhere; the November 6 training capture is excluded and isn't transfer evidence. Request next: files02's address mapping, sensor coverage, and flow, transfer or destination records for about 11:46 to 11:53Z on November 3.
5. **Only one pair is unresolved whatever you assume: P1 and B1.** The measurement printed an offset of 119.6 s against the 120 s that `clocks.json` applies, a 0.4 s difference inside the stated 1.0 s, so the correction stands and `clocks.json` stays as it is. Assuming 60 seconds for the unmeasured clocks leaves three pairs unresolved (P1 and B1, B1 and P2, A2 and F1); assuming 10 leaves one. P1 and B1 are 0.208 s apart and the proxy's own measured uncertainty is 1 s, so that pair would overlap even if the browser's clock were perfect. A2 and F1 are 115 s apart, so their order holds only if the two clocks' errors add up to less than 115 s, and nobody measured either. A real run printed:

    ```text
    measured offset: P0 minus R0 = 119.6 s
    clocks.json applies 120 s; difference 0.4 s; stated uncertainty 1.0 s: consistent
    {
      "proxy-retimed": {
        "basis": "one shared event (reference:R0, proxy-retimed:P0); the proxy logs whole seconds",
        "measured_at": "2026-11-04T15:02:10.400Z",
        "measured_by": "jlee",
        "measured_offset_seconds": 119.6,
        "reference": "reference clock read by the examiner; its own error was not measured",
        "uncertainty_seconds": 1.0
      }
    }
    sources with no measurement: assumed +/- 60 s
    P1 (+/- 1 s measured) | B1 (+/- 60 s assumed) | gap 0.208 s | order unresolved
    B1 (+/- 60 s assumed) | P2 (+/- 1 s measured) | gap 27.792 s | order unresolved
    P2 (+/- 1 s measured) | A1 (+/- 60 s assumed) | gap 2083.000 s | P2 before A1
    A1 (+/- 60 s assumed) | W1 (+/- 60 s assumed) | gap 8391.000 s | A1 before W1
    W2 (+/- 60 s assumed) | A2 (+/- 60 s assumed) | gap 247.000 s | W2 before A2
    A2 (+/- 60 s assumed) | F1 (+/- 60 s assumed) | gap 115.000 s | order unresolved
    F3 (+/- 60 s assumed) | M1 (+/- 60 s assumed) | gap 91022.000 s | F3 before M1
    M1 (+/- 60 s assumed) | N1 (+/- 60 s assumed) | gap 637.000 s | M1 before N1
    sources with no measurement: assumed +/- 10 s
    P1 (+/- 1 s measured) | B1 (+/- 10 s assumed) | gap 0.208 s | order unresolved
    B1 (+/- 10 s assumed) | P2 (+/- 1 s measured) | gap 27.792 s | B1 before P2
    P2 (+/- 1 s measured) | A1 (+/- 10 s assumed) | gap 2083.000 s | P2 before A1
    A1 (+/- 10 s assumed) | W1 (+/- 10 s assumed) | gap 8391.000 s | A1 before W1
    W2 (+/- 10 s assumed) | A2 (+/- 10 s assumed) | gap 247.000 s | W2 before A2
    A2 (+/- 10 s assumed) | F1 (+/- 10 s assumed) | gap 115.000 s | A2 before F1
    F3 (+/- 10 s assumed) | M1 (+/- 10 s assumed) | gap 91022.000 s | F3 before M1
    M1 (+/- 10 s assumed) | N1 (+/- 10 s assumed) | gap 637.000 s | M1 before N1
    ```

    A defensible rewrite: "The proxy GET (proxy-retimed:P1) and the browser visit (browser:B1) are stamped 0.208 s apart; the proxy logs whole seconds and its measured uncertainty is 1 s, so their order is unresolved. The lims-samples export (portal:A2) is stamped 115 s before the creation of stage-0311.tar (files02:F1); neither clock was measured, so the export came first only if the two clocks' errors total less than 115 s. Request next: time-sync and time-change records for ws21, the proxy, the portal and files02 for November 3 and 4, and an offset measurement for each." The note doesn't say the events were simultaneous, and it doesn't treat 10 or 60 seconds as a finding. The 1 s figure rests on one shared event measured a day after the incident rows, so it fails if the proxy's clock was stepped or drifted in between.

6. This program passes all eight lines. **It decides first whether a record can be placed, and only then corrects, sorts and compares.**

**Linux**

```python
"""place.py FOLDER: one corrected UTC timeline, and the records that have no place in it."""
import json, os, sys
from datetime import datetime, timedelta, timezone

def why_not(record, clocks):
    """The reason a record can't be placed, or None."""
    try:
        moment = datetime.fromisoformat(record['time'])
    except ValueError:
        return 'bad time'
    if moment.utcoffset() is None:
        return 'no offset'
    if not clocks.get(record['source'], {}).get('basis'):
        return 'no measured clock'

if len(sys.argv) != 2:
    print('usage: place.py FOLDER', file=sys.stderr)
    sys.exit(2)
try:
    with open(os.path.join(sys.argv[1], 'clocks.json')) as f:
        clocks = json.load(f)
    with open(os.path.join(sys.argv[1], 'records.jsonl')) as f:
        records = [json.loads(line) for line in f]
except (OSError, ValueError) as err:
    print('cannot read the case: %s' % err, file=sys.stderr)
    sys.exit(2)

placed, lost = [], []
for r in records:
    label, reason = '%s:%s' % (r['source'], r['ref']), why_not(r, clocks)
    if reason:
        lost.append('NOT PLACED %s %s' % (label, reason))
        continue
    clock = clocks[r['source']]
    true = datetime.fromisoformat(r['time']).astimezone(timezone.utc) - timedelta(seconds=clock['fast_seconds'])
    placed.append((true, label, r['source'], clock['uncertainty_seconds'], r['detail']))

before = None
for row in sorted(placed):
    true, label, source, plus_minus, detail = row
    word = 'sure' if before else 'first'
    gap = (true - before[0]).total_seconds() if before else None
    if before and (gap == 0 or source != before[2] and gap <= plus_minus + before[3]):
        word = 'open'
    print('%s +/-%d %s %s %s' % (true.strftime('%Y-%m-%dT%H:%M:%SZ'), plus_minus, label, word, detail))
    before = row
for line in sorted(lost):
    print(line)
sys.exit(1 if lost else 0)
```

The sort comes after the correction, and each word compares a record with the placed record above it, so a corrected time can't keep its old neighbor. Two records of the same second are `open` even when they share a clock: they're printed in the order of their references, which says nothing about which came first. `why_not` gives no time to a record without a basis for one, and the record still appears in the output, so a reader sees the gap. Another good solution adds the reason to each record and prints both groups from one list. The common wrong one gives a source without a measurement a correction of 0 and an uncertainty of 0: the camera and the VPN then look more exact than the clocks somebody measured. `merge.py` also uses 0, but it writes the missing basis into the row; a timeline that drops that note claims too much. Even here, `+/-5` is only as good as the measurement behind it, and it holds for the day on which the clock was read. The word compares only neighbors, so a record with a large uncertainty can still overlap one further away.

## Sources and further reading

Sources and facts checked as of November 6, 2026.

- U.S. Department of Justice, Office of the Inspector General, [A Review of the FBI's Handling of the Brandon Mayfield Case](https://oig.justice.gov/sites/default/files/legacy/special/s0601/Chapter1.pdf) (March 2006): the timeline of the misidentification and its causes, including circular reasoning. [Chapter 7](https://oig.justice.gov/sites/default/files/legacy/special/s0601/Chapter7.pdf): the recommendation to document features in the latent print before the comparison.
- NIST, [Guide to Integrating Forensic Techniques into Incident Response](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-86.pdf) (August 2006): examination, analysis, reporting and evidence-source context.
- Plaso Project, [Using log2timeline.py](https://plaso.readthedocs.io/en/latest/sources/user/Using-log2timeline.html) (documentation accessed November 5, 2026): extraction into Plaso storage and parser selection.
- Plaso Project, [Using psort.py](https://plaso.readthedocs.io/en/latest/sources/user/Using-psort.html) (documentation accessed November 5, 2026): export, UTC defaults and duplicate handling. Not run in this lesson.
- IETF, [RFC 3227: Guidelines for Evidence Collection and Archiving](https://www.rfc-editor.org/rfc/rfc3227) (February 2002, accessed November 14, 2026): noting the system clock's difference from UTC, recording clock drift, and stating UTC or local time for each timestamp.
- chrony Project, [chrony.conf(5), version 4.5](https://chrony-project.org/doc/4.5/chrony.conf.html) (accessed November 14, 2026): chronyd normally corrects an offset gradually by slowing or speeding the clock; `makestep` steps the clock when the adjustment is larger than a threshold.
- Microsoft Learn, [Windows Time service tools and settings](https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-service-tools-and-settings) (dated September 18, 2025, accessed November 14, 2026): the clock is adjusted gradually when the offset is at most `MaxAllowedPhaseOffset` and set immediately when it is larger.
- NIST, [SP 800-61 Rev. 3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (April 2025, accessed November 14, 2026): RS.AN-06 and RS.AN-07 on recording investigation actions and preserving the integrity and provenance of records and incident data.
- Python Software Foundation, [Sorting Techniques](https://docs.python.org/3/howto/sorting.html) (documentation accessed November 13, 2026): sort keys and sort stability.
- GNU diffutils manual, [Invoking cmp](https://www.gnu.org/software/diffutils/manual/html_node/Invoking-cmp.html) (accessed November 13, 2026): byte comparison and exit status.
- Python Software Foundation, [datetime](https://docs.python.org/3/library/datetime.html) and [hashlib](https://docs.python.org/3/library/hashlib.html) (documentation accessed November 5, 2026; datetime rechecked November 14, 2026): aware timestamps, timezone conversion, `astimezone()` on a time with no offset, the `fold` attribute and digest calculation.

---

Previous: [Network forensics](17-06_network-forensics.md) (Lesson 17.6)

[Module 17 overview](00_Module_overview.md)

Next: [Security in captures](17-08_capture-security.md) (Lesson 17.8)

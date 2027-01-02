# Mission 17: Acquire and analyze disk, memory and network evidence you can defend

Module 17: Digital forensics

## Briefing

The incident commander wants a defensible account of a deleted archive, a suspicious file timestamp, a process observation and an outbound connection. Your job is to preserve the supplied evidence, make a verified working copy, recover what the disk still contains, and explain which claims the combined records support. A correct answer can be "not established."

This is a new, seed-generated training case. Its dates and addresses resemble the Northstar incident, but its evidence is separate from the lessons from [Handling evidence you can defend](17-01_evidence-handling.md) (Lesson 17.1) to [Correlating evidence](17-07_evidence-correlation.md) (Lesson 17.7), so don't merge its times into that storyline. Every record is made up. The disk is a real ext4 image with planted artifacts. The memory file is a labeled JSON teaching model inside a binary file, not a RAM capture, and the network evidence is a synthetic flow record, not a packet capture. Some seeds also supply a synthetic destination receipt.

Acquisition here means a documented, hashed copy of supplied files. It doesn't practice drive imaging, write blockers, live memory capture or the custody chain before the files reached you.

## Before you start

- Review [Handling evidence you can defend](17-01_evidence-handling.md) (Lesson 17.1) and [Acquiring disks and memory](17-02_acquisition.md) (Lesson 17.2) for provenance, preservation and working copies.
- Use the methods in [Filesystem artifacts and timelines](17-03_filesystem-artifacts.md) (Lesson 17.3), [Memory forensics](17-05_memory-forensics.md) (Lesson 17.5), [Network forensics](17-06_network-forensics.md) (Lesson 17.6), and [Correlating evidence](17-07_evidence-correlation.md) (Lesson 17.7).
- Allow 60 to 90 minutes. Work in WSL2 Ubuntu 24.04 or a Linux VM with Python 3.10 or later, `mkfs.ext4` and `debugfs` from e2fsprogs. The commands work on image files as an ordinary user; no host device or mounted volume is used.
- Nothing here needs `sudo` or the network, and nothing outside your lab folder changes, so no snapshot is needed.
- Tested on WSL2 Ubuntu 24.04 (Python 3.12.3, e2fsprogs 1.47.0), where the course's reference examiner passed seeds 1 to 12, 42 and 124. The example output below was captured there on November 8, 2026. ext4 defaults differ across distributions and e2fsprogs versions, so newly generated disk hashes and physical block numbers may differ: the seed-8 archive started at block 1291 on Ubuntu 24.04 but at block 1323 on an earlier Kali run with e2fsprogs 1.47.4. Verify against your generated manifest, not a digest copied from the example. `TZ=UTC` is explicit when displaying inode times because a machine's default time zone changes the textual display.

The complete setup and checker script is printed here, byte-identical to the tested file. Make the folder with `mkdir -p ~/m17lab/mission`, save the script there as `mission17.py`, and read the `make` part before you run it, so you know what it writes. Leave the checking part until you've written your own answers: it's a practice grader, not an anti-cheating system, and reading its answer logic first defeats the exercise.

```python
#!/usr/bin/env python3
"""Northstar Mission 17. Made-up evidence; no real memory or host acquisition.
Requires Python stdlib, mkfs.ext4 and debugfs. Never pass a device as --out.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import random
import re
import subprocess
import tarfile
import tempfile
from datetime import datetime, timedelta, timezone

UUID = '4e6f7274-6873-7461-7200-000000000117'

def sha(data):
    return hashlib.sha256(data).hexdigest()

def utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

def epoch(text):
    return int(datetime.fromisoformat(text.replace('Z', '+00:00')).timestamp())

def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')

def debug(image, command, write=False, now=None):
    args = ['debugfs'] + (['-w'] if write else []) + ['-R', command, str(image)]
    env = dict(os.environ, TZ='UTC')
    if now is not None:
        env['E2FSPROGS_FAKE_TIME'] = str(now)
    result = subprocess.run(args, env=env, capture_output=True, text=True, check=True)
    # debugfs sometimes exits zero on command errors; callers also validate results.
    if any(x in result.stderr for x in ('not found', 'Filesystem not open', 'Usage:', 'Command not found')):
        raise ValueError('debugfs rejected command')
    return result.stdout

def set_time(image, target, field, value, now):
    debug(image, 'sif %s %s @%d' % (target, field, value), True, now)
    if field != 'dtime':
        debug(image, 'sif %s %s_extra 0' % (target, field), True, now)

def stat_time(image, target, field):
    text = debug(image, 'stat ' + target)
    match = re.search(r'^\s*' + field + r': 0x([0-9a-f]+)(?::([0-9a-f]+))?', text, re.M)
    if not match:
        raise ValueError('missing inode timestamp')
    sec = int(match[1], 16)
    if match[2]:
        sec += (int(match[2], 16) & 3) << 32
    return sec

def carve(image):
    data = image.read_bytes()
    found = []
    for match in re.finditer(b'ustar\x00', data):
        start = match.start() - 257
        if start < 0 or start % 4096:
            continue
        candidate = data[start:start + 10240]
        try:
            with tarfile.open(fileobj=io.BytesIO(candidate)) as archive:
                member = archive.getmember('export.csv')
                if archive.extractfile(member).read().startswith(b'SYNTHETIC MISSION 17'):
                    found.append((start, candidate))
        except (tarfile.TarError, KeyError):
            continue
    if len(found) != 1:
        raise ValueError('expected one recoverable teaching archive')
    return found[0]

def make(seed, out):
    out = out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    rng = random.Random(seed)
    base = epoch('2026-11-03T11:40:00Z') + rng.randrange(0, 120)
    offset = rng.choice([60, 90, 120])
    # A second generator picks the claim branches, so rng's sequence (and seed 8) is unchanged.
    branch = random.Random(seed * 7919 + 31)
    early_flow = branch.random() < 0.35
    full_custody = branch.random() < 0.3
    payload = ('SYNTHETIC MISSION 17 export, not research data\n' +
               ''.join('%04d,%06d\n' % (i, rng.randrange(100000, 999999)) for i in range(700))).encode()
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        info = tarfile.TarInfo('export.csv')
        info.size, info.mtime, info.mode = len(payload), base, 0o644
        archive.addfile(info, io.BytesIO(payload))
    archive_bytes = stream.getvalue()
    image = out / 'disk.img'
    with image.open('xb') as f:
        f.truncate(16 * 1024 * 1024)
    env = dict(os.environ, E2FSPROGS_FAKE_TIME=str(base), TZ='UTC')
    subprocess.run(['mkfs.ext4', '-q', '-F', '-b', '4096', '-U', UUID,
                    '-E', 'root_owner=0:0,hash_seed=' + UUID, str(image)], env=env, check=True)
    with tempfile.TemporaryDirectory(prefix='build-', dir=out) as folder:
        folder = Path(folder)
        (folder / 'archive.tar').write_bytes(archive_bytes)
        (folder / 'note.txt').write_bytes(b'Synthetic maintenance note; metadata exercise only.\n')
        debug(image, 'write %s /stage.tar' % (folder / 'archive.tar'), True, base)
        debug(image, 'write %s /note.txt' % (folder / 'note.txt'), True, base)
    ino = re.search(r'Inode: (\d+)', debug(image, 'stat /stage.tar'))[1]
    blocks = [int(x) for x in debug(image, 'blocks /stage.tar').split()]
    if blocks != list(range(blocks[0], blocks[0] + len(blocks))):
        raise ValueError('teaching archive allocation was not contiguous')
    debug(image, 'rm /stage.tar', True, base + 600)
    for field, value in [('mtime', base + 300), ('atime', base + 300),
                         ('ctime', base + 600), ('crtime', base + 300), ('dtime', base + 600)]:
        set_time(image, '<' + ino + '>', field, value, base + 600)
    # Explicit teaching emulation of truncation after unlink, like the 17.3 builder.
    for field in ('size', 'blocks', 'block[3]', 'block[4]', 'block[5]'):
        debug(image, 'sif <%s> %s 0' % (ino, field), True, base + 600)
    debug(image, 'sif <%s> block[0] 0xf30a' % ino, True, base + 600)
    for path in ('/', '/lost+found', '/note.txt'):
        for field in ('mtime', 'atime', 'ctime', 'crtime'):
            value = epoch('2024-01-01T00:00:00Z') if path == '/note.txt' and field == 'mtime' else base + 300
            set_time(image, path, field, value, base + 600)
        for field in ('uid', 'gid'):
            debug(image, 'sif %s %s 0' % (path, field), True, base + 600)
    recovered_offset, recovered = carve(image)
    if recovered != archive_bytes:
        raise ValueError('generated archive did not survive deletion')
    if 'not in use' not in debug(image, 'testb %d' % (recovered_offset // 4096)):
        raise ValueError('carved block is allocated')
    process = dict(ref='M1', model=True, observed_utc=utc(base + 360), pid=5208 + seed,
                   image='transfer-agent', human_operator=None)
    (out / 'memory.bin').write_bytes(b'NORTHSTAR MEMORY MODEL, NOT A RAM IMAGE\x00' +
                                    b'\nMODEL_PROCESS ' + json.dumps(process, sort_keys=True).encode() + b'\n')
    flow = dict(ref='N1', observed_time=utc(base + (330 if early_flow else 420) + offset), source='10.20.40.22',
                destination='203.0.113.77', orig_bytes=len(archive_bytes),
                receipt_archive_sha256=sha(archive_bytes) if seed % 2 else None,
                receipt_note='Synthetic destination receipt' if seed % 2 else 'Encrypted flow only; no receipt supplied')
    (out / 'flows.jsonl').write_text(json.dumps(flow, sort_keys=True) + '\n')
    missing = rng.choice(['C1', 'C2'])
    custody = [dict(ref='C1', time=utc(base + 900), sender='jdoe', received_by='evidence-locker'),
               dict(ref='C2', time=utc(base + 1200), sender='evidence-locker', received_by='jlee')]
    if not full_custody:
        next(r for r in custody if r['ref'] == missing)['received_by'] = None
    write_json(out / 'custody.json', custody)
    write_json(out / 'acquisition.json', dict(training=True, deleted_inode=int(ino),
               flow_clock_error_seconds=offset, clock_basis='Injected known offset in this teaching case',
               limitation='All evidence is generated. Memory is a model, not Windows or Volatility data.'))
    names = ['disk.img', 'memory.bin', 'flows.jsonl', 'custody.json', 'acquisition.json']
    write_json(out / 'manifest.json', {n: sha((out / n).read_bytes()) for n in names})
    print('Generated synthetic evidence; seed %d; 5 baseline hashes' % seed)

def check(state, answer):
    if not (state / 'manifest.json').is_file():
        print('FAIL: %s has no manifest.json; run make first or check the folder name' % state)
        return 1
    try:
        return grade(state, answer)
    except json.JSONDecodeError as error:
        print('FAIL: a JSON file could not be parsed (%s); check answer.json against the schema' % error)
        return 1
    except (AttributeError, TypeError) as error:
        print('FAIL: answer.json does not follow the schema in What to hand in (%s)' % error)
        return 1

def grade(state, answer):
    manifest = json.loads((state / 'manifest.json').read_text())
    actual = {n: sha((state / n).read_bytes()) for n in manifest}
    if actual != manifest:
        print('FAIL: evidence hash mismatch; stop before analysis')
        return 1
    a = json.loads(answer.read_text())
    meta = json.loads((state / 'acquisition.json').read_text())
    custody = json.loads((state / 'custody.json').read_text())
    flow = json.loads((state / 'flows.jsonl').read_text())
    memory = (state / 'memory.bin').read_bytes()
    process = json.loads(memory.split(b'MODEL_PROCESS ', 1)[1].splitlines()[0])
    disk = state / 'disk.img'
    position, recovered = carve(disk)
    missing = sorted(r['ref'] for r in custody if not r['received_by'])
    expected_times = {'D-created': utc(stat_time(disk, '/note.txt', 'crtime')),
                      'D-deleted': utc(stat_time(disk, '<%d>' % meta['deleted_inode'], 'dtime')),
                      'M1': process['observed_utc'],
                      'N1': utc(epoch(flow['observed_time']) - meta['flow_clock_error_seconds'])}
    expected_claims = {'Q1': ('supported', {'D:carve'}),
                       'Q2': ('supported' if expected_times['N1'] < expected_times['M1'] else 'contradicted', {'M1', 'N1'}),
                       'Q3': ('supported' if flow['receipt_archive_sha256'] == sha(recovered) else 'unsupported', {'D:carve', 'N1'}),
                       'Q4': ('unsupported', {'M1'}),
                       'Q5': ('contradicted' if missing else 'supported', set(missing) or {r['ref'] for r in custody})}
    problems = []
    if a.get('hashes') != manifest:
        problems.append('baseline hashes incomplete or wrong')
    work = answer.parent / 'working.img'
    if not work.exists() or sha(work.read_bytes()) != manifest['disk.img']:
        problems.append('working.img missing or not identical')
    if a.get('custody_gaps') != missing:
        problems.append('custody gaps wrong; do not invent a recipient')
    if a.get('recovered_archive_sha256') != sha(recovered):
        problems.append('recovered archive hash wrong')
    if a.get('carved_block') != position // 4096:
        problems.append('carved block wrong')
    timeline = a.get('timeline', [])
    if {r.get('ref'): r.get('utc') for r in timeline} != expected_times or len(timeline) != 4:
        problems.append('timeline references/times wrong')
    elif timeline != sorted(timeline, key=lambda r: (r['utc'], r['ref'])):
        problems.append('timeline not sorted')
    if any(r.get('kind') != 'observation' or r.get('confidence') != 'high' for r in timeline):
        problems.append('timeline must label supplied-record observations and confidence')
    for key, (label, refs) in expected_claims.items():
        result = a.get('claims', {}).get(key, {})
        if result.get('label') != label or set(result.get('refs', [])) != refs:
            problems.append(key + ' label or evidence references wrong')
    for problem in problems:
        print('FAIL:', problem)
    if not problems:
        print('PASS: hashes, working copy, custody gaps, carving, UTC timeline and 5 claims')
        print('Manual review still required: reasoning, acquisition note and confidence limits')
    return int(bool(problems))

def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest='command', required=True)
    m = sub.add_parser('make')
    m.add_argument('--seed', type=int, required=True)
    m.add_argument('--out', type=Path, required=True)
    c = sub.add_parser('check')
    c.add_argument('state', type=Path)
    c.add_argument('answer', type=Path)
    a = p.parse_args()
    if a.command == 'make':
        make(a.seed, a.out)
        return 0
    return check(a.state, a.answer)

if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as error:
        raise SystemExit('STOP: ' + str(error))
```

Create a fresh case with seed 8 for the example. For another attempt, use a different seed and a new output directory. The generator refuses to overwrite an existing directory: if you rerun the block below, it stops with a line starting `STOP:` that says the file exists, so pick a new `--out` name. If `make` stops partway (for example a `STOP:` line naming a missing `mkfs.ext4` or `debugfs`), the half-built folder stays behind; remove it with `rm -r state` (it holds only generated data) before you retry.

**Linux**

```bash
# Make the Mission folder and move into it (-p: no error if it already exists)
mkdir -p ~/m17lab/mission && cd ~/m17lab/mission
# Generate your evidence (seed 8) into the folder state
python3 mission17.py make --seed 8 --out state
```

```text
Generated synthetic evidence; seed 8; 5 baseline hashes
```

The `state` directory contains five evidence files and `manifest.json`. Keep that directory unchanged. The manifest checks consistency with the generated case; it is not an independent signature or proof of a real-world acquisition.

## Your tasks

1. **Verify and acquire a working copy.** Check all five evidence hashes before examination. Copy `disk.img` to `submission/working.img` and verify its hash. Keep `recovered.tar` and all derived notes in `submission`, outside `state`. Record the examiner, actual UTC execution time, source and copy digests, method and limitations in `acquisition-note.txt`. Do not invent a collection event before you received the files. Expected: all five files match the manifest, and `working.img` has the same SHA-256 as `disk.img`. If any digest differs, stop: don't analyze that case, note the mismatch, and generate a fresh case in a new folder (the checker refuses to grade mismatched evidence).

2. **Review custody without filling gaps by guesswork.** Read `custody.json`. List every record whose `received_by` field is missing (some seeds have none) and request each absent acknowledgement. Recording your own copy operation does not retrospectively repair that gap. Preserve the supplied custody records exactly as received. Expected: a short list of record IDs, possibly empty. If a recipient seems obvious from context, still list the gap; the checker treats a filled-in guess as wrong.

3. **Examine the disk read-only.** Compare `/note.txt` modification and creation times with `debugfs` without `-w`. The 2024 mtime is planted; the later creation time prevents treating mtime as proof of when this file first existed. Work on `submission/working.img`, never mount the image, and never add `-w`; the checker re-hashes `working.img`, so any write shows up.

    Locate the deleted inode identified by `deleted_inode` in `acquisition.json` and read its deletion timestamp: in `debugfs`, `stat <N>` with the angle brackets means inode number N rather than a path. The generator zeroes that inode's size and extent entries, a teaching emulation of ext4 releasing a deleted file's blocks, so the inode no longer points to the archive and you must recover the `export.csv` TAR archive from unallocated bytes by carving.

    This case deliberately places a contiguous 10,240-byte USTAR archive at a 4,096-byte boundary. USTAR is the POSIX tar layout: each member starts with a 512-byte header whose bytes 257 to 262 hold `ustar` and a zero byte.

    The carve.py tool from [Filesystem artifacts and timelines](17-03_filesystem-artifacts.md) (Lesson 17.3) saves only the first member, which isn't what you need here: adapt its approach so it saves the whole archive. Find `ustar` followed by a zero byte, subtract 257 to get the header offset, keep only an offset that is a multiple of 4,096, and write the 10,240 bytes from that offset to `submission/recovered.tar`. The starting block is that offset divided by 4,096. Verify its header/member with Python's `tarfile`, hash the full recovered archive, and check allocation with `debugfs -R 'testb N 3'`, which tests block N and the two after it, since 10,240 bytes span three 4,096-byte blocks.

    Expected: one candidate, an archive with one member `export.csv` whose first line starts `SYNTHETIC MISSION 17`, and blocks reported not in use. If the archive won't open, check that you saved from the header start (not from the `ustar` bytes) and kept all 10,240 bytes; if you find no candidate, check you searched the whole image.

    Those controlled conditions do not promise recovery from a fragmented or overwritten real filesystem.

4. **Read the memory and network records with their limits.** Extract the JSON after `MODEL_PROCESS ` from `memory.bin`. It describes a model observation, not a real process list. Read N1 in `flows.jsonl`; this case treats its `observed_time` as the moment the flow began. The sensor clock error is `flow_clock_error_seconds` in `acquisition.json`: the sensor ran ahead by that many seconds, so the corrected time is `observed_time` minus that value. In a real case you'd measure the offset against a trusted time reference yourself rather than read it from a label, and record when you measured it, against what, and how far the clock drifts, because one measurement describes the clock near that moment, not across the whole incident. If your corrected N1 is later than the recorded time, you added instead of subtracting. If there is a destination receipt digest, compare it with the full recovered archive's digest. A byte count without that receipt does not identify the archive. Do not infer a human operator from the process name.

5. **Build a four-row UTC timeline and decide five claims.** Include `D-created` for `/note.txt` crtime, `D-deleted` for the deleted inode's dtime, `M1` for the model observation, and `N1` for the corrected flow time. Label these as observations with high confidence in what the supplied records say. Explain separately why that confidence does not authenticate a real incident. Sort by UTC and then reference. Classify the claims below as supported, contradicted or unsupported, with the required evidence references and a short explanation in your report. If the checker says `timeline references/times wrong`, compare each time with your `debugfs` lines and your N1 arithmetic; `timeline not sorted` means only the order is wrong.

| Claim | Wording to evaluate | Evidence references |
| --- | --- | --- |
| Q1 | The deleted archive's bytes are recoverable from this supplied image. | `D:carve`, your carving and allocation check |
| Q2 | N1 began before the modeled process observation M1. | `M1`, `N1` |
| Q3 | The supplied destination evidence establishes receipt of the same archive bytes. | `D:carve`, `N1`; inspect whether a receipt exists |
| Q4 | The memory model establishes which human operated the process. | `M1` |
| Q5 | Both supplied custody transfers contain a recipient acknowledgement. | The missing record ID or IDs from `custody.json`; if none is missing, `C1` and `C2` |

The answers change with the seed: some seeds put the corrected N1 before M1, odd seeds supply a receipt, and some seeds have no custody gap. Q1 and Q4 have the same label on every seed by design (the archive is always recoverable and the model never names an operator), so your explanation is what earns them. The checker wants exactly the references in the table for your seed, no more and no fewer: listing every reference on every claim fails.

A missing receipt means Q3 is unsupported, not disproved. A digest-bearing receipt supports a match within the synthetic scenario; its provenance would need scrutiny in a real case. Distinguish the claim about matching archive bytes from the stronger claim that a particular person deliberately exfiltrated them.

Q2 compares times from two different clocks, and the margins are small. Whenever the corrected N1 comes first, it leads M1 by only 30 seconds; otherwise it trails by 60. The checker treats the supplied offset as exact, and nothing supplies an offset for the disk's clock or the memory model's, which isn't proof that those clocks were right. In your report, say what the Q2 label assumes. In a real case, if the uncertainty in either clock is wider than the gap, the order is unresolved. Note also what M1 is: the time the model observed the process, not the time the process started. A contradicted Q2 means the flow began after that observation. It doesn't show that the process started first.

This initial verification and read-only metadata view ran on the same seed-8 case used below:

**Linux**

```bash
# Work in the Mission folder
cd ~/m17lab/mission
# Run the Python below: re-hash each evidence file and compare it with the baseline in state/manifest.json
python3 - <<'PY'
import hashlib, json
from pathlib import Path
baseline = json.loads(Path('state/manifest.json').read_text())
for name, expected in baseline.items():
    good = hashlib.sha256((Path('state') / name).read_bytes()).hexdigest() == expected
    print(name + ':', 'OK' if good else 'MISMATCH')
    assert good
PY
# Read note.txt's inode from the disk image in UTC and keep its modified and created times
TZ=UTC debugfs -R 'stat /note.txt' state/disk.img 2>/dev/null | grep -E 'mtime:|crtime:'
```

```text
acquisition.json: OK
custody.json: OK
disk.img: OK
flows.jsonl: OK
memory.bin: OK
 mtime: 0x65920080:00000000 -- Mon Jan  1 00:00:00 2024
crtime: 0x6ae9c959:00000000 -- Tue Nov  3 11:45:29 2026
```

Read each time line like this. The hex number after `0x` is the time in seconds since 1970-01-01 UTC (Unix time), written in hexadecimal: 0x65920080 is 1704067200, midnight UTC on January 1, 2024. The number after the colon is the inode's extra field, which holds nanoseconds and two bits that extend the seconds range; it's zero here. The text after `--` is debugfs's own decoding, shown in UTC because of `TZ=UTC`. On a deleted inode the `dtime` line shows a second number in brackets: that's the ctime extra field printed beside it, not part of dtime. `2>/dev/null` discards the version banner debugfs prints on standard error, and `grep -E` keeps only the two lines. This view reads the original `state/disk.img` only to show the format, and `debugfs` opens it read-only; examine `submission/working.img` for your own work, as the task says.

The two metadata times are far apart. That is a reason to investigate the timestamp history, not a reliable identification of who changed it. The generator plants the mismatch explicitly so you can practice interpreting it.

## What to hand in

Submit a directory containing:

- `working.img`, unchanged from the verified supplied disk image.
- `recovered.tar`, the carved archive, with its SHA-256 digest and starting block.
- `acquisition-note.txt`, documenting your actual copy and any unresolved custody gap.
- `answer.json`, using the schema below.
- `report.md`, with the four-row timeline, five claim explanations, confidence reasons, tool versions, commands and limitations. Include the mtime/crtime comparison and your next evidence request. Do not present the memory sample or flow log as real acquisition output.

The answer structure is shown with descriptive placeholders rather than invented values:

```json
{
  "hashes": {"each original filename": "its verified SHA-256"},
  "custody_gaps": ["missing record ID"],
  "recovered_archive_sha256": "SHA-256 of recovered.tar",
  "carved_block": 0,
  "timeline": [
    {"ref": "D-created", "utc": "YYYY-MM-DDTHH:MM:SSZ", "kind": "observation", "confidence": "high"}
  ],
  "claims": {
    "Q1": {"label": "supported", "refs": ["D:carve"]}
  }
}
```

Replace the placeholders, include all five original filename/hash pairs, all four timeline rows and Q1 through Q5. `carved_block: 0` above is a schema placeholder, not the answer. The custody list must name the actual gaps in your seed, or be empty if your seed has none. A correct JSON label without a defensible explanation is not a complete submission.

**Portfolio record.** The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and your `answer.json` instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-17` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git.** Copy your hand-in files to a folder named `module-17` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Commit and push it, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) taught. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

After your independent attempt, run `python3 mission17.py check state submission/answer.json`. The checker verifies evidence integrity first, then your recorded hashes, the working copy, gap list, recovered digest, starting block, timeline, and each claim's label with its exact reference list. If `state` has no manifest, `answer.json` isn't valid JSON, or its shape doesn't match the schema (for example a list where an object belongs), the checker prints one `FAIL:` line saying so and exits with status 1; fix the file and run it again. It can't judge the quality of your reasoning or authenticate your acquisition note. Review those yourself, including whether your report confuses a model observation with real evidence.

This block shows what a wrongly shaped answer looks like. It writes a JSON list, not an object, into a separate `schema-test` folder, so your real submission is untouched and the block is safe to rerun:

**Linux**

```bash
# Work in the Mission folder
cd ~/m17lab/mission
# Make a folder for a test answer
mkdir -p schema-test
# Write a deliberately wrong answer file (an empty list)
printf '[]\n' > schema-test/answer.json
# Run the checker on it, then print its exit status
python3 mission17.py check state schema-test/answer.json; echo "exit $?"
```

```text
FAIL: answer.json does not follow the schema in What to hand in ('list' object has no attribute 'get')
exit 1
```

Expected: one `FAIL:` line about the schema and `exit 1`, with no Python traceback.

For comparison, here is the course's reference examiner on one fresh seed-8 case, used throughout the rest of this section. `reference-solve.py` is the course's own examiner script: it isn't printed in this Mission and isn't in your folder, so you can't run this block. The output below is the course's run, shown only so you can compare your results with it. It reads the generated files and uses read-only `debugfs`; it doesn't import the setup script or read a stored answer key.

```
cd ~/m17lab/mission
python3 reference-solve.py state submission
python3 mission17.py check state submission/answer.json
python3 - <<'PY'
import json
from pathlib import Path
a = json.loads(Path('submission/answer.json').read_text())
print('Custody gaps:', ', '.join(a['custody_gaps']))
print('Carved block:', a['carved_block'])
print('Recovered archive SHA256:', a['recovered_archive_sha256'])
for r in a['timeline']:
    print(r['utc'], r['ref'], r['kind'], r['confidence'])
for key, claim in a['claims'].items():
    print(key, claim['label'], ','.join(claim['refs']))
PY
```

```text
Reference examination completed; inspect answer.json and acquisition-note.txt
PASS: hashes, working copy, custody gaps, carving, UTC timeline and 5 claims
Manual review still required: reasoning, acquisition note and confidence limits
Custody gaps: C2
Carved block: 1291
Recovered archive SHA256: 1c6ee06220b307e219f8cdf3a5fa34b3db7bbc4520ae708d82e8e4e2f1d92e9b
2026-11-03T11:45:29Z D-created observation high
2026-11-03T11:46:29Z M1 observation high
2026-11-03T11:47:29Z N1 observation high
2026-11-03T11:50:29Z D-deleted observation high
Q1 supported D:carve
Q2 contradicted M1,N1
Q3 unsupported D:carve,N1
Q4 unsupported M1
Q5 contradicted C2
```

Seed 8 has a missing recipient in C2. The process observation precedes the corrected flow by one minute. The archive is recoverable, but the flow contains no receipt digest, so Q3 remains unsupported. The starting block is 1291 on WSL2 Ubuntu 24.04 (it was 1323 on Kali); use your actual result if your filesystem layout differs. The reference's actual execution timestamp lives in its acquisition note and is intentionally not replaced by a fixed fictional time.

The three shortcuts below were tried against that same case, and the checker exits nonzero on each. They illustrate different errors: overclaiming every conclusion, retaining a known sensor offset, and erasing an unresolved custody gap. On seed 8 the uncorrected time breaks only the timeline. On a seed where the corrected N1 comes first (seed 77 in a November 14, 2026 run: 30 seconds before M1 corrected, 60 seconds after it uncorrected), the same mistake also turns Q2 from supported into contradicted. That holds on every such seed: the smallest offset the generator uses, 60 seconds, is larger than the 30-second lead, so the uncorrected N1 always lands after M1.

**Linux**
```
# Go to the Mission folder
cd ~/m17lab/mission
# Write one wrong answer per shortcut and check each: all three must fail
python3 - <<'PY'
import json, subprocess
from pathlib import Path
original = json.loads(Path('submission/answer.json').read_text())
for shortcut in ('all-supported', 'uncorrected-time', 'invented-custody'):
    a = json.loads(json.dumps(original))
    if shortcut == 'all-supported':
        for c in a['claims'].values():
            c['label'] = 'supported'
    elif shortcut == 'uncorrected-time':
        next(r for r in a['timeline'] if r['ref'] == 'N1')['utc'] = json.loads(Path('state/flows.jsonl').read_text())['observed_time']
    else:
        a['custody_gaps'] = []
    path = Path('submission') / (shortcut + '.json')
    path.write_text(json.dumps(a))
    result = subprocess.run(['python3', 'mission17.py', 'check', 'state', str(path)], capture_output=True, text=True)
    print(shortcut + ':')
    print(result.stdout, end='')
    print('exit', result.returncode)
    assert result.returncode == 1
PY
```

```text
all-supported:
FAIL: Q2 label or evidence references wrong
FAIL: Q3 label or evidence references wrong
FAIL: Q4 label or evidence references wrong
FAIL: Q5 label or evidence references wrong
exit 1
uncorrected-time:
FAIL: timeline references/times wrong
exit 1
invented-custody:
FAIL: custody gaps wrong; do not invent a recipient
exit 1
```

The reference examiner passed seeds 1 through 12, 42 and 124 with this script on WSL2 Ubuntu 24.04 (November 8, 2026), and generating seed 8 twice there gave the same manifest. On November 14, 2026 the same script and reference examiner, rerun there (Python 3.12.3, e2fsprogs 1.47.0), passed seed 8 again with the times and block shown above, and fresh seeds 13, 77, 500, 100003 and 271828; each answer was the same with `TZ` set to UTC, America/Phoenix, Asia/Tokyo or Pacific/Chatham, or unset.

A second rerun that day passed seeds 8 and 77 again and fresh seeds 0, 18, 37, 2027, 31337, 65537 and 999983, with the same answers under America/New_York, Europe/London, Australia/Lord_Howe and a test zone whose daylight saving time ended at 11:46 UTC on the case's own date; generating seeds 1 to 300 gave a corrected N1 exactly 30 seconds before M1 or 60 seconds after it every time.

This is limited validation, not proof that all possible seeds, filesystem versions or corrupt inputs are handled. The parser assumes this exercise's known TAR layout and model record format. It is not a production forensic recovery tool.

Tool references checked November 5, 2026: the e2fsprogs [debugfs manual](https://man7.org/linux/man-pages/man8/debugfs.8.html) documents read-only default operation, inode inspection and block examination; the [mke2fs manual](https://man7.org/linux/man-pages/man8/mke2fs.8.html) documents filesystem-image creation and configurable defaults. The Linux kernel's [ext4 Index Nodes](https://www.kernel.org/doc/html/latest/filesystems/ext4/inodes.html) page explains the seconds-since-epoch fields and the extra field's nanosecond and epoch bits; GNU tar's [Basic Tar Format](https://www.gnu.org/software/tar/manual/html_node/Standard.html) gives the USTAR header and the `ustar` magic at offset 257; [NIST SP 800-86, Guide to Integrating Forensic Techniques into Incident Response](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-86.pdf) recommends examining only the copied evidence. IETF [RFC 3227](https://www.rfc-editor.org/rfc/rfc3227) (accessed November 14, 2026) asks collectors to note the difference between the system clock and UTC and to record the extent of the clock's drift. See the module lessons for provenance, correlation and interpretation sources.

## If your computer can't run a VM

The course includes [mission17-seed8.zip](../../Lab_Toolkit/Module17/mission17-seed8.zip), a generated seed-8 evidence package with a plainly labeled `read-only-extracts` directory. Reading online? Download the kit and use the path of your download below. In the course folder it's in `Lab_Toolkit`, `Module17`. It holds the seed-8 evidence files and the real examiner output from a WSL2 run of the commands above (the same output as shown here). It doesn't include a copy of the setup script: save the printed one. You can review hashes, custody, the memory and flow records, claims and the supplied inode/carving results without installing a VM. Any ordinary Python environment can inspect the JSON and hash files. Its `read-only-extracts/answer.json` is the course's answer for seed 8, so for this package it works as a key: write your own answer and report first, then compare. On other seeds Q2, Q3, Q5 and the custody gaps can differ, and the checker compares exact reference lists.

In WSL2 or Ubuntu, this block extracts the package into a folder of its own, `~/m17lab/mission-seed8`. Spaces in the path are fine. If it holds an apostrophe, copy the zip to `C:\Users\Public\Documents` first. In an Ubuntu VM, also on a Mac, copy the zip into the VM and use its full Linux path, such as `/home/you/Downloads/mission17-seed8.zip`. Without any Linux, extract the zip in File Explorer and open the text files there.

**Linux**

```bash
# Run the block in a subshell: its settings and cd end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Find mission17-seed8.zip in File Explorer, right-click it (in Windows 10, hold Shift while you right-click) and choose
# Copy as path. Paste it between the single quotes; the double quotes around it may stay. Example:
# KIT_WIN='"C:\Users\you\Downloads\mission17-seed8.zip"'
KIT_WIN='<full path of the zip>'
# Take the double quotes out of the path
KIT_WIN="${KIT_WIN//\"/}"
# Take away spaces and line ends before and after it
KIT_WIN="$(printf '%s' "$KIT_WIN" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
# Put the Linux path in KIT: wslpath turns a Windows path into one WSL can open; a path that starts with / stays as it is
case "$KIT_WIN" in /*) KIT="$KIT_WIN" ;; *) KIT="$(wslpath "$KIT_WIN")" ;; esac
# Make a folder for the package
mkdir -p ~/m17lab/mission-seed8
# Extract the package with Python's built-in zip tool
python3 -m zipfile -e "$KIT" ~/m17lab/mission-seed8
# List what arrived
cd ~/m17lab/mission-seed8 && ls . state read-only-extracts
)
```

```text
.:
README.txt
read-only-extracts
state

read-only-extracts:
acquisition-note.txt
actual-run.txt
answer.json
recovered.tar

state:
acquisition.json
custody.json
disk.img
flows.jsonl
manifest.json
memory.bin
```

If Python stops with `FileNotFoundError`, the path is wrong: copy it again and rerun the block. If `wslpath` says `Invalid argument`, the block got no full path: put yours between the single quotes and run it again.

This supplied-data route does not count as independently running ext4 inspection or carving, and the full checker still needs `debugfs`. Mark those tasks as reviewed from supplied output, not executed. Ask for an authorized Linux course environment when you are ready to perform them. Do not mount, repair or modify a real disk to substitute for this image exercise.

---

[Module 17 overview](00_Module_overview.md)

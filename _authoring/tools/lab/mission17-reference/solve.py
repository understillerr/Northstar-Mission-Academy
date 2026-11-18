#!/usr/bin/env python3
"""Reference examiner: reads evidence, never imports the generator or reads its seed."""
import hashlib, io, json, re, shutil, subprocess, sys, tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

state, out = map(Path, sys.argv[1:3])
out.mkdir(parents=True, exist_ok=False)
digest = lambda b: hashlib.sha256(b).hexdigest()
manifest = json.loads((state / 'manifest.json').read_text())
hashes = {n: digest((state / n).read_bytes()) for n in manifest}
assert hashes == manifest, 'evidence hash mismatch'
shutil.copyfile(state / 'disk.img', out / 'working.img')
disk = out / 'working.img'
data = disk.read_bytes()
archives = []
for magic in re.finditer(b'ustar\x00', data):
    pos = magic.start() - 257
    if pos < 0 or pos % 4096:
        continue
    candidate = data[pos:pos + 10240]
    try:
        with tarfile.open(fileobj=io.BytesIO(candidate)) as t:
            if t.extractfile('export.csv').read().startswith(b'SYNTHETIC MISSION 17'):
                archives.append((pos, candidate))
    except (tarfile.TarError, KeyError):
        pass
assert len(archives) == 1
pos, recovered = archives[0]
(out / 'recovered.tar').write_bytes(recovered)
def debug(command):
    return subprocess.run(['debugfs', '-R', command, str(disk)], capture_output=True, text=True, check=True).stdout
assert 'not in use' in debug('testb %d' % (pos // 4096))
meta = json.loads((state / 'acquisition.json').read_text())
def timefield(target, field):
    text = debug('stat ' + target)
    match = re.search(r'^\s*' + field + r': 0x([0-9a-f]+)(?::([0-9a-f]+))?', text, re.M)
    seconds = int(match[1], 16) + ((int(match[2], 16) & 3) << 32 if match[2] else 0)
    return datetime.fromtimestamp(seconds, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
process = json.loads((state / 'memory.bin').read_bytes().split(b'MODEL_PROCESS ', 1)[1].splitlines()[0])
flow = json.loads((state / 'flows.jsonl').read_text())
corrected = datetime.fromisoformat(flow['observed_time'].replace('Z', '+00:00')) - timedelta(seconds=meta['flow_clock_error_seconds'])
times = {'D-created': timefield('/note.txt', 'crtime'),
         'D-deleted': timefield('<%d>' % meta['deleted_inode'], 'dtime'),
         'M1': process['observed_utc'], 'N1': corrected.strftime('%Y-%m-%dT%H:%M:%SZ')}
custody = json.loads((state / 'custody.json').read_text())
gaps = sorted(r['ref'] for r in custody if not r['received_by'])
claims = {'Q1': {'label': 'supported', 'refs': ['D:carve']},
          'Q2': {'label': 'supported' if times['N1'] < times['M1'] else 'contradicted', 'refs': ['M1', 'N1']},
          'Q3': {'label': 'supported' if flow['receipt_archive_sha256'] == digest(recovered) else 'unsupported', 'refs': ['D:carve', 'N1']},
          'Q4': {'label': 'unsupported', 'refs': ['M1']},
          'Q5': {'label': 'contradicted' if gaps else 'supported', 'refs': gaps or sorted(r['ref'] for r in custody)}}
answer = dict(hashes=hashes, custody_gaps=gaps, recovered_archive_sha256=digest(recovered),
              carved_block=pos // 4096, claims=claims,
              timeline=sorted([dict(ref=k, utc=v, kind='observation', confidence='high') for k, v in times.items()], key=lambda r: (r['utc'], r['ref'])))
(out / 'answer.json').write_text(json.dumps(answer, indent=2, sort_keys=True) + '\n')
(out / 'acquisition-note.txt').write_text('Synthetic lab only. Created an identical working copy; no physical disk or RAM acquisition.\n'
    + 'Examiner: learner\nExecuted UTC: ' + datetime.now(timezone.utc).isoformat() + '\n'
    + 'Original disk SHA256: ' + hashes['disk.img'] + '\nWorking copy SHA256: ' + digest(disk.read_bytes()) + '\n'
    + 'Missing historical recipients remain unknown: ' + (', '.join(gaps) or 'none') + '\n'
    + 'High confidence concerns supplied records, not proof of real incident events.\n')
print('Reference examination completed; inspect answer.json and acquisition-note.txt')

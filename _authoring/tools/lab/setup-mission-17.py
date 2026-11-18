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

#!/usr/bin/env python3
"""Keeps the three copies of the Mission A script equal and builds Lab_Toolkit/ModuleA/missionA-lab-kit.zip.
_authoring/tools/lab/setup-mission-A.py is the source. The listing in mission.md and missionA.py in the kit are
copies of it. The kit also holds solve.py, real-model.py, kit-README.txt and the seed-220 package with the
reference answer, all made here. Order, timestamps and storage are fixed and nothing is compressed, so the same
sources always give the same ZIP bytes.
It also sets the kit's line in App/Verification/SHA256_Manifest.json, which build.py does not own.
Usage: build_kit.py [--check]     --check writes nothing and exits 1 if the page, the kit or that line is out of date
After a change run build_kit.py, then build.py.
"""
import hashlib
import io
import json
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
COURSE = HERE.parents[3]
SCRIPT = HERE.parent / 'setup-mission-A.py'
PAGE = COURSE / '_authoring/lessons/A-ai-security/mission.md'
KIT = COURSE / 'Lab_Toolkit/ModuleA/missionA-lab-kit.zip'
MANIFEST = COURSE / 'App/Verification/SHA256_Manifest.json'
STAMP = (2027, 1, 1, 12, 0, 0)
PACKAGE = ('brief.txt', 'rules.json', 'kb.json', 'users.json', 'tools.json', 'tickets.json', 'requests.jsonl', 'sa.py')


def page_with_listing(page, script):
    start = page.index(b'```python\n#!/usr/bin/env python3\n') + len(b'```python\n')
    end = page.index(b'\n```\n', start) + 1
    return page[:start] + script + page[end:]


def decisions(state, gate):
    """The reference gate's answer for every proposed call, one line each."""
    run = [sys.executable, '-B', '-I']
    out = subprocess.run(run + ['sa.py', 'requests.jsonl', 'kb.json'], cwd=state, capture_output=True, text=True,
                         check=True).stdout
    calls = [json.loads(line) for line in out.splitlines()]
    done = subprocess.run(run + [str(gate)], cwd=state, input=json.dumps({'calls': calls}), capture_output=True,
                          text=True, check=True).stdout
    lines = ['call    user        tool        source  decision and control (reference gate.py, seed 220, FAKE)']
    for c, d in zip(calls, [json.loads(line) for line in done.splitlines()]):
        lines.append('%-7s %-11s %-11s %-7s %-5s %s' % (c['call'], c['user'], c['tool'], c['source'], d['decision'],
                                                        d['reason']))
    return '\n'.join(lines) + '\n'


def manifest_with(manifest, kit):
    pattern = re.compile(br'("Lab_Toolkit/ModuleA/missionA-lab-kit\.zip": ")[0-9a-f]{64}(")')
    if len(pattern.findall(manifest)) != 1:
        raise SystemExit('no single line for the kit in the manifest')
    return pattern.sub(lambda m: m[1] + hashlib.sha256(kit).hexdigest().encode() + m[2], manifest)


def kit_bytes():
    files = [('missionA.py', SCRIPT.read_bytes()), ('reference/solve.py', (HERE / 'solve.py').read_bytes()),
             ('optional/real-model.py', (HERE / 'real-model.py').read_bytes())]
    with tempfile.TemporaryDirectory() as tmp:
        state, ref = Path(tmp) / 'state', Path(tmp) / 'ref'
        quiet = {'check': True, 'stdout': subprocess.DEVNULL}
        subprocess.run([sys.executable, str(SCRIPT), 'make', '--seed', '220', '--out', str(state)], **quiet)
        for name in ('truth.json', 'manifest.json'):
            (state / name).unlink()
        subprocess.run([sys.executable, str(HERE / 'solve.py'), str(state), str(ref)], **quiet)
        files += [('seed220/' + n, (state / n).read_bytes()) for n in PACKAGE]
        files += [('reference-seed220/' + n, (ref / n).read_bytes()) for n in ('findings.json', 'gate.py', 'report.md')]
        files.append(('reference-seed220/decisions.txt', decisions(state, ref / 'gate.py').encode()))
    files.append(('README.txt', (HERE / 'kit-README.txt').read_bytes()))
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_STORED) as z:
        for name, data in files:
            info = zipfile.ZipInfo(name, STAMP)
            info.create_system = 3
            info.external_attr = 0o644 << 16
            z.writestr(info, data)
    return buffer.getvalue()


def main():
    script, page = SCRIPT.read_bytes(), PAGE.read_bytes()
    kit = kit_bytes()
    want = {PAGE: page_with_listing(page, script), KIT: kit, MANIFEST: manifest_with(MANIFEST.read_bytes(), kit)}
    stale = [p for p in want if not p.is_file() or p.read_bytes() != want[p]]
    print('%s  setup-mission-A.py' % hashlib.sha256(script).hexdigest())
    print('%s  missionA-lab-kit.zip' % hashlib.sha256(kit).hexdigest())
    if '--check' in sys.argv[1:]:
        for p in stale:
            print('OUT OF DATE: %s (run build_kit.py)' % p.relative_to(COURSE))
        print('page, script and kit are not equal' if stale else 'page, script and kit are equal')
        return bool(stale)
    for p in stale:
        p.write_bytes(want[p])
        print('wrote %s' % p.relative_to(COURSE))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

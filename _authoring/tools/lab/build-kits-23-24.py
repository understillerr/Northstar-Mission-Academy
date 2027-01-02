#!/usr/bin/env python3
"""Rebuild the lab kits of Missions 23 and 24 from their sources in this folder: python3 build-kits-23-24.py

Every entry that is not named here is taken over from the kit as it is: same bytes, date, rights and place. The script, the
reference folder, README.txt and the sample's live.json are written new, with a fixed date, so that two runs give the same file.
App/Verification/SHA256_Manifest.json holds each kit's SHA-256; build.py does not write those two lines, so change them by hand."""
import hashlib
import io
import os
import subprocess
import sys
import tempfile
import zipfile

LAB = os.path.dirname(os.path.abspath(__file__))
COURSE = os.path.dirname(os.path.dirname(os.path.dirname(LAB)))
WHEN = (2026, 12, 31, 12, 0, 0)
LIVE = ('sample-seed%s/design/live.json says what already exists and holds the log lines for the closing block\n'
        '"After you close it"; reference/after.json holds its four answers for seed %s, and no other seed.\n')
KITS = {
    '23': ('probe.py', '5', 'Northstar Module 23: fictional static design review lab.\n'
           'Python standard library only, tested in Kali with Python 3.13.12. No network, no cloud account.\n'
           'Read Mission 23 before running. Create a fresh state directory with make.\n'
           'sample-seed5 omits the answer key truth.json and manifest.json, so it cannot be passed to check;\n'
           'it is for the no-VM route in the Mission.\n' + LIVE % ('5', '5') +
           'Run only trusted learner code. Python -I and the CPU limit are not an OS sandbox.\n'
           'The reference reviewer is for comparison after your own attempt.\n'),
    '24': ('review.py', '264', 'Northstar Module 24: fictional container deployment review lab.\n'
           'Python 3 standard library plus PyYAML, tested in Kali with Python 3.13.12 and PyYAML 6.0.3.\n'
           'No container runtime, no cluster, no registry, no network.\n'
           'Read Mission 24 before running. Create a fresh state directory with make.\n'
           'sample-seed264 omits the answer key truth.json and manifest.json, so it cannot be passed to check;\n'
           'it is for the no-VM route in the Mission. Layer tars are in sample-seed264/design/image/blobs/sha256.\n'
           + LIVE % ('264', '264') +
           'Run only trusted learner code. Python -I and the CPU limit are not an OS sandbox.\n'
           'The reference reviewer is for comparison after your own attempt.\n'),
}


def read(*parts):
    with open(os.path.join(*parts), 'rb') as f:
        return f.read()


def build(n):
    program, seed, readme = KITS[n]
    script = os.path.join(LAB, 'setup-mission-%s.py' % n)
    with tempfile.TemporaryDirectory() as tmp:
        state = os.path.join(tmp, 'state')
        subprocess.run([sys.executable, script, 'make', '--seed', seed, '--out', state], check=True, stdout=subprocess.DEVNULL)
        live = read(state, 'live.json')
    new = {'mission%s.py' % n: read(script),
           'reference/' + program: read(LAB, 'mission%s-reference' % n, program),
           'reference/after.json': read(LAB, 'mission%s-reference' % n, 'after.json'),
           'sample-seed%s/design/live.json' % seed: live,
           'README.txt': readme.encode()}
    path = os.path.join(COURSE, 'Lab_Toolkit', 'Module' + n, 'mission%s-lab-kit.zip' % n)
    buf = io.BytesIO()
    with zipfile.ZipFile(path) as old, zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        def put(name, data, like=None):
            info = zipfile.ZipInfo(name, like.date_time if like and like.date_time else WHEN)
            info.compress_type, info.create_system = zipfile.ZIP_DEFLATED, 3
            info.external_attr = like.external_attr if like else 0o644 << 16
            z.writestr(info, data)
        for i in old.infolist():
            data = old.read(i)
            if i.filename in new and new[i.filename] != data:
                i.date_time = WHEN
            put(i.filename, new.pop(i.filename, data), i)
        for name in sorted(new):
            put(name, new[name])
    with open(path, 'wb') as f:
        f.write(buf.getvalue())
    print('%s  %d bytes  %s' % (os.path.relpath(path, COURSE).replace(os.sep, '/'), len(buf.getvalue()),
                                hashlib.sha256(buf.getvalue()).hexdigest()))


if __name__ == '__main__':
    for n in sorted(KITS):
        build(n)

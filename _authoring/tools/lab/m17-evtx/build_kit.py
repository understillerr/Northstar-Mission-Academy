#!/usr/bin/env python3
"""Builds Lab_Toolkit/Module17/17-04-portal01-evtx.zip for Lesson 17.4 Try it Part 7.

Generates portal01's made-up Security.evtx and System.evtx, writes their SHA-256 list,
and packs them with the generator scripts into a ZIP with fixed timestamps, so the same
sources always give the same ZIP bytes.
Usage: build_kit.py COURSE_FOLDER
"""
import hashlib, os, subprocess, sys, tempfile, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
STAMP = (2026, 12, 18, 12, 0, 0)
README = """portal01 event logs for Lesson 17.4 Try it Part 7 (Northstar Mission Academy)

Made-up teaching data. Security.evtx and System.evtx hold portal01's Security and System
events for 2026-11-03 11:30 to 12:15 UTC, in the real Windows EVTX format, written by the
course's generator (generator/make_portal01_evtx.py, using generator/evtxwriter.py) rather
than exported from a real Windows server. No real host, account or malware is involved.
Check them with: sha256sum -c portal01-evtx.sha256
"""


def main(course):
    out = os.path.join(course, 'Lab_Toolkit', 'Module17', '17-04-portal01-evtx.zip')
    with tempfile.TemporaryDirectory() as tmp:
        evtx_dir = os.path.join(tmp, 'portal01-evtx')
        subprocess.run([sys.executable, os.path.join(HERE, 'make_portal01_evtx.py'), evtx_dir], check=True)
        files = {}
        lines = []
        for name in ('Security.evtx', 'System.evtx'):
            data = open(os.path.join(evtx_dir, name), 'rb').read()
            files['portal01-evtx/' + name] = data
            lines.append('%s  portal01-evtx/%s\n' % (hashlib.sha256(data).hexdigest(), name))
        files['portal01-evtx.sha256'] = ''.join(lines).encode()
        files['README.txt'] = README.encode()
        for name in ('evtxwriter.py', 'make_portal01_evtx.py', 'PortalSync.xml'):
            files['generator/' + name] = open(os.path.join(HERE, name), 'rb').read()
        with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
            for name in sorted(files):
                info = zipfile.ZipInfo(name, STAMP)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o644 << 16
                z.writestr(info, files[name])
    print(out)
    print(''.join(lines), end='')


if __name__ == '__main__':
    main(sys.argv[1])

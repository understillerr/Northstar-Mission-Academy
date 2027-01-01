#!/usr/bin/env python3
"""Build Lab_Toolkit/Module28/mission28-lab-kit.zip. Usage: build_kit.py COURSE_ROOT
The kit holds setup-mission-28.py as mission28.py, solve.py, the seed-145 project and the reference answer for it. It
stops if the script printed in the Mission page differs from setup-mission-28.py or if the reference does not pass.
The same sources give the same zip, byte for byte. It also renews the kit's line in the course's SHA256 manifest, which
build.py keeps but does not compute for files in Lab_Toolkit."""
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PAGE = '_authoring/lessons/28-professional-practice-and-portfolio/mission.md'
KIT = 'Lab_Toolkit/Module28/mission28-lab-kit.zip'
MANIFEST = 'App/Verification/SHA256_Manifest.json'
STAMP = (2027, 1, 1, 12, 0, 0)
DOCS = ('HANDOFF.md', 'RUNBOOK.md', 'PORTFOLIO.md', 'README.md', 'reproduce.sh')
README = '''Northstar Module 28 Mission: turn your best work into a reproducible handoff and an honest portfolio.
Python 3 standard library plus git, tested on Ubuntu 24.04.5 with Python 3.12.3 and git 2.43.0.
No network. All people, systems, data rows and credentials are FAKE teaching data.
mission28.py make --seed N --out state writes a FAKE project as a bare git repository (state/project.git)
with brief.txt, rules.json and an answer key; mission28.py check state submission grades
submission/facts.json and submission/repo.bundle. check runs the reproduce.sh on the bundle's main branch
in a fresh copy, under CPU, memory, process and time limits, with Landlock (no writes outside the copy, no
TCP) and, when the system allows it, in a network namespace with no network. That is confinement, not a
sandbox: run only code you wrote or read. check needs Linux with Landlock ABI 4 or later.
reference/solve.py is the reference program, for comparison after your own attempt. It reads only
brief.txt, rules.json and project.git. Of the files under data/ it keeps only the tool's input: a file whose
origin nobody recorded stays out, and a FAKE label does not change that.
seed145 holds the seed-145 project for the supplied-data route in the Mission: brief.txt, rules.json and
project-seed145.bundle (every branch and tag; clone it with git clone project-seed145.bundle work). It has
no answer key and no manifest, so it cannot be passed to check. reference-seed145 holds the reference
answer for it: facts.json, repo.bundle, the documents, reproduce.sh and output.txt (the tool output on
Linux, LF line endings).
'''


def main(course):
    script, solve = (HERE.parent / 'setup-mission-28.py').read_bytes(), (HERE / 'solve.py').read_bytes()
    page = (course / PAGE).read_bytes().decode('utf-8').replace('\r\n', '\n')
    listing = re.search(r'^```python\n(#!/usr/bin/env python3\n.*?)^```$', page, re.M | re.S).group(1)
    if listing.encode() != script:
        raise SystemExit('the listing in the Mission page differs from setup-mission-28.py')
    files = [('mission28.py', script), ('reference/solve.py', solve)]
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / 'mission28.py').write_bytes(script)
        (tmp / 'solve.py').write_bytes(solve)

        def run(*args):
            return subprocess.run(args, cwd=tmp, check=True, stdout=subprocess.PIPE).stdout
        run(sys.executable, 'mission28.py', 'make', '--seed', '145', '--out', 'state')
        run(sys.executable, 'solve.py', 'state', 'reference')
        print(run(sys.executable, 'mission28.py', 'check', 'state', 'reference').decode(), end='')
        run('git', '-c', 'pack.threads=1', '--git-dir', 'state/project.git', 'bundle', 'create', '-q', 'project.bundle',
            '--all')
        files += [('seed145/' + n, (tmp / 'state' / n).read_bytes()) for n in ('brief.txt', 'rules.json')]
        files.append(('seed145/project-seed145.bundle', (tmp / 'project.bundle').read_bytes()))
        files += [('reference-seed145/' + n, (tmp / 'reference' / n).read_bytes())
                  for n in ('facts.json', 'repo.bundle')]
        files += [('reference-seed145/' + n, (tmp / 'reference/clean' / n).read_bytes()) for n in DOCS]
        files.append(('reference-seed145/output.txt', run('bash', 'reference/clean/reproduce.sh')))
    files.append(('README.txt', README.encode()))
    out = course / KIT
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
        for name, data in files:
            info = zipfile.ZipInfo(name, STAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, data)
    sys.path.insert(0, str(course / '_authoring/tools/build'))
    from build import dump_crlf_json
    manifest = json.loads((course / MANIFEST).read_bytes())
    manifest[KIT] = hashlib.sha256(out.read_bytes()).hexdigest()
    (course / MANIFEST).write_bytes(dump_crlf_json(manifest))
    print('wrote %s, %d files' % (KIT, len(files)))


if __name__ == '__main__':
    main(Path(sys.argv[1]).resolve())

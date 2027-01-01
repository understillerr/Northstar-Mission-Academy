#!/usr/bin/env python3
"""Keeps the three copies of the Mission B script equal and builds the lab kit. Authoring only; not in the kit.
The source is tools/lab/setup-mission-B.py. Run it with the Python the page names (3.12.3).
build-kit.py          copies the source into the python block of mission.md and writes
                      Lab_Toolkit/ModuleB/missionB-lab-kit.zip (fixed order and dates, no compression, so the same
                      sources give the same bytes)
build-kit.py --check  writes nothing; exit 1 when the page or the zip differs from the sources"""
import contextlib
import importlib.util
import io
import json
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

SEED = 458   # the worked example in mission.md
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
SCRIPT = HERE.parent / 'setup-mission-B.py'
PAGE = ROOT / '_authoring/lessons/B-specialist-environments/mission.md'
KIT = ROOT / 'Lab_Toolkit/ModuleB/missionB-lab-kit.zip'
STAMP = (2027, 1, 1, 0, 0, 0)
BLOCK = re.compile(r'(?s)(```python\n)(.*?)(```\n)')
README = """Northstar Elective B Mission: adapt an office security plan to a fictional industrial service.
Python 3 standard library only, tested on Ubuntu 24.04.5 with Python 3.12.3. No network.
All people, assets, logs and documents are FAKE teaching data. Northstar Cold Store and Polar Facilities
are made up.
missionB.py make --seed N --out state writes a FAKE package (office plan, Cold Store service with zones,
conduits, assets, constraints and functions, a flow log, a dependency list) with an answer key;
missionB.py check state submission grades submission/plan.json (one decision per office control and asset
kind) and submission/deps.json exactly, applies submission/allowlist.csv itself to every flow in the log
and to held-out flows, refuses every row, code and topic filter that no function needs and every allowlist
that stops a topic a function needs, and checks
submission/report.md for a verification line per control and asset kind you adapt or replace. It reads
the four files as data and runs no code from the submission.
reference/solve.py is the reference program, for comparison after your own attempt. It reads only the
package, never truth.json.
seed%(s)d holds the seed-%(s)d package for the supplied-data route in the Mission. It has no answer key and no
manifest, so it cannot be passed to check. reference-seed%(s)d holds the reference answer for it
(plan.json, allowlist.csv, deps.json, report.md) and flows.txt, the reference allowlist's decision for
every flow in the log.
""" % {'s': SEED}


def load():
    spec = importlib.util.spec_from_file_location('missionB', SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    spec.loader.exec_module(mod)
    return mod


def kit_bytes():
    m, files = load(), {}
    files['missionB.py'] = SCRIPT.read_bytes()
    files['reference/solve.py'] = (HERE / 'solve.py').read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        state, ref = Path(tmp) / 'state', Path(tmp) / 'reference'
        with contextlib.redirect_stdout(io.StringIO()):
            m.make(SEED, state)
        for name in ('brief.txt', 'rules.json', 'office-plan.json', 'service.json', 'flows.jsonl', 'dependencies.json'):
            files['seed%d/%s' % (SEED, name)] = (state / name).read_bytes()
        subprocess.run([sys.executable, str(HERE / 'solve.py'), str(state), str(ref)], check=True,
                       stdout=subprocess.DEVNULL)
        for name in ('plan.json', 'allowlist.csv', 'deps.json', 'report.md'):
            files['reference-seed%d/%s' % (SEED, name)] = (ref / name).read_bytes()
        rules = m.parse_allowlist((ref / 'allowlist.csv').read_text(), json.loads((state / 'service.json').read_text()))
        lines = ['flow  source zone    conduit dest  proto  code or topic            direction decision '
                 '(reference allowlist.csv, seed %d, FAKE)\n' % SEED]
        for line in (state / 'flows.jsonl').read_text().splitlines():
            f = json.loads(line)
            lines.append('%s %-6s %-7s %s %-6s %-6s %-24s %-9s %s\n' % (
                f['id'], f['src'], f['src_zone'], f['conduit'], f['dst'], f['protocol'], f['code'], f['direction'],
                'allow' if m.allowed(f, rules) else 'block'))
        files['reference-seed%d/flows.txt' % SEED] = ''.join(lines).encode()
    files['README.txt'] = README.encode()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_STORED) as z:
        for name, data in files.items():
            info = zipfile.ZipInfo(name, STAMP)
            info.create_system, info.external_attr = 3, 0o100644 << 16
            z.writestr(info, data)
    return buf.getvalue()


def main():
    page, source, kit = PAGE.read_bytes().decode(), SCRIPT.read_bytes().decode(), kit_bytes()
    if len(BLOCK.findall(page)) != 1:
        raise SystemExit('mission.md must hold exactly one python block')
    if sys.argv[1:] == ['--check']:
        bad = [n for n, same in (('mission.md python block', BLOCK.search(page)[2] == source),
                                 (KIT.name, KIT.read_bytes() == kit)) if not same]
        print('DIFFERS from the sources: ' + ', '.join(bad) if bad else 'EQUAL: page, script, kit')
        return 1 if bad else 0
    PAGE.write_bytes(BLOCK.sub(lambda m: m[1] + source + m[3], page).encode())
    KIT.write_bytes(kit)
    print('wrote the python block of mission.md and %s (%d bytes)' % (KIT.name, len(kit)))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

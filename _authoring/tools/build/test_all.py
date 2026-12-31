"""One command for every check:  python test_all.py

  1. map        curriculum_v3.json is valid (check_v3.py) and is exactly what the generator makes (restructure.py --check)
  2. lessons    every lesson meets the map and the Lesson Standard (test_lessons.py)
  3. render     the build runs in memory: no lesson: link survives, every in-app link resolves; Lessons\\ holds exactly
                what that build writes, byte for byte (Dec 31, 2026)
  4. package    the installed course verifies (phase1/verify.py: links, app data, hashes, manifest)
  5. app        App/course-v3.js is current, matches the map and the app docs, and loads in node (test_app.py)
  6. release    build.py --release (S6): refuses with exit 3 while no lesson is reviewed; with one lesson marked reviewed
                in a scratch copy, the release in a scratch folder under ~ ships only that lesson and verifies (test_release.py)
                Phase 4 P0: on a standalone fixture copy under ~ (statuses set in the copy only), the refusal with every
                lesson draft, a whole-module release (Module 1: lessons, Mission, module test) with app_render_check's
                pure-function tests run on it, and a report line (not a failure) of em dashes in copied reference pages
Exit code 0 only when all six pass.

Split run (S7-16, December 1, 2026), for a shell that stops a command after 180 s (the device link):
  python test_all.py --part 1   map, lessons, render, package
  python test_all.py --part 2   app, release
The two parts run the same checks as the plain command, nothing dropped or changed; a part prints "PARTIAL" and names the
other part, and only both parts passing (or the plain command, which CI runs) means all six pass.
"""
import os
import re
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lessonlib as L  # noqa: E402

PARTS = {'1': ('map', 'lessons', 'render', 'package'), '2': ('app', 'release')}
ALL = PARTS['1'] + PARTS['2']
part = None
if len(sys.argv) > 1:
    if len(sys.argv) != 3 or sys.argv[1] != '--part' or sys.argv[2] not in PARTS:
        print('usage: python test_all.py [--part 1|2]')
        sys.exit(2)
    part = sys.argv[2]
selected = PARTS[part] if part else ALL

results = []


def step(name, ok):
    results.append((name, ok))
    print('\n==> %s: %s\n' % (name, 'PASS' if ok else 'FAIL'))


# 1. map
if 'map' in selected:
    r = subprocess.run([sys.executable, os.path.join(L.TOOLS, 'curriculum', 'check_v3.py')])
    g = subprocess.run([sys.executable, os.path.join(L.TOOLS, 'curriculum', 'restructure.py'), '--check'])
    step('map', r.returncode == 0 and g.returncode == 0)

# 2. lessons
if 'lessons' in selected:
    suite = unittest.defaultTestLoader.loadTestsFromName('test_lessons')
    step('lessons', unittest.TextTestRunner(verbosity=1).run(suite).wasSuccessful())

# 3. render
if 'render' in selected:
    import build  # noqa: E402
    b = build.Build()
    b.generate()
    problems = list(b.problems)
    keys = {rel[:-3] + '.html' for rel in b.outputs}
    import json  # noqa: E402
    raw = open(os.path.join(L.COURSE, build.DATA_REL), encoding='utf-8').read()
    existing = json.loads(raw[len(build.PREFIX):raw.rindex(';')])
    known = set(existing['docs']) | set(existing['documentAliases']) | keys
    for rel, text in b.outputs.items():
        if '](lesson:' in text:
            problems.append('%s: unresolved lesson: link' % rel)
        html = build.mdrender.render(text, rel)
        for d in re.findall(r'data-doc="([^"]+)"', html):
            if d not in known:
                problems.append('%s: link to missing doc %s' % (rel, d))
    problems += b.installed_problems()   # MF-256: Lessons\ is exactly what this build writes
    print('\n'.join(problems) if problems else 'rendered %d pages, all links resolve, every file under Lessons is what the build writes' % len(b.outputs))
    step('render', not problems)

# 4. package
if 'package' in selected:
    r = subprocess.run([sys.executable, os.path.join(L.TOOLS, 'phase1', 'verify.py'), L.COURSE])
    step('package', r.returncode == 0)

# 5. app
if 'app' in selected:
    suite = unittest.defaultTestLoader.loadTestsFromName('test_app')
    step('app', unittest.TextTestRunner(verbosity=1).run(suite).wasSuccessful())

# 6. release
if 'release' in selected:
    suite = unittest.defaultTestLoader.loadTestsFromName('test_release')
    step('release', unittest.TextTestRunner(verbosity=1).run(suite).wasSuccessful())

if part:
    other = '2' if part == '1' else '1'
    print('PARTIAL: part %s ran %s of the six steps (%s); run python test_all.py --part %s for the rest'
          % (part, len(selected), ', '.join(selected), other))
print('SUMMARY: ' + ', '.join('%s %s' % (n, 'ok' if ok else 'FAILED') for n, ok in results))
sys.exit(0 if [n for n, _ok in results] == list(selected) and all(ok for _n, ok in results) else 1)

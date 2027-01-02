"""One command for every check:  python test_all.py

  1. map        curriculum_v3.json is valid (check_v3.py) and is exactly what the generator makes (restructure.py --check)
  2. lessons    every lesson meets the map and the Lesson Standard (test_lessons.py)
  3. render     the build runs in memory: no lesson: link survives, every in-app link resolves; Lessons\\ holds exactly
                what that build writes, byte for byte (Dec 31, 2026)
  4. package    the installed course verifies (phase1/verify.py: links, app data, hashes, manifest)
  5. content    the checks of facts and wording across the whole course (test_content.py, test_facts.py, test_own_work.py)
  6. app        App/course-v3.js is current, matches the map and the app docs, and loads in node (test_app.py)
  7. release    build.py --release (S6): refuses with exit 3 while no lesson is reviewed; with one lesson marked reviewed
                in a scratch copy, the release in a scratch folder under ~ ships only that lesson and verifies (test_release.py)
                Phase 4 P0: on a standalone fixture copy under ~ (statuses set in the copy only), the refusal with every
                lesson draft, a whole-module release (Module 1: lessons, Mission, module test) with app_render_check's
                pure-function tests run on it, and a report line (not a failure) of em dashes in copied reference pages
  8. page       the real page runs in jsdom (app_dom_smoke.js, app_tables_dom_smoke.js, app_keep_smoke.js): every check passes and the page
                reports no error. Needs Node.js and, once per clone, npm ci in this folder. The two scripts run one after
                the other in the background from the start; their output is printed here, as the last step
Exit code 0 only when all eight pass.

Split run (S7-16, December 1, 2026), for a shell that stops a command after 180 s (the device link):
  python test_all.py --part 1   map, lessons, render, package, content
  python test_all.py --part 2   app, release, page
The two parts run the same checks as the plain command, nothing dropped or changed; a part prints "PARTIAL" and names the
other part, and only both parts passing (or the plain command, which CI runs) means all eight pass.
"""
import concurrent.futures
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lessonlib as L  # noqa: E402

PARTS = {'1': ('map', 'lessons', 'render', 'package', 'content'), '2': ('app', 'release', 'page')}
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


PAGE_SCRIPTS = ('app_dom_smoke.js', 'app_tables_dom_smoke.js', 'app_keep_smoke.js')
PAGE_LIMIT = 600   # seconds for one script; a run takes about 20


def page_missing():
    """What the page step lacks on this machine, as the line to print, or None."""
    if not shutil.which('node'):
        return 'The page checks need Node.js 18 or newer, and the command node was not found. Install it or add it to PATH.'
    if not os.path.isfile(os.path.join(HERE, 'node_modules', 'jsdom', 'package.json')):
        return 'The page checks need jsdom, which is not installed here. Type this, then run the tests again:\n  cd "%s" && npm ci' % HERE
    return None


def run_page(script):
    """Runs one page script. Returns (passed, output)."""
    try:
        r = subprocess.run(['node', os.path.join(HERE, script), L.COURSE], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           encoding='utf-8', errors='replace', timeout=PAGE_LIMIT)
    except subprocess.TimeoutExpired as e:
        return False, '%s\nstopped: not finished after %s seconds' % ((e.stdout or b'').decode('utf-8', 'replace'), PAGE_LIMIT)
    return r.returncode == 0, r.stdout


# The page scripts start now and run beside the other steps. One worker: with 2 cores (CI) there is room for one more process.
page_lacks = page_missing() if 'page' in selected else None
page_jobs = []
if 'page' in selected and not page_lacks:
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    page_jobs = [(s, pool.submit(run_page, s)) for s in PAGE_SCRIPTS]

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

# 5. content
if 'content' in selected:
    ok = True
    for name in ('test_content', 'test_facts', 'test_own_work'):
        if importlib.util.find_spec(name) is None:
            print('%s.py is missing from %s' % (name, HERE))
            ok = False
            continue
        suite = unittest.defaultTestLoader.loadTestsFromName(name)
        if not suite.countTestCases():
            print('%s.py holds no test' % name)
            ok = False
        ok = unittest.TextTestRunner(verbosity=1).run(suite).wasSuccessful() and ok
    # A report, never a failure (MF-272): lessons whose answers changed while their quiz did not, and the other way round.
    print('\nTO COMPARE (partners.py):', flush=True)
    subprocess.run([sys.executable, os.path.join(HERE, 'partners.py')])
    step('content', ok)

# 6. app
if 'app' in selected:
    suite = unittest.defaultTestLoader.loadTestsFromName('test_app')
    step('app', unittest.TextTestRunner(verbosity=1).run(suite).wasSuccessful())

# 7. release
if 'release' in selected:
    suite = unittest.defaultTestLoader.loadTestsFromName('test_release')
    step('release', unittest.TextTestRunner(verbosity=1).run(suite).wasSuccessful())

# 8. page
if 'page' in selected:
    if page_lacks:
        print(page_lacks)
    ok = not page_lacks
    for script, job in page_jobs:
        passed, output = job.result()
        print('%s\n%s: %s' % (output.rstrip(), script, 'ok' if passed else 'FAILED'))
        ok = ok and passed
    step('page', ok)

if part:
    other = '2' if part == '1' else '1'
    print('PARTIAL: part %s ran %s of the eight steps (%s); run python test_all.py --part %s for the rest'
          % (part, len(selected), ', '.join(selected), other))
print('SUMMARY: ' + ', '.join('%s %s' % (n, 'ok' if ok else 'FAILED') for n, ok in results))
sys.exit(0 if [n for n, _ok in results] == list(selected) and all(ok for _n, ok in results) else 1)

"""Verify the course after Phase 1. Usage: python3 verify.py "<course root>" """
import collections
import csv
import glob
import hashlib
import io
import json
import os
import re
import sys

ROOT = sys.argv[1]
os.chdir(ROOT)
fails = []


def check(name, ok, detail=''):
    print(('PASS ' if ok else 'FAIL ') + name + (': ' + str(detail) if detail else ''))
    if not ok:
        fails.append(name)


# 1. Markdown relative links resolve
total = 0
broken = []


VCS_FILES = {'.gitignore', '.gitattributes', '.pre-commit-config.yaml'}


def package_walk():
    """os.walk('.') without descending into _authoring (authoring source, not part of the learner package; every
    check skipped its files anyway, but walking it cost about 2 of verify's 2.5 minutes)."""
    for r, ds, fs in os.walk('.'):
        if r == '.':
            # Repository and CI metadata (git, GitHub Actions) are not part of the learner package either.
            ds[:] = [d for d in ds if d not in ('_authoring', '.git', '.github')]
            fs = [f for f in fs if f not in VCS_FILES]
        yield r, ds, fs


# same set as glob('**/*.md', recursive=True) minus _authoring: glob skips names starting with '.', so this does too
md_files = sorted(os.path.relpath(os.path.join(r, f)) for r, ds, fs in package_walk()
                  for f in fs if f.endswith('.md') and not f.startswith('.')
                  and not any(x.startswith('.') for x in os.path.relpath(r).split(os.sep) if x != '.'))
for path in md_files:
    text = open(path, encoding='utf-8').read()
    for m in re.finditer(r'\]\(([^)#\s]+)(#[^)]*)?\)', text):
        link = m.group(1)
        if re.match(r'(https?:|mailto:|lesson:)', link):
            continue
        total += 1
        target = os.path.normpath(os.path.join(os.path.dirname(path), link.replace('%20', ' ')))
        if not os.path.exists(target):
            broken.append((path, link))
check('markdown links resolve (%d checked)' % total, not broken, broken[:3])

# 2 and 3 (legacy briefings, 05_Reference folders, answer naming) were replaced in Phase 3 S2b by section 7.

# 4. App data: parses, every data-doc link and alias resolves
raw = open('App/academy-data.js', encoding='utf-8', newline='').read()
assert raw.startswith('const ACADEMY = ') and raw.endswith(';\r\n')
data = json.loads(raw[len('const ACADEMY = '):-3])
docs, aliases = data['docs'], data['documentAliases']
dangling = sorted({d for doc in docs.values() for d in re.findall(r'data-doc="([^"]+)"', doc['html']) if d not in docs and aliases.get(d) not in docs})
check('every in-app link resolves to a doc or alias', not dangling, dangling[:5])
bad_alias = [k for k, v in aliases.items() if v not in docs and v != k]
check('every alias points to an existing doc', not bad_alias, bad_alias[:5])
stale = [k for k in docs if os.path.exists(k[:-5] + '.md') and open(k[:-5] + '.md', 'rb').read().decode('utf-8').replace('\r\n', '\n') != docs[k]['text']]
check('embedded text matches every Markdown file', not stale, stale[:5])

# 5. Hash files
ch = json.load(open('App/Verification/Content_Source_Hashes.json'))
bad_ch = [k for k in docs if ch.get(k) != hashlib.sha256(docs[k]['text'].encode()).hexdigest()]
check('content hashes match (%d docs)' % len(docs), set(ch) == set(docs) and not bad_ch, bad_ch[:3])
man = json.load(open('App/Verification/SHA256_Manifest.json'))
bad_m = [k for k, v in man.items() if not os.path.exists(k) or hashlib.sha256(open(k, 'rb').read()).hexdigest() != v]
check('manifest verifies (%d files)' % len(man), not bad_m, bad_m[:5])
unlisted = [os.path.relpath(os.path.join(r, f)).replace(os.sep, '/') for r, _, fs in package_walk() for f in fs]
unlisted = [u for u in unlisted if u not in man and u != 'App/Verification/SHA256_Manifest.json' and not u.startswith('App/Local/') and not u.startswith('_authoring/')]
# Learner files (Phase 3 S3): only My_Work/progress.json, the copy the last save replaced (progress.previous.json), the one kept when the learner started over after Clear (progress.before-clear-<date>.json), the file of a newer copy that an older one saved over (progress.from-newer-copy-<date>.json) and files inside one of the module hand-in folders,
# which are the module folder names of Lessons as listed in course-v3.js. Replaces the legacy name patterns.
cv3 = open('App/course-v3.js', encoding='utf-8', newline='').read()
assert cv3.startswith('const COURSE_V3 = ') and cv3.endswith(';\r\n')
hand_in = sorted(m['overview'].split('/')[1] for p in json.loads(cv3[len('const COURSE_V3 = '):-3])['parts'] for m in p['modules'])
no_dir = [h for h in hand_in if not os.path.isdir('My_Work/' + h)]
check('My_Work has one hand-in folder per module (%d)' % len(hand_in), len(hand_in) == 32 and len(set(hand_in)) == 32 and not no_dir, no_dir[:5])
learner = [u for u in unlisted if u in ('My_Work/progress.json', 'My_Work/progress.previous.json') or re.fullmatch(r'My_Work/progress\.(?:before-clear|from-newer-copy)-\d{4}-\d\d-\d\d(-\d+)?\.json', u) or (u.count('/') >= 2 and u.split('/')[0] == 'My_Work' and u.split('/')[1] in hand_in)]
check('only learner files are outside the manifest', len(unlisted) == len(learner), sorted(set(unlisted) - set(learner))[:5])

# 6 (legacy 525 flashcards CSV) was replaced in Phase 3 S2b by the glossary check in section 7.

# 7. New layout (Phase 3 S2b). Added while the legacy checks still ran; they replace them (see PHASE3-LOG STEP S2b).
cvd = json.loads(cv3[len('const COURSE_V3 = '):-3])
mods = [m for p in cvd['parts'] for m in p['modules']]
lessons = [l for m in mods for l in m['lessons']]
slugs = {l['slug'] for l in lessons}
LESSON_H = ["What you'll be able to do", 'Why this matters', 'Before you start', 'Try it', 'Check your answers',
            'Common mistakes', 'Summary', 'Sources and further reading']
MISSION_H = ['Briefing', 'Before you start', 'Your tasks', 'Check your work', 'What to hand in', "If your computer can't run a VM"]


_md = {}


def md_text(key):
    if key not in _md:
        p = key[:-5] + '.md'
        _md[key] = open(p, encoding='utf-8').read() if os.path.exists(p) else None
    return _md[key]


def h2(t):
    return re.findall(r'^## (.+?)\s*$', t, re.M)


def resolves(d):
    return d in docs or aliases.get(d) in docs


want = [m['overview'] for m in mods] + [l['doc'] for l in lessons] + [m['mission']['doc'] for m in mods]
bad = [k for k in want if not k or k not in docs or md_text(k) is None or md_text(k) != docs[k]['text']]
check('every module has overview, lessons and Mission, on disk and in the app (%d modules, %d lessons, %d Missions)'
      % (len(mods), len(lessons), sum(1 for m in mods if m['mission']['doc'])),
      len(mods) == 32 and len(lessons) == 264 and len(want) == 328 and not bad, bad[:5])
bad = []
for l in lessons:
    t = md_text(l['doc']) or ''
    hs = h2(t)
    if any(h not in hs for h in LESSON_H) or hs.index('Try it') > hs.index('Check your answers') \
            or any(c not in hs for c in l['concepts']) or not l['concepts'] or not (l.get('minutes') or 0) > 0:
        bad.append(l['slug'])
check('every lesson has its concept sections, Try it before Check your answers and the standard sections (%d)' % len(lessons),
      not bad, bad[:5])
bad = [m['number'] for m in mods if any(h not in h2(md_text(m['mission']['doc']) or '') for h in MISSION_H)]
check('every Mission has briefing, tasks, check, hand-in and no-VM route (%d)' % len(mods), not bad, bad)
# Section checks, Try it boxes and module tests (Phase 3 S4). Replaces the S2b placeholder 'well formed where present'
# with the full quizlib schema (the same rules build.py and test_lessons.py apply) plus equality with the source files.
# S5: presence is required for quizlib.REQUIRED_MODULES (checked on the app data itself, and on the source files
# through load_all); other modules stay optional until their S5 session adds them to that list.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'build'))
import quizlib as Q  # noqa: E402
q = cvd.get('quizzes')
bad = [] if isinstance(q, dict) else ['quizzes is not an object']
by_slug = {l['slug']: l for l in lessons}
for slug, v in (q if isinstance(q, dict) else {}).items():
    l = by_slug.get(slug)
    if not l or not l.get('doc'):
        bad.append('%s: not a written lesson' % slug)
        continue
    body = (md_text(l['doc']) or '').replace('\r\n', '\n')
    bad += Q.check_lesson_quiz(v, slug, l['concepts'], body)
tests = {m['number']: m['test'] for m in mods if 'test' in m}
def whole(m):   # the test of a module in course-v3.js, in the form of its module-test.json
    return dict({'module': m['number'], 'questions': m['test']}, **{k: m[v] for k, v in (('evidence', 'testEvidence'), ('revised', 'testRevised'), ('review', 'testReview')) if v in m})
bad += Q.missing_required(mods, q if isinstance(q, dict) else {}, tests)
req = ', '.join('%s (%d lessons + test)' % (n, len(next((m['lessons'] for m in mods if m['number'] == n), [])))
                for n in Q.REQUIRED_MODULES)
for m in mods:
    if 'test' in m:
        bad += Q.check_module_test(whole(m), m['number'], [l['slug'] for l in m['lessons']])
src_note = 'source files not shipped'
if os.path.isdir(Q.L.LESSONS_DIR):
    cur, maplessons = Q.L.load_map()
    sources = {}
    for rel in Q.L.lesson_files():
        fm, body, _ = Q.L.read_lesson(os.path.join(Q.L.LESSONS_DIR, rel))
        sources[fm.get('id')] = (fm, body)
    sq, st, sp = Q.load_all(cur, maplessons, sources)
    bad += sp
    if sq != (q or {}):
        bad.append('course-v3.js quizzes differ from the .quiz.json files: run build.py')
    if st != {m['number']: whole(m) for m in mods if 'test' in m}:
        bad.append('course-v3.js module tests differ from the module-test.json files: run build.py')
    src_note = 'equal to their source files'
check('section checks, Try it boxes and module tests valid by the S4 schema and %s (%d lesson quiz files, %d module tests); '
      'every lesson quiz and the module test REQUIRED for module %s; other modules optional until their S5 session'
      % (src_note, len(q or {}), len(tests), req), not bad and len(Q.REQUIRED_MODULES) > 0, bad[:5])
# S5C command comments: for every module in lessonlib.COMMENTED_MODULES, each lesson and the Mission as shipped in the
# package (Lessons) has a comment line above every command in every shell block (same rule as test_lessons.py).
CM = Q.L.COMMENTED_MODULES
bad = [n for n in CM if n not in [m['number'] for m in mods]]
nfiles = 0
for m in mods:
    if m['number'] not in CM:
        continue
    for key in [l['doc'] for l in m['lessons']] + ([m['mission']['doc']] if m['mission'].get('doc') else []):
        nfiles += 1
        t = md_text(key)
        if t is None:
            bad.append('%s: missing' % key)
            continue
        bad += ['%s line %d: %s' % (key, n, x.strip()[:60]) for n, x in Q.L.uncommented(t.replace('\r\n', '\n'))]
check('command comments: every command line in every shell block has its own comment line, modules %s (%d files)'
      % (', '.join(CM) or 'none yet', nfiles), not bad, bad[:5])
caps = sorted(glob.glob('Capstones/*.md'))
bad = []
for c in caps:
    t = open(c, encoding='utf-8').read()
    key = c.replace(os.sep, '/')[:-3] + '.html'
    if '—' in t or '01_Missions' in t or key not in docs or docs[key]['text'] != t:
        bad.append(c)
        continue
    for m in re.finditer(r'\]\(([^)#\s]+)(#[^)]*)?\)', t):
        link = m.group(1)
        if not re.match(r'(https?:|mailto:)', link) and not os.path.exists(os.path.normpath(os.path.join('Capstones', link.replace('%20', ' ')))):
            bad.append(c + ' -> ' + link)
    for d in re.findall(r'data-doc="([^"]+)"', docs[key]['html']):
        if not resolves(d) or d.startswith('01_Missions/') or (aliases.get(d) or '').startswith('01_Missions/'):
            bad.append(c + ' -> ' + d)
check('every capstone: links resolve, none into 01_Missions, no em dash, app copy current (%d)' % len(caps), len(caps) >= 7 and not bad, bad[:5])
bad = [k for k in docs if not os.path.exists(k[:-5] + '.md')]
check('no doc in the app without a source file (%d docs)' % len(docs), not bad, bad[:5])
KT = re.compile(r'\n### Key terms\n(.*?)(?=\n#{1,3} |\Z)', re.S)
gl = cvd['glossary']
per = collections.Counter(r[2] for r in gl)
bad = [r[0] for r in gl if len(r) != 3 or not r[0].strip() or not r[1].strip() or r[1].startswith('Use this distinction') or r[2] not in slugs]
for l in lessons:
    blk = KT.search((md_text(l['doc']) or '').replace('\r\n', '\n'))
    n = len(re.findall(r'^- \*\*(.+?)\*\*', blk.group(1), re.M)) if blk else 0
    if n == 0 or per[l['slug']] != n:
        bad.append(l['slug'])
dupg = [t for t, n in collections.Counter(r[0].lower() for r in gl).items() if n > 1]
check('glossary/flashcards: %d terms = every lesson\'s Key terms, no generic definition, no duplicate terms' % len(gl),
      len(gl) >= 525 and not bad and not dupg, (bad[:5], dupg[:5]))

# Legacy track removed (S2b): nothing of it is left in the package or the app data.
LEGACY_FILE = re.compile(r'(^|/)(01_Missions|Answer_Keys|05_Reference|[^/]*Answers?[^/]*|[^/]*Flashcards?[^/]*\.csv|Simulation[^/]*|01_Briefing\.md)(/|$)', re.I)
pkg = [os.path.relpath(os.path.join(r, f)).replace(os.sep, '/') for r, _, fs in package_walk() for f in fs]
bad = [u for u in pkg if LEGACY_FILE.search(u)]
bad += ['App holds %s' % x for x in sorted(set(os.listdir('App')) - {'academy-data.js', 'course-v3.js', 'app.js', 'app.css', 'assets', 'Local', 'Verification'})]
bad += ['App/Verification holds %s' % x for x in sorted(set(os.listdir('App/Verification')) - {'Content_Source_Hashes.json', 'SHA256_Manifest.json'})]
bad += ['academy-data.js key %s' % k for k in sorted(set(data) - {'docs', 'documentAliases'})]
bad += [k for k in list(docs) + list(aliases.values()) if LEGACY_FILE.search(k)]
texts = [(f, open(f, encoding='utf-8').read()) for f in md_files + ['Read_Me_First.txt', 'Start_Here.html', 'App/app.js', 'App/app.css']]
texts += [(k, v['text']) for k, v in docs.items()] + [('App/course-v3.js', cv3)]
bad += [f for f, t in texts if '01_Missions' in t or 'legacy.html' in t]
check('legacy track removed: no 01_Missions, answer keys, flashcard CSV, simulations, legacy scripts or data keys; nothing mentions 01_Missions (%d files, %d texts)'
      % (len(pkg), len(texts)), os.path.isdir('Lessons') and not bad, bad[:6])

print('\n%d checks failed' % len(fails) if fails else '\nALL CHECKS PASSED')
sys.exit(1 if fails else 0)

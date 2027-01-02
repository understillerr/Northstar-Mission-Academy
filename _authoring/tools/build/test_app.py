"""App checks:  python test_app.py   (run by test_all.py as step 6, "app")

App/course-v3.js is the course index the app reads. These tests prove it is:
  - framed and parseable (const COURSE_V3 = {...};CRLF, one line, no em dash),
  - current (byte-identical to what build.py generates now from the sources),
  - the map (same parts, modules, lessons, order, slugs, numbers as curriculum_v3.json),
  - wired (every doc key is a doc in academy-data.js; every module has its overview and ends in its Mission),
  - listed in SHA256_Manifest.json with its real hash,
  - loadable by node, with the same counts (30 modules, 191 lessons).
Phase 3 S2 adds checks on the new app shell (App/app.js, app.css, Start_Here.html, Read_Me_First.txt):
  - the app files exist, carry no em dash and are in the manifest with their real hashes,
  - the page loads academy-data.js, course-v3.js, Local/pc-readiness.js and app.js only, its header counts match the course,
    and it has no Simulations tab (note N4),
  - app.css never cuts words (note N1),
  - the glossary is every lesson's Key terms list and the lab table is lab_tools.json, every doc it names exists,
  - every view renders in node for every module, lesson, Mission and doc, every link the app draws resolves,
    lesson pages have one card per section and one concept card per concept (app_render_check.js),
  - the read-me's counts match the course.
Phase 3 S7 adds Mission 6's seeded generator (mission6.py, as the page ships it): same seed -> byte-identical
  files, no seed = seed 0 = the S6 page's scripts, table, policy and task commands, other seeds change only the
  plug/svc/try lines, out-of-range seeds refused, and course-v3.js marks Missions 6, 8 to 28, A and B seeded.
Phase 5 (November 20, 2026) adds test_17 (role tracks), test_18 (Security+ SY0-801 map) and test_19 (bad data fails
  tracklib and build.py); step 3 adds test_20 (the four cumulative checkpoints, rechecked without quizlib) and test_21
  (bad checkpoint data fails quizlib and build.py).
Read-only: writes nothing to the course.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
FROM_FILE = "eval(require('fs').readFileSync(process.argv.splice(1, 1)[0], 'utf8'))"   # node -e: run a script file with the arguments after it
sys.path.insert(0, HERE)
import lessonlib as L  # noqa: E402
import build  # noqa: E402

EXPECT_MODULES = 32  # Phase 5 S6 (November 27, 2026): Module 0 added; was 31. Phase 5 S4 (November 26, 2026): Elective C added; was 30
EXPECT_LESSONS = 264  # December 18, 2026 (Phase C1): Lesson 15.6 Detection as code added; was 263. December 18, 2026 (Phase B): Lesson 3.9 Reading Python and Bash scripts added; was 262. December 12, 2026 (thread "Add free offline Microsoft cloud labs"): C.17 added; was 261. Phase 6 P6-S59: C.16 added; was 260. Phase 6 P6-S58: C.15 added; was 259. Phase 6 P6-S57: C.14 added; was 258. Phase 6 P6-S50: 22.21 added; was 257. Phase 6 P6-S49: 20.8 added; was 256. Phase 6 P6-S48: 22.20 added; was 255. Phase 6 P6-S47: 22.19 added; was 254. Phase 6 P6-S46: 22.18 added; was 253. Phase 6 P6-S45: C.13 added; was 252. Phase 6 P6-S44: C.12 added; was 251. Phase 6 P6-S43: C.11 added; was 250. Phase 6 P6-S42: C.10 added; was 249. Phase 6 P6-S41: C.9 added; was 248. Phase 6 P6-S40: 22.17 added; was 247. Phase 6 P6-S39: 22.16 added; was 246. Phase 6 P6-S38: 22.15 added; was 245. Phase 6 P6-S37: 22.14 added; was 244. Phase 6 P6-S36: 22.13 added; was 243. Phase 6 P6-S35: 22.12 added; was 242. Phase 6 P6-S34: 22.11 added; was 241. Phase 6 P6-S33: 22.10 added; was 240. Phase 6 P6-S32: 22.8 and 22.9 added; was 238. Phase 6 P6-S31: 22.7 added; was 237. Phase 6 P6-S29: 14.9 and 14.10 added; was 235. Phase 6 P6-S28: 26.12 added; was 234. Phase 6 P6-S27: 26.10 and 26.11 added; was 232. Phase 6 P6-S26: 26.9 added; was 231. Phase 6 P6-S25: 26.8 added; was 230. Phase 6 P6-S21: 22.6 added; was 229. Phase 6 P6-S20: 21.18 and 21.19 added; was 227. Phase 6 P6-S19: 21.16 and 21.17 added; was 225. Phase 6 P6-S18: 21.14 and 21.15 added; was 223. Phase 6 P6-S17: 21.12 and 21.13 added; was 221. Phase 6 P6-S16: 21.10 and 21.11 added; was 219. Phase 6 P6-S14: 14.8 added; was 218. Phase 6 P6-S13: 14.7 added; was 217. Phase 6 P6-S9: 6.7 added; was 216. Phase 6 P6-S8: 3.7 and 3.8 added; was 214. Phase 6 P6-S7: 8.10 and 8.11 added; was 212. Phase 6 P6-S6: 8.9 added; was 211. Phase 6 P6-S4: 17.8 added; was 210. Phase 6 P6-S3: 5.8 added; was 209. Phase 6 P6-S2: 4.7 added; was 208. Phase 5 S6-6: 12.10 and 27.8 added; was 206. Phase 5 S6-3: 0.4 to 0.6 added; was 203. Phase 5 S6-2: 0.2 and 0.3 added; was 201. Phase 5 S6: 0.1 added; was 200. Phase 5 S5: 18.6 added; was 199; Phase 5 S4E: C.8 added; was 198 (S4D: C.7 added; was 197 (S4C: C.5 and C.6; was 195 (S4B: C.3 and C.4; S4: C.1 and C.2; was 191))

# Card pass (December 17, 2026): every PC & lab setup card's first-use claim must be true. The only cards allowed
# without a hands-on spot, each with the reason its card and setup page must state. Add a card here only with the
# owner's yes; take it out when an exercise uses the tool (the test then fails until the card gets "hands").
NO_HANDS = {
    'aws': 'AWS asked for a credit card at sign-up, so the owner dropped the AWS lab (December 14, 2026); Lesson 23.5 '
           'runs its real-cloud practice in Azure.',
}
# Learner-facing text that judges a tool by lessons alone, or calls a course tool unused (the owner's rule: judge use
# across the whole course, lessons, Missions, capstones, Reference Library and lab kits).
UNUSED_WORDING = re.compile(r"(?i)\bno lesson (?:needs|uses|requires) (?:this|it)\b|\bnot used by (?:a|any) lesson"
                            r"|\bno lesson requires\b|\bnothing in the course (?:needs|uses) (?:this|it)\b"
                            r"|\bnot used by the course")


def page_number(rel):
    """'17-digital-forensics/17-05-x.md' -> 'Lesson 17.5'; '24-x/mission.md' -> 'Mission 24'."""
    d, f = rel.split('/')
    m = d.split('-')[0].lstrip('0') or '0'
    if f == 'mission.md':
        return 'Mission ' + m
    return 'Lesson %s.%s' % (m, f.split('-')[1].lstrip('0') or '0')


def hands_region(text, label):
    """Text of one hands-on spot of a page: 'Try it Part N' (that part of the Try it section, to the next part or
    ## heading), or a ## or ### heading's exact text (to the next heading of the same or a higher level). None if
    the page has no such spot."""
    lines = text.split('\n')
    m = re.fullmatch(r'Try it Part (\d+)', label)
    if m:
        start, h2 = None, ''
        for i, ln in enumerate(lines):
            if ln.startswith('## '):
                if start is not None:
                    return '\n'.join(lines[start:i])
                h2 = ln[3:].strip()
            elif h2.startswith('Try it') and re.match(r'\*\*Part \d+[:.]', ln):
                if start is not None:
                    return '\n'.join(lines[start:i])
                if re.match(r'\*\*Part (\d+)', ln).group(1) == m.group(1):
                    start = i
        return '\n'.join(lines[start:]) if start is not None else None
    for lvl in ('## ', '### '):
        for i, ln in enumerate(lines):
            if ln.startswith(lvl) and ln[len(lvl):].strip() == label:
                j = i + 1
                while j < len(lines) and not (lines[j].startswith('## ') or (lvl == '### ' and lines[j].startswith('### '))):
                    j += 1
                return '\n'.join(lines[i:j])
    return None


def card_claim_problems(t, pages, read, lesson_numbers):
    """What is false in one card's first-use claim. pages: labneeds.course_pages; read(rel) -> page text;
    lesson_numbers: every 'Lesson N.M' and 'Mission N' the course has."""
    out = []
    order = [p[0] for p in pages]
    for n in re.findall(r'\bLessons? ((?:(?:\d{1,2}|[A-C])\.\d{1,2}(?:, | and | to | or |,? and )?)+)', t['use']):
        for x in re.findall(r'(?:\d{1,2}|[A-C])\.\d{1,2}', n):
            if 'Lesson ' + x not in lesson_numbers:
                out.append('use names Lesson %s, which the course does not have' % x)
    for x in re.findall(r'\bMissions? (\d{1,2}|[A-C])\b', t['use']):
        if 'Mission ' + x not in lesson_numbers:
            out.append('use names Mission %s, which the course does not have' % x)
    if t['id'] in NO_HANDS:
        if t.get('hands') or t.get('handsMatch'):
            out.append('in NO_HANDS but has a hands-on spot: take it out of NO_HANDS')
        return out
    if t.get('first') not in order:
        return out + ['first page %r is not a lesson or Mission' % t.get('first')]
    if not t.get('hands') or not t.get('handsMatch'):
        return out + ['no hands-on spot ("hands" and "handsMatch")']
    rel = pages[order.index(t['first'])][2]
    region = hands_region(read(rel), t['hands'])
    if region is None:
        return out + ['%s has no %r' % (rel, t['hands'])]
    if not re.search(t['handsMatch'], region):
        out.append('%r in %s does not contain %r' % (t['hands'], rel, t['handsMatch']))
    elif not (t['hands'].startswith(('Try it Part ', 'Hands-on')) or t['hands'] == 'Your tasks'):
        code = '\n'.join(re.findall(r'```.*?```', region, re.S))
        if not re.search(t['handsMatch'], code):
            out.append('%r in %s names the tool only in prose, not in a command the learner runs' % (t['hands'], rel))
    num = page_number(rel)
    pat = r'\b' + re.escape(num).replace('Lesson\\ ', r'Lessons?\ ').replace('Mission\\ ', r'Missions?\ ') + r'\b'
    if not re.search(pat, t['use']) and not re.search(r'\b%s of %s\b' % (r'Part \d+', re.escape(num)), t['use']):
        out.append('use does not name its first page, %s' % num)
    pm = re.fullmatch(r'Try it Part (\d+)', t['hands'])
    if pm and not re.search(r'\bParts? %s\b' % pm.group(1), t['use']):
        out.append('use does not name Part %s, the hands-on spot' % pm.group(1))
    return out


def course_path():
    return os.path.join(L.COURSE, build.COURSE_JS_REL)


class AppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(course_path(), 'rb') as f:
            cls.raw = f.read()
        cls.text = cls.raw.decode('utf-8')
        cls.course = None
        if cls.text.startswith(build.COURSE_JS_PREFIX) and cls.text.endswith(';\r\n'):
            cls.course = json.loads(cls.text[len(build.COURSE_JS_PREFIX):-3])
        cls.cur, _ = L.load_map()
        cls.modules = [m for part in (cls.course or {}).get('parts', []) for m in part['modules']]
        raw = open(os.path.join(L.COURSE, build.DATA_REL), encoding='utf-8').read()
        cls.docs = json.loads(raw[len(build.PREFIX):raw.rindex(';')])['docs']

    @staticmethod
    def course_json():
        with open(course_path(), encoding='utf-8', newline='') as f:
            text = f.read()
        return json.loads(text[len(build.COURSE_JS_PREFIX):-3])

    def test_01_framing(self):
        self.assertTrue(self.text.startswith(build.COURSE_JS_PREFIX), 'missing "const COURSE_V3 = " prefix')
        self.assertTrue(self.text.endswith(';\r\n'), 'must end with ";" + CRLF')
        self.assertEqual(self.text.count('\n'), 1, 'must be exactly one line')
        self.assertNotIn(L.EM_DASH, self.text)
        self.assertIsNotNone(self.course)
        # S4 (replaces S1's "quizzes stay empty until S4"): quizzes and module tests are exactly the validated
        # source files, and nothing else rides along.
        b = build.Build()
        self.assertEqual(b.problems, [])
        self.assertEqual(self.course['quizzes'], b.quizzes, 'course-v3.js quizzes != the .quiz.json files')
        for key, name in (('test', 'questions'), ('testEvidence', 'evidence'), ('testRevised', 'revised'), ('testReview', 'review')):
            self.assertEqual({m['number']: m[key] for m in self.modules if key in m},
                             {n: t[name] for n, t in b.tests.items() if name in t}, 'module tests != the module-test.json files: ' + name)
        self.assertEqual(set(self.course), {'version', 'map_version', 'course_map', 'parts', 'quizzes', 'glossary', 'lab',
                                            'tracks', 'marks', 'secplus', 'checkpoints', 'exammaps', 'release', 'cases',
                                            'abilities'})   # P5: tracks (and prereq_marks.json), Security+ map, checkpoints; G: exam maps; MF-261: release; MF-269: abilities page
        self.assertEqual(self.course['release'], build.release_info(), 'the app names another release than build/release.json')
        self.assertEqual(self.course['cases'], b.cases, 'course-v3.js cases != _authoring/cases')
        self.assertEqual(self.course['checkpoints'], b.checkpoints, 'course-v3.js checkpoints != the checkpoint files')

    def test_02_current(self):
        b = build.Build()
        b.generate()
        self.assertEqual(b.problems, [])
        self.assertEqual(self.raw, b.course_js.encode('utf-8'), 'course-v3.js is stale: run build.py')

    def test_03_matches_map(self):
        self.assertEqual([p['title'] for p in self.course['parts']], [p['title'] for p in self.cur['parts']])
        for part in self.course['parts']:
            for m in part['modules']:
                self.assertEqual(m['level'], part['level'], 'module %s level' % m['number'])
        self.assertEqual(len(self.modules), EXPECT_MODULES)
        self.assertEqual(len(self.cur['modules']), EXPECT_MODULES)
        got = [(m['number'], m['slug'], m['title']) for m in self.modules]
        want = [(m['number'], m['slug'], m['title']) for m in self.cur['modules']]
        self.assertEqual(got, want, 'modules differ from the map (set or order)')
        for cm, mm in zip(self.modules, self.cur['modules']):
            self.assertEqual([p['title'] for p in self.course['parts'] if cm in p['modules']], [mm['part']])
            self.assertEqual([(l['slug'], l['number']) for l in cm['lessons']],
                             [(l['slug'], l['number']) for l in mm['lessons']], 'module %s lessons' % cm['number'])
            self.assertEqual(cm['mission']['title'], mm['mission']['title'])
        n = sum(len(m['lessons']) for m in self.modules)
        self.assertEqual(n, EXPECT_LESSONS)
        slugs = [l['slug'] for m in self.modules for l in m['lessons']]
        self.assertEqual(len(slugs), len(set(slugs)), 'duplicate lesson slug')

    def test_04_lesson_fields(self):
        for m in self.modules:
            for l in m['lessons']:
                self.assertIn(l['status'], L.STATUSES, l['slug'])
                self.assertIsInstance(l['minutes'], int, l['slug'])
                self.assertTrue(l['concepts'], '%s: no concepts' % l['slug'])
                self.assertTrue(l['title'], l['slug'])

    def test_05_doc_keys_exist(self):
        keys = [self.course['course_map'], self.course['abilities']]
        for m in self.modules:
            keys += [m['overview'], m['mission']['doc']] + [l['doc'] for l in m['lessons']]
        missing = [k for k in keys if k is None or k not in self.docs]
        self.assertEqual(missing, [], 'doc keys missing from academy-data.js')

    def test_05b_hand_written_pages_are_docs(self):
        # P7F (November 22, 2026): every .md under build.HAND_ROOTS is a doc in academy-data.js (build.py adds new ones),
        # so a new reference page can't be linked from another page yet be missing from the app
        missing = []
        for root in build.HAND_ROOTS:
            for dirpath, _d, files in os.walk(os.path.join(build.ROOT, root)):
                for name in files:
                    if name.endswith('.md'):
                        rel = os.path.relpath(os.path.join(dirpath, name), build.ROOT).replace(os.sep, '/')
                        if rel[:-3] + '.html' not in self.docs:
                            missing.append(rel)
        self.assertEqual(missing, [], 'hand-written pages missing from academy-data.js')

    def test_06_overview_and_mission_order(self):
        for m in self.modules:
            self.assertTrue(m['overview'].endswith('/00_Module_overview.html'), m['number'])
            mdoc = m['mission']['doc']
            self.assertTrue(mdoc.endswith('/99_Mission.html'), m['number'])
            folder = mdoc.rsplit('/', 1)[0]
            self.assertEqual(m['overview'].rsplit('/', 1)[0], folder, 'module %s overview folder' % m['number'])
            for l in m['lessons']:
                self.assertEqual(l['doc'].rsplit('/', 1)[0], folder, l['slug'])
            # the module ends in its Mission: the last lesson's Next goes to it, the overview links it
            last = self.docs[m['lessons'][-1]['doc']]['text']
            self.assertIn('Next: [%s](99_Mission.md)' % m['mission']['title'], last, 'module %s last lesson' % m['number'])
            for l in m['lessons'][:-1]:
                self.assertNotIn('](99_Mission.md)', self.docs[l['doc']]['text'], l['slug'])
            self.assertIn('(99_Mission.md)', self.docs[m['overview']]['text'], 'module %s overview' % m['number'])

    def test_07_seeded(self):
        for m in self.modules:
            path = os.path.join(L.LESSONS_DIR, L.mission_source_rel(next(x for x in self.cur['modules'] if x['number'] == m['number'])))
            with open(path, encoding='utf-8') as f:
                want = build.SEED_MARK in f.read()
            self.assertIs(m['mission']['seeded'], want, 'module %s seeded' % m['number'])

    def test_08_manifest(self):
        man = json.load(open(os.path.join(L.COURSE, build.MANIFEST_REL), encoding='utf-8'))
        self.assertEqual(man.get(build.COURSE_JS_REL), hashlib.sha256(self.raw).hexdigest())

    def test_09_node_smoke(self):
        node = shutil.which('node')
        self.assertIsNotNone(node, 'node not found')
        js = r"""
const fs = require('fs'), vm = require('vm');
const ctx = {}; vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[1], 'utf8') + ';this.C = COURSE_V3;', ctx);
const C = ctx.C, mods = C.parts.flatMap(p => p.modules), lessons = mods.flatMap(m => m.lessons);
const bad = mods.filter(m => !m.overview || !m.mission || !m.mission.doc || !m.lessons.length).map(m => m.number);
console.log(JSON.stringify({modules: mods.length, lessons: lessons.length, bad, quizzes: Object.keys(C.quizzes).length,
  tests: mods.filter(m => Array.isArray(m.test) && m.test.length).length, seeded: mods.filter(m => m.mission.seeded).length}));
"""
        r = subprocess.run([node, '-e', js, course_path()], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        seeded = sum(1 for m in self.modules if m['mission']['seeded'])
        b = build.Build()
        self.assertEqual(out, {'modules': EXPECT_MODULES, 'lessons': EXPECT_LESSONS, 'bad': [], 'quizzes': len(b.quizzes),
                               'tests': len(b.tests), 'seeded': seeded})

    # ------------------------------------------------------------ Phase 3 S2: the app shell
    APP_SHELL = ['App/app.js', 'App/app.css', 'Start_Here.html', 'Read_Me_First.txt',
                 'LICENSE', 'LICENSE-CONTENT.txt', 'THIRD-PARTY-NOTICES.md', 'README.md',
                 'index.html', '.nojekyll']   # GitHub Pages entry page and its no-Jekyll marker

    def test_10g_pages_entry(self):
        """GitHub Pages serves the repo root: index.html must send visitors to Start_Here.html, and .nojekyll must
        stay (without it the Pages Jekyll build fails, as it did on the first push of index.html)."""
        html = self.read_course('index.html').decode('utf-8')
        self.assertIn('url=Start_Here.html', html, 'index.html does not redirect to Start_Here.html')
        self.assertIn('href="Start_Here.html"', html, 'index.html has no plain link to Start_Here.html')
        self.assertTrue(os.path.isfile(os.path.join(L.COURSE, '.nojekyll')), '.nojekyll is missing')

    def read_course(self, rel):
        with open(os.path.join(L.COURSE, rel), 'rb') as f:
            return f.read()

    def test_10_app_files(self):
        man = json.load(open(os.path.join(L.COURSE, build.MANIFEST_REL), encoding='utf-8'))
        for rel in self.APP_SHELL:
            self.assertIn(rel, build.APP_FILES, '%s not hashed by build.py' % rel)
            raw = self.read_course(rel)
            self.assertNotIn(L.EM_DASH, raw.decode('utf-8'), '%s contains an em dash' % rel)
            self.assertEqual(man.get(rel), hashlib.sha256(raw).hexdigest(), '%s manifest hash' % rel)

    def test_10b_launcher_marker(self):
        """S5 M3 fix: Northstar Mission Academy.exe accepts the course folder only if the paths it checks exist
        (it looks for Start_Here.html, App, a marker script in App, and My_Work). S2b removed its old marker
        07_App/academy.js and broke it; the marker was patched to app.js. Reads the exe's UTF-16 strings; every path must exist."""
        exe = 'Northstar Mission Academy.exe'
        self.assertIn(exe, build.APP_FILES, 'exe not hashed by build.py')
        man = json.load(open(os.path.join(L.COURSE, build.MANIFEST_REL), encoding='utf-8'))
        raw = self.read_course(exe)
        self.assertEqual(man.get(exe), hashlib.sha256(raw).hexdigest(), 'exe manifest hash')
        # December 11, 2026: {3,} (was {4,}) so the 3-letter folder name App is read; same four paths, same order
        words = [w.decode('utf-16-le') for w in re.findall(rb'(?:[\x20-\x7e]\x00){3,}', raw)]
        i = words.index('Start_Here.html')
        self.assertEqual(words[i:i + 4], ['Start_Here.html', 'App', 'app.js', 'My_Work'])
        for rel in ('Start_Here.html', 'App', 'App/app.js', 'My_Work'):
            self.assertTrue(os.path.exists(os.path.join(L.COURSE, rel)), 'launcher needs %s' % rel)
        self.assertNotIn('academy.js', words)

    def test_10e_content_security_policy(self):
        """December 11, 2026 security pass: Start_Here.html's policy loads scripts only from the course files (no inline or
        eval), sends nothing over the network, and loads images only from the course or embedded data."""
        page = self.read_course('Start_Here.html').decode('utf-8')
        m = re.findall(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', page)
        self.assertEqual(len(m), 1, 'exactly one policy')
        rules = dict((d.strip().split(' ', 1) + [''])[:2] for d in m[0].split(';') if d.strip())
        self.assertEqual(rules.get('default-src'), "'none'")
        self.assertEqual(rules.get('script-src'), "'self'")
        self.assertEqual(rules.get('connect-src'), "'none'")
        self.assertEqual(rules.get('object-src'), "'none'")
        self.assertEqual(rules.get('frame-src'), "'none'")
        self.assertEqual(rules.get('form-action'), "'none'")
        # file: as well: opened by double click, 'self' is a file address, and Firefox then refuses <base href="App/">, looks
        # for every script one folder too high and never starts the course (SC-BR-1, seen in Firefox 155, 160 and 162).
        self.assertEqual(rules.get('base-uri'), "'self' file:")
        self.assertEqual(rules.get('img-src'), "'self' data:")
        self.assertNotIn('<script>', page.replace(' ', ''), 'no inline script')
        self.assertIsNone(re.search(r'\son[a-z]+=', page), 'no inline event handler')

    def test_10e2_base_works_from_a_file_in_every_page(self):
        """SC-BR-1: any page of the course with a <base> and a base-uri rule must allow file:, or Firefox does not start it."""
        pages = [n for n in os.listdir(L.COURSE) if n.endswith('.html')]
        pages += ['App/' + n for n in os.listdir(os.path.join(L.COURSE, 'App')) if n.endswith('.html')]
        self.assertIn('Start_Here.html', pages)
        for name in pages:
            page = self.read_course(name).decode('utf-8')
            rule = re.search(r'base-uri ([^;"]*)', page)
            if '<base ' in page and rule:
                self.assertIn('file:', rule.group(1).split(), name + ' does not start in Firefox when it is opened as a file')

    def test_10e3_closed_sections_are_printed(self):
        """SC-BR-9: a closed section is hidden="until-found", which hides its text by content-visibility and not by display.
        The print rule must lift both, or a printed lesson holds empty boxes."""
        css = self.read_course('App/app.css').decode('utf-8')
        rules = [m.group(1) for block in re.findall(r'@media print \{(.*?)\n\}', css, re.S) for m in re.finditer(r'\.fold-body\[hidden\] \{([^}]*)\}', block)]
        self.assertEqual(len(rules), 1)
        for need in ('display: block !important', 'content-visibility: visible !important'):
            self.assertIn(need, rules[0])
        # MF-90: closed answers are left out on purpose, and the paper says so beside each of them
        self.assertRegex(css, r'@media print \{ #content details:not\(\[open\]\) > summary::after \{ content: "[^"]*not printed')

    def test_10e5_styles_from_the_browser_check(self):
        """SC-BR-3, 6, 7, 8, 10, 13, 14, 15: what the run in Firefox, WebKit and Chromium of January 1, 2027 found in app.css."""
        css = self.read_course('App/app.css').decode('utf-8')
        for name, need in (('SC-BR-3 menu bar hides the focus', 'html { scroll-padding-top: 4.5em; }'),
                           ('SC-BR-6 questions wider than their box', '.quiz .qitem, .wu-group { min-width: 0;'),
                           ('SC-BR-6 long badge', '.qitem .badge { white-space: normal; }'),
                           ('SC-BR-7 search box', '.topbar form label { flex: 1 1 0; min-width: 0; }'),
                           ('SC-BR-8 logo', '.home-logo img { background: #121a23; forced-color-adjust: none;'),
                           ('SC-BR-8 current group', '.navgroup:not(.current) .navgroup-btn { border-bottom-color: Canvas; }'),
                           ('SC-BR-14 placeholder', '::placeholder { color: var(--muted); opacity: 1; }'),
                           ('SC-BR-15 zoom on an iPhone', 'font-size: max(16px, 1em);')):
            self.assertIn(need, css, name)
        self.assertRegex(css, r'@media print \{\s*html:root, html:root\[data-theme\][^{]*\{[^}]*--ink: #1c2733', 'SC-BR-10: dark ink on paper in every theme')
        self.assertRegex(css, r'ol\.lessons \.meta a[^{]*\.doclist li > a ~ a[^{]*\{ text-decoration: underline', 'SC-BR-13')

        def lum(h):
            c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
            c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
            return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]

        def ratio(a, b):
            la, lb = sorted((lum(a), lum(b)), reverse=True)
            return (la + 0.05) / (lb + 0.05)
        for sel in (':root', 'html[data-theme="light"]', 'html[data-theme="sepia"]'):
            t = {}
            for m in re.finditer(r'^' + re.escape(sel) + r' \{([^}]*)\}', css, re.M):
                t.update(re.findall(r'--([a-z-]+):\s*(#[0-9a-fA-F]{6})', m.group(1)))
            for bg in ('field', 'card', 'card-alt', 'paper'):
                self.assertGreaterEqual(ratio(t['field-line'], t[bg]), 3, 'SC-BR-14: %s field border on --%s' % (sel, bg))
            self.assertGreaterEqual(ratio(t['muted'], t['field']), 4.5, 'SC-BR-14: %s placeholder' % sel)
        self.assertGreaterEqual(ratio('#8cc4ea', '#0b1219'), 3, 'SC-BR-14: focus ring in the top bar')

    def test_10e4_read_me_names_the_browsers(self):
        """MF-1505: both start texts say which browsers can save into the course folder."""
        for name in ('README.md', 'Read_Me_First.txt'):
            text = ' '.join(self.read_course(name).decode('utf-8').split())
            for need in ('Only they can save your work into the course folder', 'Firefox and Safari work too', 'Export progress file'):
                self.assertIn(need, text, name)

    def test_10f_doc_html_is_inert(self):
        """December 11, 2026 security pass: every page in academy-data.js is shown with innerHTML, so its HTML must hold no
        active content: no script, iframe, object, embed, form or style element, no on* attribute, links only to https,
        a page in the course or an anchor, and images only from the course or embedded raster/SVG data with no script."""
        import base64
        from html.parser import HTMLParser
        raw = self.read_course(build.DATA_REL).decode('utf-8')
        docs = json.loads(raw[len(build.PREFIX):-3])['docs']
        problems = []

        class Check(HTMLParser):
            def handle_starttag(self, tag, attrs):
                if tag in ('script', 'iframe', 'object', 'embed', 'form', 'style', 'base', 'meta', 'link'):
                    problems.append((key, '<%s>' % tag))
                for name, val in attrs:
                    val = val or ''
                    if name.startswith('on'):
                        problems.append((key, name))
                    elif name == 'href' and re.match(r'[a-zA-Z][a-zA-Z0-9+.-]*:', val) and not val.startswith('https://'):
                        problems.append((key, 'href ' + val[:40]))
                    elif name == 'src' and re.match(r'[a-zA-Z][a-zA-Z0-9+.-]*:', val):
                        m = re.match(r'data:image/(png|svg\+xml);base64,([A-Za-z0-9+/=]+)$', val)
                        if not m:
                            problems.append((key, 'src ' + val[:40]))
                        elif m.group(1) == 'svg+xml' and re.search(r'<script|\son[a-z]+\s*=|javascript:|<foreignObject',
                                                                   base64.b64decode(m.group(2)).decode('utf-8', 'replace'), re.I):
                            problems.append((key, 'active SVG'))
        for key, d in docs.items():
            Check().feed(d.get('html') or '')
        self.assertEqual(problems, [])
        self.assertGreater(len(docs), 300)

    def test_10c_brand_icons(self):
        """S5 M3b: the Northstar Research logo is wired in. The favicon and header mark are hashed by build.py and
        referenced by Start_Here.html; the favicon is a 7-image PNG icon; every image of
        _authoring/brand/northstar-exe.ico sits inside the launcher exe (its icon resources)."""
        import struct
        page = self.read_course('Start_Here.html').decode('utf-8')
        for rel, ref in (('App/assets/northstar.ico', 'href="assets/northstar.ico"'),
                         ('App/assets/northstar-mark.png', 'src="assets/northstar-mark.png"')):
            self.assertIn(rel, build.APP_FILES, '%s not hashed by build.py' % rel)
            self.assertIn(ref, page, 'Start_Here.html does not use %s' % rel)
        self.assertEqual(self.read_course('App/assets/northstar-mark.png')[:8], b'\x89PNG\r\n\x1a\n')
        self.assertIn('App/assets/northstar-logo.png', build.APP_FILES, 'full logo not hashed by build.py')
        self.assertIn('src="assets/northstar-logo.png"', self.read_course('App/app.js').decode('utf-8'),
                      'home page does not show the full logo')
        self.assertEqual(self.read_course('App/assets/northstar-logo.png')[:8], b'\x89PNG\r\n\x1a\n')
        def images(raw):
            n = struct.unpack('<HHH', raw[:6])[2]
            out = []
            for i in range(n):
                size, off = struct.unpack('<II', raw[14 + 16 * i:22 + 16 * i])
                out.append(raw[off:off + size])
            return out
        fav = images(self.read_course('App/assets/northstar.ico'))
        self.assertEqual(len(fav), 7, 'favicon should hold 7 sizes')
        self.assertTrue(all(i[:8] == b'\x89PNG\r\n\x1a\n' for i in fav), 'favicon images must be PNG')
        exe = self.read_course('Northstar Mission Academy.exe')
        src = images(self.read_course('_authoring/brand/northstar-exe.ico'))
        self.assertEqual(len(src), 7)
        for img in src:
            self.assertTrue(img in exe, 'an icon image of northstar-exe.ico is missing from the exe')

    def test_11_page(self):
        page = self.read_course('Start_Here.html').decode('utf-8')
        self.assertIn('<base href="App/">', page)
        # December 18, 2026: the app files carry a cache key, name?v=<first 12 hex of the file's SHA-256> (build.py
        # cache_tag); the same four scripts and one style sheet, and each key must match the file on disk
        def untag(ref):
            name, _q, ver = ref.partition('?v=')
            if name in build.CACHE_TAGGED:
                with open(os.path.join(L.COURSE, 'App', name), 'rb') as f:
                    want = hashlib.sha256(f.read()).hexdigest()[:build.CACHE_TAG_LEN]
                self.assertEqual(ver, want, 'stale cache key on %s in Start_Here.html (run build.py)' % name)
            else:
                self.assertEqual(_q, '', 'only the app files take a cache key: %s' % ref)
            return name
        self.assertEqual([untag(s) for s in re.findall(r'<script\b[^>]*\bsrc="([^"]+)"', page)],
                         ['academy-data.js', 'course-v3.js', 'Local/pc-readiness.js', 'app.js'], 'page must load these four scripts only')
        self.assertEqual(len(re.findall(r'<script\b', page)), 4, 'no inline scripts')
        self.assertEqual([untag(s) for s in re.findall(r'<link rel="stylesheet" href="([^"]+)"', page)], ['app.css'])
        for ref in re.findall(r'(?:href|src)="([^"#:?]+)(?:\?v=[0-9a-f]+)?"', page):
            if ref in ('App/', 'Local/pc-readiness.js'):
                continue   # base; the launcher writes the PC report on each start
            target = os.path.normpath(os.path.join(L.COURSE, 'App', ref))
            self.assertTrue(os.path.exists(target), 'page links a missing file: %s' % ref)
        modules = [m for m in self.modules if m['number'].isdigit()]
        electives = [m for m in self.modules if not m['number'].isdigit()]
        lessons = sum(len(m['lessons']) for m in self.modules)
        missions = sum(1 for m in self.modules if m['mission']['doc'])
        head = '%d MODULES, %d ELECTIVES, %d LESSONS, %d MISSIONS' % (len(modules), len(electives), lessons, missions)
        self.assertIn(head, page, 'header counts do not match the course')
        self.assertNotIn('LEGACY', page.upper().replace('LEGACY_', ''))
        self.assertEqual(re.findall(r'data-nav="([^"]+)"', page),
                         ['home', 'tracks', 'exams', 'cases', 'flashcards', 'lab', 'portfolio', 'progress', 'library', 'glossary', 'stuck'])
        # December 23, 2026: the same links, in four groups; each group is a button that controls its own links
        groups = re.findall(r'<span class="navgroup" role="group" aria-label="([^"]+)"><button type="button" class="navgroup-btn" data-navgroup '
                            r'aria-expanded="false" aria-controls="([^"]+)">([^<]+)<span class="navchev" aria-hidden="true"></span></button>'
                            r'<span class="navgroup-name" aria-hidden="true">([^<]+)</span><span class="navgroup-links" id="([^"]+)">(.*?)</span></span>', page)
        self.assertEqual([(g[0], re.findall(r'data-nav="([^"]+)"', g[5])) for g in groups],
                         [('Learn', ['home', 'tracks', 'exams']), ('Practice', ['cases', 'flashcards', 'lab']),
                          ('My work', ['portfolio', 'progress']), ('Reference', ['library', 'glossary', 'stuck'])])
        # January 1, 2027 (MF-73): the page holds the app's own menu, label for label, and Read_Me_First names it
        js = self.read_course('App/app.js').decode('utf-8')
        app = re.search(r'const NAV_GROUPS = \[(.*?)\n  \];', js, re.S).group(1)
        links = re.findall(r'<a href="#([^"]+)" data-nav="([^"]+)">([^<]+)</a>', page)
        self.assertEqual([(a, c.replace('&amp;', '&')) for a, b, c in links if a == b], re.findall(r"\['([a-z]+)', '([^']+)'\]", app))
        self.assertIn('Learn (Roadmap, Role tracks, Exam maps)', self.read_course('Read_Me_First.txt').decode('utf-8'))
        for g in groups:
            self.assertEqual((g[0], g[1]), (g[2], g[4]))
            self.assertEqual(g[2], g[3])
        self.assertNotIn('simulation', page.lower(), 'Simulations tab is dropped (note N4)')
        for name in ('Start_Here.html', 'App', 'My_Work'):   # the launcher checks these names
            self.assertTrue(os.path.exists(os.path.join(L.COURSE, name)), name)

    def test_12_no_word_cutting(self):
        css = self.read_course('App/app.css').decode('utf-8')
        body = re.search(r'html, body \{([^}]*)\}', css)
        self.assertIsNotNone(body, 'app.css must style html, body')
        for rule in ('overflow-wrap: normal', 'word-break: normal', 'hyphens: none'):
            self.assertIn(rule, body.group(1), 'N1: %s' % rule)
        for bad in ('break-all', 'break-word', 'anywhere', 'hyphens: auto', 'hyphens:auto'):
            self.assertNotIn(bad, css, 'N1: app.css must not cut words (%s)' % bad)

    def test_13_glossary_and_lab(self):
        b = build.Build()
        b.generate()
        want = b.glossary()
        self.assertEqual(self.course['glossary'], want, 'glossary is not every lesson Key terms list')
        self.assertGreater(len(want), len(self.cur['modules']) * 10)
        terms = [r[0].lower() for r in want]
        self.assertEqual(len(terms), len(set(terms)), 'duplicate glossary term')
        slugs = {l['slug'] for m in self.modules for l in m['lessons']}
        for term, definition, slug in want:
            self.assertIn(slug, slugs)
            self.assertTrue(term.strip() and definition.strip(), slug)
        for m in self.modules:   # every written lesson contributes at least one card
            for l in m['lessons']:
                self.assertTrue(any(r[2] == l['slug'] for r in want), '%s has no key terms' % l['slug'])
        lab = self.course['lab']
        src = json.load(open(build.LAB_TOOLS, encoding='utf-8'))
        self.assertEqual(lab['setupDoc'], src['setupDoc'])
        needs = json.load(open(build.COMPUTER_NEEDS, encoding='utf-8'))['check']   # MF-167: the PC check's figures
        self.assertEqual(lab['check'], needs)
        self.assertEqual([c['id'] for c in needs], ['wsl', 'guest', 'win11', 'onion', 'domain', 'siem', 'three'])
        for c in needs:
            self.assertTrue(c['fits'] > (c['tight'] or 0) and c['disk'] > 0, c)
        self.assertEqual([t['id'] for t in lab['tools']], [t['id'] for t in src['tools']])
        self.assertIn(lab['setupDoc'], self.docs)
        ids = [t['id'] for t in lab['tools']]
        self.assertEqual(len(ids), len(set(ids)), 'duplicate lab tool id')
        for t in lab['tools']:
            self.assertIn(t['doc'], self.docs, t['id'])
            self.assertIn(t['where'], ('host', 'guest', 'web'), t['id'])
            self.assertTrue(t['url'].startswith('https://') and t['setup'].startswith('https://'), t['id'])

    def test_13b_lab_packages_match_lessons(self):
        """Phase 4 P3: every package a lesson or Mission installs (labneeds.scan: apt, pip, Install-Module, wsl --install,
        curl | sh in code) is in the PC & lab setup data under the page that first installs it, and nothing else is; every
        curated platform and card names a real page whose text names the tool."""
        import labneeds as N
        src = json.load(open(build.LAB_TOOLS, encoding='utf-8'))
        pages = N.course_pages(L)
        order = [p[0] for p in pages]
        self.assertEqual(len(pages), EXPECT_LESSONS + EXPECT_MODULES, 'a lesson or Mission page is missing from the scan')
        found = N.scan(L.LESSONS_DIR, pages)
        self.assertGreaterEqual(len(found), 100, 'the install scan stopped finding the course installs')
        have = {(p['via'], p['name']): p for p in src['packages']}
        self.assertEqual(len(have), len(src['packages']), 'duplicate package in lab_tools.json')
        missing = sorted(set(found) - set(have))
        extra = sorted(set(have) - set(found))
        self.assertFalse(missing, 'installed by a lesson or Mission but not in the setup view: %s' % missing)
        self.assertFalse(extra, 'in the setup view but no lesson or Mission installs it: %s' % extra)
        for k, r in found.items():
            self.assertEqual((have[k]['first'], have[k]['module']), (r['first'], r['module']), 'first page for %s' % (k,))
        sources = {'ubuntu', 'mozilla', 'wazuh', 'zeek-obs', 'kali', 'pypi', 'psgallery', 'microsoft', 'ollama'}
        for p in src['packages']:
            self.assertIn(p['source'], sources, p['name'])
        lab = self.course['lab']
        self.assertEqual(lab['packages'], [{k: p[k] for k in ('via', 'name', 'first', 'module', 'source')} for p in src['packages']],
                         'course-v3.js lab packages are stale: run build.py')
        self.assertEqual([n['id'] for n in lab['needs']], [n['id'] for n in src['needs']], 'course-v3.js lab needs are stale')
        ids = {t['id'] for t in src['tools']}
        for n in src['needs'] + [t for t in src['tools'] if t.get('first')]:
            self.assertIn(n['first'], order, n['id'])
            with open(os.path.join(L.LESSONS_DIR, pages[order.index(n['first'])][2]), encoding='utf-8') as f:
                self.assertRegex(f.read(), n['match'], '%s: its first page does not name it' % n['id'])
        for n in src['needs']:
            self.assertTrue(n['name'].strip() and n['what'].strip(), n['id'])
            self.assertTrue(n['tool'] == '' or n['tool'] in ids, n['id'])
            self.assertTrue(n['url'] == '' or n['url'].startswith('https://'), n['id'])
        for t in src['tools']:
            self.assertTrue(t['use'].strip(), t['id'])

    def test_13c_every_card_claim_is_true(self):
        """Card pass (December 17, 2026): every PC & lab setup card leads to real hands-on use. Its "hands" spot (a
        Try it part, a Mission's Your tasks, a Hands-on section, or a worked example or section whose code runs the
        tool) exists on its first page and contains "handsMatch"; its "use" text names that page and part, and every
        lesson and Mission it names exists. Only NO_HANDS cards may lack a spot, and they say so and why. No card or
        setup page calls a course tool unused by lessons alone. Bad cards are refused (self-check)."""
        import labneeds as N
        src = json.load(open(build.LAB_TOOLS, encoding='utf-8'))
        pages = N.course_pages(L)
        cache = {}

        def read(rel):
            if rel not in cache:
                with open(os.path.join(L.LESSONS_DIR, rel), encoding='utf-8') as f:
                    cache[rel] = f.read()
            return cache[rel]
        numbers = {page_number(p[2]) for p in pages}
        self.assertGreaterEqual(len(numbers), EXPECT_LESSONS + EXPECT_MODULES - 1)
        ids = [t['id'] for t in src['tools']]
        self.assertFalse(set(NO_HANDS) - set(ids), 'NO_HANDS names a card that is gone')
        bad = {t['id']: card_claim_problems(t, pages, read, numbers) for t in src['tools']}
        bad = {k: v for k, v in bad.items() if v}
        self.assertFalse(bad, 'cards whose first-use claim is not true: %s' % bad)
        self.assertGreaterEqual(len([t for t in src['tools'] if t.get('hands')]), len(ids) - len(NO_HANDS))
        # NO_HANDS cards are honest about it: no first page, and AWS's card says why (a card was asked for).
        for k in NO_HANDS:
            t = src['tools'][ids.index(k)]
            if k == 'aws':
                self.assertEqual(t['first'], '', k)
                self.assertRegex(t['use'], r'card', k)
        # Wording: no card or setup page judges a course tool by lessons alone or calls it unused (AWS's honest
        # "not used" is the one exception, because its lab was dropped).
        for t in src['tools']:
            if t['id'] == 'aws':
                continue
            for k in ('use', 'limits', 'name'):
                self.assertNotRegex(t[k], UNUSED_WORDING, '%s %s' % (t['id'], k))
            md = os.path.join(L.COURSE, t['doc'][:-len('.html')] + '.md')
            with open(md, encoding='utf-8') as f:
                self.assertNotRegex(f.read(), UNUSED_WORDING, md)
        # Self-check: each kind of false claim is caught.
        good = dict(src['tools'][ids.index('autopsy')])
        self.assertEqual(card_claim_problems(good, pages, read, numbers), [])
        for change in ({'hands': 'Try it Part 99'}, {'handsMatch': 'NoSuchToolName'}, {'use': 'Lesson 17.4 Try it Part 6'},
                       {'use': 'Lesson 17.3 Try it Part 5'}, {'use': 'Lesson 17.3 Try it Part 6 and Lesson 17.99'},
                       {'first': 'no-such-page'}, {'hands': ''}):
            self.assertTrue(card_claim_problems(dict(good, **change), pages, read, numbers), change)
        prose = dict(src['tools'][ids.index('semgrep')], handsMatch='Semgrep rule')
        self.assertTrue(card_claim_problems(prose, pages, read, numbers), 'a tool named only in prose passed')
        self.assertTrue(card_claim_problems(dict(good, id='aws'), pages, read, numbers), 'a NO_HANDS card with a spot passed')
        self.assertRegex('No lesson needs this tool, so', UNUSED_WORDING)

    def test_14_every_view_renders(self):
        node = shutil.which('node')
        self.assertIsNotNone(node, 'node not found')
        # read by node itself: as an argument the script would pass Linux's limit of 128 KB for one argument
        js = os.path.join(HERE, 'app_render_check.js')
        r = subprocess.run([node, '-e', FROM_FILE, js, L.COURSE], capture_output=True, text=True, timeout=170)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        out = json.loads(r.stdout)
        for k in ('errors', 'badLinks', 'badDocs', 'lessonProblems', 'pure'):
            self.assertEqual(out[k], [], '%s: %s' % (k, out[k][:10]))
        c = out['counts']
        self.assertEqual((c['modules'], c['lessons']), (EXPECT_MODULES, EXPECT_LESSONS))
        self.assertEqual(c['rendered'], 2 * c['routes'], 'some routes did not render')
        self.assertGreaterEqual(c['routes'], 1 + EXPECT_MODULES * 2 + EXPECT_LESSONS * 2)
        self.assertEqual(c['glossary'], len(self.course['glossary']))
        self.assertLess(c['noMarks'], 20, 'key-term highlighting stopped working: %s' % out['noMarks'])
        self.assertGreater(c['searchPhishing'], 0)

    def test_14e_outputs_wait(self):
        """January 1, 2027 (MF-147): the app folds what Try it commands print (app_render_check.js tests the rule). Here: the
        folding still happens all over the course, and a mark that keeps a block open is spelled so that the app reads it."""
        js = os.path.join(HERE, 'app_render_check.js')
        r = subprocess.run([shutil.which('node'), '-e', FROM_FILE, js, L.COURSE], capture_output=True, text=True, timeout=170)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertGreater(json.loads(r.stdout)['counts']['outputFolds'], 4 * EXPECT_LESSONS)
        css = open(os.path.join(L.COURSE, 'App', 'app.css'), encoding='utf-8').read()
        hides = [x for x in re.findall(r'(?m)^.*details\.output[^{\n]*summary[^{\n]*\{[^}\n]*display:\s*none.*$', css)]
        self.assertEqual(len(hides), 1, hides)
        self.assertIn('@supports selector(::details-content)', hides[0], 'a browser that cannot open a fold on paper must print its title')
        marked = []
        for folder, _dirs, files in os.walk(os.path.join(L.COURSE, 'Lessons')):
            for name in files:
                if name.endswith('.md'):
                    with open(os.path.join(folder, name), encoding='utf-8') as f:
                        text = f.read()
                    for m in re.finditer(r'(?m)^ *```(\w* +\S[^\n]*?)\s*$', text):
                        self.assertEqual(m.group(1), 'text keep-open', '%s: the app does not know this mark' % name)
                        self.assertGreater(m.start(), text.index('\n## Try it'), '%s: only Try it parts fold, so the mark does nothing here' % name)
                        marked.append(name)
        self.assertLess(len(marked), 30, 'marks are for input the learner reads first: %s' % marked)

    def test_14b_saving_and_importing(self):
        """December 31, 2026: a folder save or an import never loses a text or brings a deleted one back unsaid
        (app_save_check.js, on a folder faked in memory). The buttons themselves are tested in app_dom_smoke.js."""
        node = shutil.which('node')
        self.assertIsNotNone(node, 'node not found')
        r = subprocess.run([node, os.path.join(HERE, 'app_save_check.js'), L.COURSE], capture_output=True, text=True, timeout=170)
        self.assertEqual(r.returncode, 0, '\n'.join(x for x in r.stdout.splitlines() if not x.startswith('PASS')) + r.stderr[-2000:])
        self.assertRegex(r.stdout, r'(?m)^(\d+) of \1 pass')
        self.assertGreaterEqual(r.stdout.count('PASS '), 163, 'a saving test was removed')

    def test_14d_export_check(self):
        """January 1, 2027 (MF-122 to MF-125): no key, password or claim the learner did not write leaves in a portfolio
        export, and every file in the folder is checked, blocked or named as not read (app_export_check.js)."""
        node = shutil.which('node')
        self.assertIsNotNone(node, 'node not found')
        r = subprocess.run([node, os.path.join(HERE, 'app_export_check.js'), L.COURSE], capture_output=True, text=True, encoding='utf-8', timeout=170)
        self.assertEqual(r.returncode, 0, '\n'.join(x for x in r.stdout.splitlines() if not x.startswith('PASS')) + r.stderr[-2000:])
        self.assertRegex(r.stdout, r'(?m)^(\d+) of \1 pass')
        self.assertGreaterEqual(r.stdout.count('PASS '), 850, 'an export test was removed')

    def test_14c_saved_places(self):
        """December 31, 2026 (MF-48): no hand-in box, table, write-up step, rubric line or lesson moves away from the work
        saved under it without a note (app_places.js), and the check itself notices an inserted and a renamed item."""
        node = shutil.which('node')
        self.assertIsNotNone(node, 'node not found')
        script = os.path.join(HERE, 'app_places.js')
        r = subprocess.run([node, script, L.COURSE], capture_output=True, text=True, timeout=170)
        self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-2000:])
        js = ("const {compare}=require(process.argv[1]);const a={'x, box 1':'A','x, box 2':'B'};"
              "const n=o=>{const d=compare(a,o);return d.bad.length+':'+d.added.length};"
              "console.log(n(a),n({'x, box 1':'New','x, box 2':'A','x, box 3':'B'}),n({'x, box 1':'A'}),n({...a,'x, box 3':'C'}))")
        r = subprocess.run([node, '-e', js, script], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.stdout.split(), ['0:0', '2:1', '1:0', '0:1'], r.stderr[-2000:])

    def test_15_read_me(self):
        text = self.read_course('Read_Me_First.txt').decode('utf-8')
        lessons = sum(len(m['lessons']) for m in self.modules)
        self.assertIn('%d modules and %d lessons' % (len(self.modules), lessons), text)
        self.assertNotIn('Simulations', text)
        self.assertIn('Start_Here.html', text)


    def test_16_my_work_folders(self):
        """S3: My_Work holds one hand-in folder per module (the Lessons folder name), README.md and templates, nothing else."""
        work = os.path.join(L.COURSE, 'My_Work')
        folders = [m['overview'].split('/')[1] for m in self.modules]
        self.assertEqual(len(set(folders)), len(self.modules))
        for m, f in zip(self.modules, folders):
            self.assertEqual(m['overview'], 'Lessons/%s/00_Module_overview.html' % f)
            self.assertTrue(os.path.isdir(os.path.join(L.COURSE, 'Lessons', f)), f)
        top = sorted(os.listdir(work))
        extra = sorted(x for x in set(top) - set(folders) - {'README.md', 'templates', 'progress.json', 'progress.previous.json'} if not x.startswith(('progress.before-clear-', 'progress.from-newer-copy-')))
        self.assertEqual(extra, [], 'not a module folder: %s' % extra)
        # every file the app makes in My_Work is a learner file for the package check, Git and the page about My_Work
        self.course_text = lambda rel: self.read_course(rel).decode('utf-8')
        made = ['before-clear', 'from-newer-copy']
        self.assertEqual(sorted(re.findall(r"_FILE = 'progress\.([a-z-]+)-'", self.course_text('App/app.js'))), made, 'the app makes another file: name it in verify.py, .gitignore and My_Work/README.md')
        rule = re.search(r"re\.fullmatch\(r'(My_Work/progress[^']*)'", self.course_text('_authoring/tools/phase1/verify.py')).group(1)
        for n in made:
            self.assertTrue(re.fullmatch(rule, 'My_Work/progress.%s-2027-01-02-2.json' % n), 'verify.py: ' + n)
            self.assertIn('My_Work/progress.%s-*.json' % n, self.course_text('.gitignore').split())
            self.assertEqual(self.course_text('My_Work/README.md').count('progress.%s-<date>.json' % n), 2)
        self.assertEqual(sorted(set(folders) - set(top)), [], 'module without a hand-in folder')
        man = json.loads(self.read_course('App/Verification/SHA256_Manifest.json'))
        for rel in ['My_Work/README.md'] + ['My_Work/%s/00_HAND_IN_HERE.txt' % f for f in folders]:
            self.assertIn(rel, man)
            self.assertEqual(man[rel], hashlib.sha256(self.read_course(rel)).hexdigest(), rel)
        for f in folders:
            text = self.read_course('My_Work/%s/00_HAND_IN_HERE.txt' % f).decode('utf-8')
            self.assertNotIn('\u2014', text)
            self.assertNotIn('never deletes or overwrites', text, 'MF-50: the app does write two pages there')
            self.assertIn('the app keeps your version', text)
        legacy = [r for r, _, fs in os.walk(work) for x in fs if x == 'practice-answers.md' or '02_Study' in r]
        self.assertEqual(legacy, [], 'legacy My_Work layout is back')

    # -------------------------------------------------------- Phase 5 steps 1 and 2 (added November 20, 2026)
    def phase5_fm(self):
        cur, lessons = L.load_map()
        fm, bodies = {}, {}
        for l in lessons:
            fm[l['slug']], bodies[l['slug']], _ = L.read_lesson(os.path.join(L.LESSONS_DIR, L.source_rel(l)))
        return cur, lessons, fm, bodies

    def test_17_role_tracks(self):
        """P5-1: every id in tracks.json is a real lesson, none twice, course order except for the lessons the track moves
        (Owner, January 1, 2027), every lesson that a lesson names under "Before you start" or in uses comes earlier
        unless prereq_marks.json marks it, all of Module 1 first (then all of Module 0 when a track takes it), at least
        50 lessons and no more minutes outside Module 0 than the track's limit, minutes in course-v3.js equal the sum of the lessons' minutes lines, the work
        role ids are Lesson 1.2's, and tracks.json is exactly what tracks_select.py chooses."""
        cur, lessons, fm, bodies = self.phase5_fm()
        with open(build.TRACKS, encoding='utf-8') as f:
            src = json.load(f)
        order = [l['slug'] for l in lessons]
        built = {t['id']: t for t in self.course['tracks']}
        import tracklib as T
        with open(T.MARKS_FILE, encoding='utf-8') as f:
            marks = json.load(f)['marks']
        by_number = {l['number']: l['slug'] for l in lessons}
        self.assertEqual([t['id'] for t in src['tracks']], ['soc', 'sysadmin', 'grc'])
        careers = bodies['careers']
        for t in src['tracks']:
            ls = t['lessons']
            self.assertEqual([s for s in ls if s not in order], [], '%s: unknown lesson ids' % t['id'])
            self.assertEqual(len(ls), len(set(ls)), '%s: a lesson listed twice' % t['id'])
            moved = {s for x in t['moved'] for s in x['lessons']}
            stay = [s for s in ls if s not in moved]
            self.assertEqual(stay, sorted(stay, key=order.index), '%s: not in course order' % t['id'])
            for i, s in enumerate(ls):
                for u in fm[s].get('uses') or []:
                    if u not in marks.get(s, {}):
                        self.assertIn(u, ls[:i], '%s: %s uses %s, which is not earlier' % (t['id'], s, u))
                for u in T.named_before(bodies[s], by_number):
                    if u != s and u not in marks.get(s, {}):
                        self.assertIn(u, ls[:i], '%s: %s needs %s, which is not earlier' % (t['id'], s, u))
            # All of Module 1 first, because the Mission of Module 0 needs the terminal Lesson 1.7 sets up, then all of
            # Module 0 when the track takes any of it. Module 0 sits outside the limit (Owner).
            m0 = [l['slug'] for m in cur['modules'] if m['number'] == '0' for l in m['lessons']]
            m1 = [l['slug'] for m in cur['modules'] if m['number'] == '1' for l in m['lessons']]
            self.assertTrue(m0 and m1)
            first = m1 + (m0 if set(m0) & set(ls) else [])
            self.assertEqual(ls[:len(first)], first, '%s: must start with all of Module 1, then Module 0 whole or absent' % t['id'])
            capped = [s for s in ls if s not in m0]
            self.assertGreaterEqual(len(capped), 50, t['id'])
            self.assertLessEqual(sum(int(fm[s]['minutes']) for s in capped), T.TRACK_LIMITS[t['id']], t['id'])
            if t['id'] == 'sysadmin':      # Owner's S6-4 answer: the sysadmin track takes Module 0 whole
                self.assertEqual([s for s in ls if s in m0], m0, 'sysadmin: Module 0 whole')
            # Without Module 0 (the button on the track page) no lesson may miss a lesson it needs.
            for s in capped:
                lack = [u for u in T.named_before(bodies[s], by_number) if u in m0 and u not in marks.get(s, {})]
                self.assertEqual(lack, [], '%s: %s needs Module 0, so it cannot be left out' % (t['id'], s))
            self.assertFalse({'minutes', 'count'} & set(t), '%s: minutes must not be typed in tracks.json' % t['id'])
            b = built[t['id']]
            self.assertEqual(b['lessons'], ls)
            self.assertEqual(b['count'], len(ls))
            self.assertEqual(b['minutes'], sum(int(fm[s]['minutes']) for s in ls), '%s: minutes != sum' % t['id'])
            for r in t['roles']:
                self.assertIn(r['id'], careers)
                self.assertIn(r['name'], careers)
            self.assertNotRegex(t['summary'], r'(?i)job[- ]ready|guarantee')
            empty = [m['number'] for m in cur['modules'] if not any(l['slug'] in ls for l in m['lessons'])]
            self.assertEqual([x['module'] for x in t['skipped']], empty)
            self.assertTrue(all(len(x['note']) >= 40 for x in t['skipped']))
            self.assertTrue(any(x['keep'] for x in t['missions']), '%s keeps no Mission' % t['id'])
        r = subprocess.run([sys.executable, os.path.join(HERE, 'tracks_select.py'), '--check'], capture_output=True,
                           text=True, timeout=120, cwd=HERE)
        self.assertEqual(r.returncode, 0, 'tracks.json is not what tracks_select.py chooses: ' + r.stdout[-500:])

    SECPLUS_ITEMS = {'1.1': 3, '1.2': 4, '1.3': 8, '2.1': 2, '2.2': 3, '2.3': 15, '2.4': 21, '2.5': 7, '2.6': 13,
                     '3.1': 3, '3.2': 5, '3.3': 8, '3.4': 10, '4.1': 17, '4.2': 6, '4.3': 5, '4.4': 8, '4.5': 11,
                     '4.6': 6, '4.7': 8, '4.8': 6, '5.1': 5, '5.2': 6, '5.3': 5, '5.4': 5, '5.5': 7, '5.6': 4}

    def test_18_secplus_map(self):
        """P5-2: every SY0-801 objective number appears exactly once with the item count of CompTIA's document
        (Document Version 2.0, 27 objectives, 201 top-level items); every item number appears once; every section named
        is a "## " heading of a real, written lesson; coverage words and notes follow the rule; the summary in
        course-v3.js matches a recount."""
        cur, lessons, fm, bodies = self.phase5_fm()
        with open(build.SECPLUS, encoding='utf-8') as f:
            src = json.load(f)
        self.assertIn('Document Version 2.0', src['document'])
        nums = [o['number'] for o in src['objectives']]
        self.assertEqual(sorted(nums), sorted(self.SECPLUS_ITEMS), 'objective numbers')
        self.assertEqual(len(nums), len(set(nums)), 'an objective listed twice')
        items = [it for o in src['objectives'] for it in o['items']]
        self.assertEqual({o['number']: len(o['items']) for o in src['objectives']}, self.SECPLUS_ITEMS)
        self.assertEqual(len(items), 201)
        self.assertEqual(len({it['number'] for it in items}), 201, 'an item number listed twice')
        heads = {s: set(re.findall(r'^## (.+?)\s*$', b.replace('\r\n', '\n'), re.M)) for s, b in bodies.items()}
        count = {'full': 0, 'partial': 0, 'none': 0}
        for it in items:
            count[it['coverage']] += 1
            self.assertEqual(it['coverage'] == 'none', not it['sections'], it['number'])
            if it['coverage'] != 'full':
                self.assertGreaterEqual(len(it.get('note', '')), 15, it['number'])
            for s in it['sections']:
                self.assertIn(s['lesson'], heads, '%s: unknown lesson %s' % (it['number'], s['lesson']))
                self.assertIn(s['section'], heads[s['lesson']], '%s: no section %s in %s' % (it['number'], s['section'], s['lesson']))
        built = self.course['secplus']['summary']
        self.assertEqual((built['full'], built['partial'], built['none'], built['items']),
                         (count['full'], count['partial'], count['none'], 201))
        notices = ' '.join(src['notices'])
        self.assertIn('not CompTIA material', notices)
        self.assertIn('SY0-701', notices)
        self.assertRegex(src['read'], r'^20\d\d-\d\d-\d\d$')
        self.assertNotIn(L.EM_DASH, json.dumps(src, ensure_ascii=False))

    def test_19_phase5_bad_data_fails(self):
        """P5: tracklib rejects each kind of bad data, and build.py itself fails (problems, nothing generated) when
        tracks.json or secplus_sy0-801.json is bad."""
        import tracklib as T
        cur, lessons, fm, bodies = self.phase5_fm()
        with open(build.TRACKS, encoding='utf-8') as f:
            good = json.load(f)
        with open(build.SECPLUS, encoding='utf-8') as f:
            sp = json.load(f)
        missions = {}
        for m in cur['modules']:
            with open(os.path.join(L.LESSONS_DIR, L.mission_source_rel(m)), encoding='utf-8') as f:
                missions[m['number']] = f.read().replace('\r\n', '\n')
        with open(T.MARKS_FILE, encoding='utf-8') as f:
            marks = json.load(f)
        with open(T.ABILITIES_FILE, encoding='utf-8') as f:
            abilities = {a['id']: a for a in json.load(f)['abilities']}
        capstones = {}
        for name in os.listdir(os.path.join(L.COURSE, 'Capstones')):
            if re.match(r'0[1-9]_.*\.md$', name):
                with open(os.path.join(L.COURSE, 'Capstones', name), encoding='utf-8') as f:
                    capstones[name[1]] = f.read().replace('\r\n', '\n')
        args = (cur['modules'], fm, missions, bodies['careers'], bodies, marks['marks'], capstones, abilities)
        self.assertEqual(T.check_marks(marks, cur['modules'], fm, bodies, missions), [])
        self.assertEqual(T.check(good, *args), [])
        self.assertEqual(T.check_secplus(sp, cur['modules'], bodies), [])

        def bad_track(change, expect):
            d = json.loads(json.dumps(good))
            change(d['tracks'][0])
            p = T.check(d, *args)
            self.assertTrue(any(expect in x for x in p), '%s not caught: %s' % (expect, p[:3]))
        bad_track(lambda t: t['lessons'].append('no-such-lesson'), 'unknown lesson id')
        bad_track(lambda t: t['lessons'].insert(8, t['lessons'][7]), 'listed twice')
        bad_track(lambda t: t['lessons'].reverse(), 'not in course order')
        bad_track(lambda t: t.__setitem__('minutes', 1), 'summed by the build')
        bad_track(lambda t: t['roles'].append({'id': 'XX-WRL-999', 'name': 'Invented'}), 'not named in Lesson 1.2')
        bad_track(lambda t: t['missions'][0].__setitem__('keep', not t['missions'][0]['keep']), 'missions do not match')
        bad_track(lambda t: t['skipped'].pop(), 'skipped-module notes')
        # January 1, 2027: the page's promise. A track without a lesson that one of its lessons needs fails, whichever one
        # it is, and so does one that puts it later. MF-4's own example is Lesson 3.9.
        by_number = {l['number']: l['slug'] for l in lessons}
        soc = good['tracks'][0]['lessons']
        needed = {u for s in soc for u in T.named_before(bodies[s], by_number) + (fm[s].get('uses') or [])
                  if u != s and u not in marks['marks'].get(s, {})}
        self.assertIn(by_number['3.9'], needed)
        self.assertGreater(len(needed), 40)
        for u in sorted(needed):
            bad_track(lambda t: t['lessons'].remove(u), '(%s), which is not earlier in the track' % u)
        bad_track(lambda t: t['lessons'].append(t['lessons'].pop(t['lessons'].index(by_number['3.9']))), 'is not earlier in the track')
        bad_track(lambda t: t.__setitem__('moved', []), 'not in course order')
        bad_track(lambda t: t['lessons'].extend(s for s in fm if s not in t['lessons']), 'the limit is')
        bad_track(lambda t: t['project'].__setitem__('capstone', '6'), 'which the track does not reach')
        bad_track(lambda t: t['abilities'].append('run-windows'), 'is not one that a Mission of this track shows')
        # An extra names what it needs beyond its track, so nobody meets that first inside the lesson.
        extra = next(x for t in self.course['tracks'] for x in t['extras'] if by_number['11.6'] in x['lessons'])
        self.assertIn(by_number['10.7'], extra['needs'])
        bad_track(lambda t: t['extras'].append({'lessons': [t['lessons'][0]], 'note': 'x'}), 'already in the track')
        for k in ('job', 'lacks', 'start'):
            bad_track(lambda t: t.pop(k), '"start" must' if k == 'start' else "no '%s' text" % k)

        def bad_marks(change, expect):
            d = json.loads(json.dumps(marks))
            change(d['marks'])
            p = T.check_marks(d, cur['modules'], fm, bodies, missions)
            self.assertTrue(any(expect in x for x in p), '%s not caught: %s' % (expect, p[:3]))
        page, other = next((a, b) for a, row in marks['marks'].items() for b, v in row.items() if v == 'recall')
        bad_marks(lambda m: m.__setitem__('no-such-page', {}), 'unknown page')
        bad_marks(lambda m: m[page].__setitem__(other, 'maybe'), 'mark must be one of')
        bad_marks(lambda m: m[page].__setitem__('no-such-lesson', 'helpful'), 'is not named under')
        bad_marks(lambda m: m[page].pop(other), 'is not marked recall')
        page, other = next((a, b) for a, row in marks['marks'].items() for b, v in row.items() if v == 'helpful')
        bad_marks(lambda m: m[page].__setitem__(other, 'recall'), 'has no reminder for it')

        def bad_map(change, expect):
            d = json.loads(json.dumps(sp))
            change(d)
            p = T.check_secplus(d, cur['modules'], bodies)
            self.assertTrue(any(expect in x for x in p), '%s not caught: %s' % (expect, p[:3]))
        bad_map(lambda d: d['objectives'].append(json.loads(json.dumps(d['objectives'][0]))), 'listed twice')
        bad_map(lambda d: d['objectives'][0]['items'][0]['sections'].append({'lesson': 'no-such-lesson', 'section': 'X'}), 'unknown lesson id')
        bad_map(lambda d: d['objectives'][0]['items'][0]['sections'].append({'lesson': 'careers', 'section': 'No such section'}), 'has no section')
        bad_map(lambda d: d['objectives'][0]['items'][0].__setitem__('coverage', 'mostly'), 'coverage must be one of')
        bad_map(lambda d: d['objectives'][0]['items'].pop(0), 'expected number')
        # build.py itself: one Build with a bad copy of each file
        top = tempfile.mkdtemp(prefix='northstar-p5-bad-', dir=os.path.expanduser('~'))
        old = (build.TRACKS, build.SECPLUS)
        try:
            d = json.loads(json.dumps(good))
            d['tracks'][1]['lessons'].append('no-such-lesson')
            s = json.loads(json.dumps(sp))
            s['objectives'][3]['items'][0]['sections'].append({'lesson': 'no-such-lesson', 'section': 'X'})
            build.TRACKS, build.SECPLUS = os.path.join(top, 'tracks.json'), os.path.join(top, 'secplus.json')
            for path, obj in ((build.TRACKS, d), (build.SECPLUS, s)):
                with open(path, 'w', encoding='utf-8') as f:
                    json.dump(obj, f)
            b = build.Build()
            self.assertTrue(any('tracks.json' in x and 'no-such-lesson' in x for x in b.problems), b.problems[:3])
            self.assertTrue(any('secplus' in x and 'no-such-lesson' in x for x in b.problems), b.problems[:3])
            self.assertEqual((b.tracks, b.secplus), ([], {}), 'bad data must not reach course-v3.js')
        finally:
            build.TRACKS, build.SECPLUS = old
            shutil.rmtree(top, ignore_errors=True)

    # ------------------------------------------------------------ Phase G: CySA+ CS0-004 and SC-200 maps
    # Item counts per objective: CySA+ from CompTIA's CS0-004 objectives document (Document Version 2.0, the top-level
    # headings under each objective); SC-200 from Microsoft's study guide, skills measured as of January 19, 2027.
    EXAM_ITEMS = {
        'cysa': {'1.1': 9, '1.2': 8, '1.3': 3, '1.4': 8, '1.5': 3, '1.6': 3, '2.1': 3, '2.2': 6, '2.3': 5, '2.4': 7,
                 '3.1': 3, '3.2': 7, '3.3': 20, '4.1': 7, '4.2': 8},
        'sc200': {'1.1': 11, '1.2': 4, '1.3': 7, '1.4': 5, '2.1': 10, '2.2': 4, '2.3': 3, '3.1': 6, '3.2': 4}}

    def test_19b_exam_maps(self):
        """Phase G: each exam map has the objective and item counts of its source; every section named is a "## "
        heading of a written lesson; the summary in course-v3.js matches a recount; the app renders each map with
        every item, a gap row per partial or none item and the notices, and links it from the Library card, the
        tracks page and the Security+ map."""
        import tracklib as T
        cur, lessons, fm, bodies = self.phase5_fm()
        heads = {s: set(re.findall(r'^## (.+?)\s*$', b.replace('\r\n', '\n'), re.M)) for s, b in bodies.items()}
        self.assertEqual(sorted(build.EXAM_MAPS), ['cysa', 'sc200'])
        self.assertEqual(sorted(self.course['exammaps']), ['cysa', 'sc200'])
        for key, want in self.EXAM_ITEMS.items():
            with open(build.EXAM_MAPS[key], encoding='utf-8') as f:
                src = json.load(f)
            self.assertEqual(T.check_exam_map(key, src, cur['modules'], bodies), [])
            self.assertEqual({o['number']: len(o['items']) for o in src['objectives']}, want, key)
            items = [it for o in src['objectives'] for it in o['items']]
            self.assertEqual(len({it['number'] for it in items}), len(items), key + ': an item number listed twice')
            count = {'full': 0, 'partial': 0, 'none': 0}
            for it in items:
                count[it['coverage']] += 1
                for s in it['sections']:
                    self.assertIn(s['section'], heads[s['lesson']], '%s %s' % (key, it['number']))
            built = self.course['exammaps'][key]['summary']
            self.assertEqual((built['full'], built['partial'], built['none'], built['items']),
                             (count['full'], count['partial'], count['none'], sum(want.values())), key)
            self.assertNotIn(L.EM_DASH, json.dumps(src, ensure_ascii=False))
        with open(build.EXAM_MAPS['cysa'], encoding='utf-8') as f:
            self.assertIn('Document Version 2.0', json.load(f)['document'])
        probe = (
            "const fs=require('fs'),vm=require('vm'),path=require('path');const root=process.argv[1];"
            "const ctx={console:console};vm.createContext(ctx);"
            "for(const f of ['App/academy-data.js','App/course-v3.js','App/app.js'])"
            "vm.runInContext(fs.readFileSync(path.join(root,f),'utf8'),ctx);"
            "vm.runInContext('this.__A=ACADEMY;this.__C=COURSE_V3;',ctx);const App=ctx.NorthstarApp;"
            "const idx=App.buildIndex(ctx.__C,ctx.__A);const c={idx:idx,A:ctx.__A,progress:App.emptyProgress(),ui:{},pc:null,now:0};"
            "const out={};for(const r of ['exam/cysa','exam/sc200','library','tracks','secplus','exam/nope'])"
            "{const x=App.renderRoute(c,'#'+r);out[r]={view:x.route.view,html:x.html};}console.log(JSON.stringify(out));")
        r = subprocess.run([shutil.which('node'), '-e', probe, L.COURSE], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        out = json.loads(r.stdout)
        self.assertEqual(out['exam/nope']['view'], 'notfound')
        for key in ('cysa', 'sc200'):
            S, h = self.course['exammaps'][key], out['exam/' + key]['html']
            self.assertEqual(out['exam/' + key]['view'], 'exam')
            items = [it for o in S['objectives'] for it in o['items']]
            self.assertEqual([it['number'] for it in items if '<td>%s</td>' % it['number'] not in h], [], key)
            gaps = h.split('<h2>Gaps</h2>')[1].split('</section>')[0]
            self.assertEqual(gaps.count('<tr><td>'), S['summary']['partial'] + S['summary']['none'], key)
            for n in S['notices']:
                self.assertIn(n.replace('&', '&amp;').replace("'", '&#39;'), h)
            for page in ('library', 'tracks', 'secplus'):
                self.assertIn('href="#exam/%s"' % key, out[page]['html'], '%s does not link %s' % (page, key))
        self.assertIn('40 to 45%', out['exam/sc200']['html'])
        self.assertIn('<td>34%</td>', out['exam/cysa']['html'])

    def test_19c_exam_map_bad_data_fails(self):
        """Phase G: check_exam_map rejects each kind of bad data, and build.py fails (problems, no exammaps in
        course-v3.js) when a map is bad."""
        import tracklib as T
        cur, lessons, fm, bodies = self.phase5_fm()
        maps = {}
        for key in build.EXAM_MAPS:
            with open(build.EXAM_MAPS[key], encoding='utf-8') as f:
                maps[key] = json.load(f)

        def bad(key, change, expect):
            d = json.loads(json.dumps(maps[key]))
            change(d)
            p = T.check_exam_map(key, d, cur['modules'], bodies)
            self.assertTrue(any(expect in x for x in p), '%s %s not caught: %s' % (key, expect, p[:3]))
        for key in ('cysa', 'sc200'):
            bad(key, lambda d: d['objectives'].append(json.loads(json.dumps(d['objectives'][0]))), 'listed twice')
            bad(key, lambda d: d['objectives'][0]['items'][0]['sections'].append({'lesson': 'no-such-lesson', 'section': 'X'}), 'unknown lesson id')
            bad(key, lambda d: d['objectives'][0]['items'][1]['sections'].append({'lesson': 'careers', 'section': 'No such section'}), 'has no section')
            bad(key, lambda d: d['objectives'][0]['items'][0].__setitem__('coverage', 'mostly'), 'coverage must be one of')
            bad(key, lambda d: d['objectives'][0]['items'].pop(0), 'expected number')
            bad(key, lambda d: d['objectives'][0]['items'][1].__setitem__('sections', []), '"none" has no sections')
            bad(key, lambda d: d.__setitem__('notices', d['notices'][1:]), 'notices must say')
            bad(key, lambda d: d.__setitem__('exam', 'XX-000'), 'exam must be')
            bad(key, lambda d: d.pop('sourceLabel'), "missing 'sourceLabel'")
        bad('cysa', lambda d: d['domains'][0].__setitem__('weight', 35), 'summing to 100')
        bad('cysa', lambda d: d.__setitem__('sourceSha256', 'abc'), 'sourceSha256')
        bad('sc200', lambda d: d['domains'][0].__setitem__('weight', '45-40'), 'ranges like')
        bad('sc200', lambda d: d['domains'][0].__setitem__('weight', 45), 'ranges like')
        # Since December 19, 2026 the SC-200 map has no "none" item, so the check makes one before shortening its note
        bad('sc200', lambda d: d['objectives'][0]['items'][0].update(coverage='none', sections=[], note='x'), 'needs a note')
        bad('sc200', lambda d: d['objectives'][0]['items'][0].__setitem__('note', 'x'), 'needs a note')
        top = tempfile.mkdtemp(prefix='northstar-g-bad-', dir=os.path.expanduser('~'))
        old = dict(build.EXAM_MAPS)
        try:
            d = json.loads(json.dumps(maps['sc200']))
            d['objectives'][2]['items'][0]['sections'].append({'lesson': 'no-such-lesson', 'section': 'X'})
            build.EXAM_MAPS['sc200'] = os.path.join(top, 'exam_sc-200.json')
            with open(build.EXAM_MAPS['sc200'], 'w', encoding='utf-8') as f:
                json.dump(d, f)
            b = build.Build()
            self.assertTrue(any('exam_sc-200.json' in x and 'no-such-lesson' in x for x in b.problems), b.problems[:3])
            self.assertEqual(b.exammaps, {}, 'bad data must not reach course-v3.js')
        finally:
            build.EXAM_MAPS.clear()
            build.EXAM_MAPS.update(old)
            shutil.rmtree(top, ignore_errors=True)

    # ------------------------------------------------------------ Phase 5 step 3: cumulative checkpoints
    CP_AFTER = {1: '7', 2: '13', 3: '19', 4: '28'}

    @staticmethod
    def _key(s):
        return re.sub(r'[^a-z0-9]+', ' ', s.lower()).strip()

    def test_20_checkpoints(self):
        """P5-3, rechecked here without quizlib: four files, 25 questions each, every lesson a written lesson in a module
        the checkpoint covers, no prompt equal (letters and digits only, any case) to a lesson quiz prompt, a module-test
        prompt or another checkpoint prompt, at least 13 from the newest block with every one of its modules asked, at
        least 2 from each earlier block, and course-v3.js carrying exactly the files with their covered modules."""
        folder = build.CHECKPOINTS
        self.assertEqual(sorted(os.listdir(folder)), ['checkpoint-%d.json' % n for n in range(1, 5)])
        nums = [m['number'] for m in self.cur['modules']]
        mod_of = {l['slug']: m['number'] for m in self.cur['modules'] for l in m['lessons']}
        written = {fm.get('id') for fm in (L.read_lesson(os.path.join(L.LESSONS_DIR, r))[0] for r in L.lesson_files())}
        old = set()
        for slug, q in self.course['quizzes'].items():
            for part in ('sections', 'tryit'):
                for items in q.get(part, {}).values():
                    old |= {self._key(it['prompt']) for it in items}
        for m in self.modules:
            old |= {self._key(it['prompt']) for it in m.get('test', [])}
        self.assertGreater(len(old), 1000, 'the existing prompts did not load')
        seen, built = set(), []
        for n in range(1, 5):
            with open(os.path.join(folder, 'checkpoint-%d.json' % n), encoding='utf-8') as f:
                cp = json.load(f)
            after = self.CP_AFTER[n]
            self.assertEqual((cp['checkpoint'], cp['after'], len(cp['questions'])), (n, after, 25))
            last = nums.index(after)
            prev = nums.index(self.CP_AFTER[n - 1]) + 1 if n > 1 else 0
            counts = {}
            for i, q in enumerate(cp['questions']):
                w = 'checkpoint %d #%d' % (n, i + 1)
                self.assertIn(q['lesson'], written, w)
                self.assertLessEqual(nums.index(mod_of[q['lesson']]), last, w + ': lesson outside the checkpoint')
                k = self._key(q['prompt'])
                self.assertNotIn(k, old, w + ': prompt copies a lesson quiz or module test prompt')
                self.assertNotIn(k, seen, w + ': prompt repeats a checkpoint prompt')
                seen.add(k)
                self.assertIn(q['type'], ('choice', 'fill'), w)
                if q['type'] == 'choice':
                    self.assertTrue(3 <= len(q['options']) <= 5 and 0 <= q['answer'] < len(q['options']), w)
                else:
                    self.assertTrue(2 <= len(q['accepted']) <= 3, w)
                self.assertTrue(q['explanation'].strip(), w)
                j = nums.index(mod_of[q['lesson']])
                counts[j] = counts.get(j, 0) + 1
            self.assertGreaterEqual(sum(c for j, c in counts.items() if j >= prev), 13, 'checkpoint %d newest block' % n)
            self.assertEqual([nums[j] for j in range(prev, last + 1) if not counts.get(j)], [], 'checkpoint %d: newest-block module with no question' % n)
            for a in range(1, n):
                lo = nums.index(self.CP_AFTER[a - 1]) + 1 if a > 1 else 0
                hi = nums.index(self.CP_AFTER[a])
                self.assertGreaterEqual(sum(counts.get(j, 0) for j in range(lo, hi + 1)), 2, 'checkpoint %d, block %d' % (n, a))
            built.append({'number': n, 'after': after, 'covers': nums[:last + 1], 'questions': cp['questions']})
        self.assertEqual(len(seen), 100)
        self.assertEqual(self.course['checkpoints'], built)

    def test_22_cases(self):
        """R-23: every case of _authoring/cases is good, its key opens to what the app opens, no key stands in plain words in
        a file of the repository, no track goes longer without a checked piece of work than before, and each kind of fault is caught."""
        import caselib as CL
        cases, problems = CL.load()
        self.assertEqual(problems, [])
        self.assertEqual({c['id'] for c in cases}, {c['id'] for c in self.course['cases']})
        self.assertEqual({t: sum(t in c['tracks'] for c in cases) for t in ('soc', 'sysadmin', 'grc')}, {'soc': 3, 'sysadmin': 1, 'grc': 2})
        keys = {c['id']: CL.unseal(c['id'], c['sealed']) for c in cases}
        self.assertIn(2, [k['verdict'] for k in keys.values()], 'one case must be quiet, or "somebody did it" becomes a habit')
        self.assertGreaterEqual(len({k['verdict'] for k in keys.values()}), 3)
        with open(os.path.join(L.COURSE, build.COURSE_JS_REL), encoding='utf-8') as f:
            plain = f.read()
        for c in cases:
            with open(os.path.join(CL.FOLDER, c['id'] + '.key'), encoding='ascii') as f:
                plain += f.read()
            plain += c['text']
        for i, k in keys.items():
            self.assertEqual(CL.unseal(i, CL.seal(i, k)), k)
            for s in [k['verdict_why'], k['hint']] + [a[x] for a in k['answers'].values() for x in a]:
                self.assertNotIn(json.dumps(s)[1:60], plain, i + ': a key text stands in plain words')
        good, page = keys[cases[0]['id']], cases[0]['text']

        def key(expect, change):
            k = json.loads(json.dumps(good))
            change(k)
            p = CL.check_key('x', k)
            self.assertTrue(any(expect in x for x in p), '%s not caught: %s' % (expect, p[:3]))
            self.assertFalse([x for x in p if k['verdict_why'] in x], 'a message of the build shows the key')
        key('the fields must be exactly', lambda k: k.pop('hint'))
        key('verdict must be', lambda k: k.__setitem__('verdict', 4))
        key('answers must be exactly', lambda k: k['answers'].pop('unknown'))
        key('contains an em dash', lambda k: k['answers']['next'].__setitem__('expected', k['answers']['next']['expected'] + '\u2014'))
        key('three levels', lambda k: k['levels'].pop())
        key('4 to 8 facts', lambda k: k.__setitem__('facts', k['facts'][:3]))
        key('not in the key', lambda k: k['facts'][0]['find'].append('zebra'))
        key('does not compile', lambda k: k['facts'][0]['find'].append('('))
        key('capital letter', lambda k: k['facts'][0]['find'].append('Zebra'))
        key('matches an empty answer', lambda k: k['facts'][0]['find'].append('a*'))

        def text(expect, t, org=cases[0]['org']):
            p = CL.check_page('x', org, t)
            self.assertTrue(any(expect in x for x in p), '%s not caught: %s' % (expect, p[:3]))
        text('names no lesson', page + '\nAs in Lesson 5.1.')
        text('names no lesson', page + '\nSee Module 7.')
        text('em dash', page + '\u2014')
        text('gives something away', page + '\nThis is harmless.')
        text('outside the documentation', page + '\nFrom 8.8.8.8.')
        text('headings must be', page.replace('## Your task', '## Task'))
        text('with the organization', page, 'Another Firm')
        text('lines of evidence', page.replace('```', ''))

        b = build.Build()
        self.assertEqual(b.problems, [])
        fm, bodies = {s: v[0] for s, v in b.sources.items()}, {s: v[1] for s, v in b.sources.items()}

        def place(expect, change, limits=None):
            cs, old = json.loads(json.dumps(cases)), CL.STRETCH
            cs = change(cs) or cs
            try:
                CL.STRETCH = limits or old
                p = CL.check_places(cs, b.tracks, self.cur['modules'], fm, None, bodies)
            finally:
                CL.STRETCH = old
            self.assertTrue(any(expect in x for x in p), '%s not caught: %s' % (expect, p[:3]))
        soc = next(i for i, c in enumerate(cases) if c['tracks'].get('soc'))
        last = self.cur['modules'][-1]['lessons'][-1]['slug']
        place('has not taught', lambda cs: cs[soc]['needs'].append(next(s for s in b.tracks[0]['lessons'][::-1])))
        place('but needs a later lesson', lambda cs: cs[soc]['needs'].append(last))
        place('needs must name lessons', lambda cs: cs[soc].__setitem__('needs', ['no-such']))
        place('has no lesson', lambda cs: cs[soc]['tracks'].__setitem__('soc', 'no-such'))
        place('two cases at one place', lambda cs: cs.append(dict(cs[soc], id='y')))
        place('already plays in', lambda cs: cs[soc].__setitem__('org', 'Northstar Research'))
        place('without a checked piece of work', lambda cs: [c for c in cs if 'soc' not in c['tracks']])
        place('without a checked piece of work', lambda cs: None, {'soc': 20, 'sysadmin': 34, 'grc': 25})

    def test_22b_cases_folder(self):
        """A plain key beside the cases, a missing key and a broken one fail the build, and then no case reaches the app."""
        import caselib as CL
        for name, data, expect in (('notes.json', '{}', 'belong to no case'), (None, None, 'FileNotFoundError'), ('x', 'AAAA', 'Error')):
            top = tempfile.mkdtemp(prefix='northstar-cases-', dir=os.path.expanduser('~'))
            old = CL.FOLDER
            try:
                shutil.copytree(old, os.path.join(top, 'cases'))
                CL.FOLDER = os.path.join(top, 'cases')
                key = os.path.join(CL.FOLDER, self.course['cases'][0]['id'] + '.key')
                if name is None:
                    os.remove(key)
                else:
                    with open(key if name == 'x' else os.path.join(CL.FOLDER, name), 'w', encoding='ascii') as f:
                        f.write(data)
                b = build.Build()
                self.assertTrue(any(expect in x for x in b.problems), b.problems[:3])
                self.assertEqual(b.cases, [])
            finally:
                CL.FOLDER = old
                shutil.rmtree(top, ignore_errors=True)

    def test_21_checkpoint_bad_data_fails(self):
        """P5-3: quizlib rejects each kind of bad checkpoint, and build.py fails (problems, the bad checkpoint left out
        of course-v3.js) when a checkpoint file is bad, missing or misnamed."""
        import quizlib as Q
        b = build.Build()
        self.assertEqual(b.problems, [])
        mods = self.cur['modules']
        written = set(b.sources)
        known = Q.existing_prompts(b.quizzes, b.tests)
        with open(os.path.join(build.CHECKPOINTS, 'checkpoint-2.json'), encoding='utf-8') as f:
            good = json.load(f)
        self.assertEqual(Q.check_checkpoint(good, 2, '13', mods, written, known), [])
        m14 = next(m for m in mods if m['number'] == '14')['lessons'][0]['slug']
        test_prompt = next(m for m in self.modules if m['number'] == '9')['test'][0]['prompt']

        def bad(change, expect, number=2, after='13'):
            d = json.loads(json.dumps(good))
            change(d)
            p = Q.check_checkpoint(d, number, after, mods, written, known)
            self.assertTrue(any(expect in x for x in p), '%s not caught: %s' % (expect, p[:3]))
        bad(lambda d: d['questions'][12].__setitem__('lesson', 'no-such-lesson'), 'not in the course map')
        bad(lambda d: d['questions'][12].__setitem__('lesson', m14), 'outside this checkpoint')
        bad(lambda d: d['questions'].pop(), 'needs exactly 25 questions')
        bad(lambda d: d['questions'].append(json.loads(json.dumps(d['questions'][0]))), 'needs exactly 25 questions')
        bad(lambda d: d['questions'][3].__setitem__('prompt', d['questions'][2]['prompt'].upper() + ' '), 'prompt repeats')
        bad(lambda d: d['questions'][3].__setitem__('prompt', test_prompt), 'copies a prompt in module 9 test')
        bad(lambda d: d.__setitem__('after', '12'), '"after" is')
        bad(lambda d: d['questions'][0].__setitem__('explanation', 'x \u2014 y'), 'em dash')
        bad(lambda d: d['questions'][0].pop('lesson'), 'keys must be exactly')
        bad(lambda d: [q.__setitem__('lesson', 'cia-and-risk') for q in d['questions'][10:]], 'from the newest block')
        m8 = {l['slug'] for l in next(m for m in mods if m['number'] == '8')['lessons']}  # P6-S53: every Module 8 lesson
        bad(lambda d: [q.__setitem__('lesson', 'aaa') for q in d['questions'] if q['lesson'] in m8],
            'no question from module 8')
        bad(lambda d: [q.__setitem__('lesson', 'aaa') for q in d['questions'][:10]], 'needs at least 2')
        # S6-5: Module 0 is first in the map, so every block index moved by one and checkpoint 1 covers Modules 0 to 7
        self.assertEqual(Q.checkpoint_blocks([m['number'] for m in mods], 4), [(0, 7), (8, 13), (14, 19), (20, 28)])
        self.assertEqual([mods[0]['number'], mods[7]['number']], ['0', '7'])
        # build.py itself: a bad checkpoint 2, a missing checkpoint 3 and a stray file
        top = tempfile.mkdtemp(prefix='northstar-p5-cp-', dir=os.path.expanduser('~'))
        old = build.CHECKPOINTS
        try:
            for n in (1, 2, 4):
                shutil.copyfile(os.path.join(old, 'checkpoint-%d.json' % n), os.path.join(top, 'checkpoint-%d.json' % n))
            d = json.loads(json.dumps(good))
            d['questions'][5]['lesson'] = 'no-such-lesson'
            with open(os.path.join(top, 'checkpoint-2.json'), 'w', encoding='utf-8') as f:
                json.dump(d, f)
            with open(os.path.join(top, 'checkpoint-9.json'), 'w', encoding='utf-8') as f:
                f.write('{}')
            build.CHECKPOINTS = top
            b = build.Build()
            self.assertTrue(any('checkpoint-2.json' in x and 'no-such-lesson' in x for x in b.problems), b.problems[:3])
            self.assertTrue(any('checkpoint 3 is required' in x for x in b.problems), b.problems[:5])
            self.assertTrue(any('checkpoint-9.json' in x and 'not a checkpoint file' in x for x in b.problems), b.problems[:5])
            self.assertEqual([c['number'] for c in b.checkpoints], [1, 4], 'a bad checkpoint must not reach course-v3.js')
        finally:
            build.CHECKPOINTS = old
            shutil.rmtree(top, ignore_errors=True)


# ------------------------------------------------------------ Phase 3 S7: Mission 6's seeded lab generator
M6_SOURCE = os.path.join(L.LESSONS_DIR, '06-network-defenses', 'mission.md')
M6_SEED0 = os.path.join(HERE, '..', 'lab', 'mission6-seed0')   # the S6 page's two scripts, byte for byte
M6_BODY = re.compile(r"^cat > mission6\.py <<'M6'\n(.*?)^M6$", re.S | re.M)
M6_FILES = ['setup-mission-6.sh', 'test-matrix.sh', 'zones.txt']
M6_SEEDED_LINE = re.compile(r'(plug|svc|try) ')


def m6_values(zones):
    """{host: address} and the two ports, read back from a zones.txt."""
    hosts = dict(re.findall(r'\b(ws|adm|portal|db|guest|instr|inet) (\d+\.\d+\.\d+\.\d+)', zones))
    ports = (int(re.search(r'collector on (\d+)', zones).group(1)), int(re.search(r'database on (\d+)', zones).group(1)))
    return hosts, ports


class Mission6GeneratorTests(unittest.TestCase):
    """mission6.py exactly as the Mission page ships it (the body of its cat > mission6.py <<'M6' block)."""

    @classmethod
    def setUpClass(cls):
        with open(M6_SOURCE, encoding='utf-8') as f:
            cls.page = f.read()
        m = M6_BODY.search(cls.page)
        cls.body = m.group(1) if m else None
        cls.tmp = tempfile.mkdtemp(prefix='s7-m6-', dir=os.path.expanduser('~'))
        cls.gen = os.path.join(cls.tmp, 'mission6.py')
        with open(cls.gen, 'w', encoding='utf-8', newline='\n') as f:
            f.write(cls.body or '')
        cls.n = 0

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_gen(self, *args):
        return subprocess.run([sys.executable, '-I', self.gen, 'make'] + list(args), capture_output=True, text=True,
                              timeout=60)

    def make(self, seed=None):
        Mission6GeneratorTests.n += 1
        out = os.path.join(self.tmp, 'out%d' % self.n)
        r = self.run_gen(*(['--out', out] + ([] if seed is None else ['--seed', str(seed)])))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(os.listdir(out)), M6_FILES)
        files = {}
        for name in M6_FILES:
            with open(os.path.join(out, name), 'rb') as f:
                files[name] = f.read()
        return files

    def test_s7_1_page_ships_generator(self):
        self.assertIsNotNone(self.body, "mission.md has no cat > mission6.py <<'M6' block")
        self.assertIn('python3 mission6.py make --seed 0\n', self.page)
        self.assertNotIn(L.EM_DASH, self.body)
        # the app shows the same generator (academy-data.js doc of Module 6's Mission)
        course = AppTests.course_json()
        m6 = next(m for p in course['parts'] for m in p['modules'] if m['number'] == '6')
        raw = open(os.path.join(L.COURSE, build.DATA_REL), encoding='utf-8').read()
        doc = json.loads(raw[len(build.PREFIX):raw.rindex(';')])['docs'][m6['mission']['doc']]['text']
        shipped = M6_BODY.search(doc.replace('\r\n', '\n'))
        self.assertIsNotNone(shipped, 'the app copy of Mission 6 lost the generator')
        self.assertEqual(shipped.group(1), self.body)

    def test_s7_2_same_seed_byte_identical(self):
        for seed in (0, 1, 6, 734215, 999999, 2147483647):
            self.assertEqual(self.make(seed), self.make(seed), 'seed %d' % seed)

    def test_s7_3_default_seed_is_the_page(self):
        s0 = self.make(0)
        self.assertEqual(self.make(), s0, 'no --seed must mean seed 0')
        for name in ('setup-mission-6.sh', 'test-matrix.sh'):
            with open(os.path.join(M6_SEED0, name), 'rb') as f:
                self.assertEqual(s0[name], f.read(), 'seed 0 %s != the S6 page script' % name)
        zones = s0['zones.txt'].decode('utf-8')
        # zone table: every Hosts cell on the page is the zones.txt row's Hosts text
        rows = re.findall(r'^\| (Staff|Servers|Guest Wi-Fi|Lab instruments|Internet) \|.*\| (.+) \|$', self.page, re.M)
        self.assertEqual(len(rows), 5)
        for zone, hosts in rows:
            self.assertIn('  %s\n' % hosts.replace('`', ''), zones, zone)
        # policy: the page's six lines, word for word (emphasis marks dropped)
        policy = re.findall(r'^([1-6]\. .+)$', self.page.split("**Northstar's policy.**")[1].split('Two notes')[0], re.M)
        self.assertEqual(len(policy), 6)
        for line in policy:
            self.assertIn(line.replace('*', '') + '\n', zones)
        # the task commands zones.txt fills in are the page's own, for seed 0
        cmds = re.findall(r'^(?:Task \d:| ) +(.+)$', zones.split('filled in:\n')[1], re.M)
        self.assertEqual(len(cmds), 4)
        for c in cmds:
            self.assertIn(c, self.page)

    def test_s7_4_seeds_differ_only_where_the_page_says(self):
        base = self.make(0)
        b_setup = base['setup-mission-6.sh'].decode().split('\n')
        b_matrix = base['test-matrix.sh'].decode().split('\n')
        seen = set()
        for seed in list(range(1, 61)) + [999999, 2147483647]:
            f = self.make(seed)
            hosts, (collector, dbport) = m6_values(f['zones.txt'].decode())
            self.assertEqual(len(hosts), 7, seed)
            nets = {'ws': '10.20.30.', 'adm': '10.20.30.', 'portal': '10.20.40.', 'db': '10.20.40.',
                    'guest': '10.20.50.', 'instr': '10.20.60.', 'inet': '198.51.100.'}
            for h, a in hosts.items():
                self.assertTrue(a.startswith(nets[h]), (seed, h, a))
                self.assertTrue(2 <= int(a.rsplit('.', 1)[1]) <= 254, (seed, h, a))
            self.assertNotEqual(hosts['ws'], hosts['adm'], seed)
            self.assertNotEqual(hosts['portal'], hosts['db'], seed)
            self.assertTrue(9000 <= collector <= 9999 and 5400 <= dbport <= 5499, seed)
            setup, matrix = f['setup-mission-6.sh'].decode().split('\n'), f['test-matrix.sh'].decode().split('\n')
            for new, old in ((setup, b_setup), (matrix, b_matrix)):
                self.assertEqual(len(new), len(old), seed)
                for x, y in zip(new, old):
                    if x != y:
                        self.assertRegex(y, M6_SEEDED_LINE, 'seed %d changed a line that is not seeded: %r' % (seed, y))
            self.assertNotEqual(setup, b_setup, 'seed %d gives the seed 0 lab' % seed)
            tries = [l for l in matrix if l.startswith('try ')]
            self.assertEqual((len(tries), sum(' allow "' in l for l in tries)), (20, 8), seed)
            for h, a in hosts.items():   # every plug line carries that seed's address
                self.assertTrue(all(a in l for l in setup if l.startswith('plug %-6s ' % h)), (seed, h))
            seen.add(f['setup-mission-6.sh'])
            if seed in (1, 999999):
                for name in ('setup-mission-6.sh', 'test-matrix.sh'):
                    p = os.path.join(self.tmp, 'syntax.sh')
                    with open(p, 'wb') as out:
                        out.write(f[name])
                    r = subprocess.run(['bash', '-n', p], capture_output=True, text=True)
                    self.assertEqual(r.returncode, 0, (seed, name, r.stderr))
        self.assertEqual(len(seen), 62, 'two seeds gave the same lab')

    def test_s7_5_rejects_seeds_outside_the_app_range(self):
        for bad in ('-1', '2147483648', 'x'):
            r = self.run_gen('--out', os.path.join(self.tmp, 'bad'), '--seed', bad)
            self.assertNotEqual(r.returncode, 0, bad)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, 'bad')))

    def test_s7_6_build_marks_it_seeded(self):
        course = AppTests.course_json()
        seeded = sorted(m['number'] for p in course['parts'] for m in p['modules'] if m['mission']['seeded'])
        want = sorted(['0', '6'] + [str(n) for n in range(8, 29)] + ['A', 'B'])
        self.assertEqual(seeded, want)


# ------------------------------------------------------------ Phase 5 S6-4: Mission 0's seeded generator and checker
M0_SOURCE = os.path.join(L.LESSONS_DIR, '00-it-support-fundamentals', 'mission.md')
M0_LAB = os.path.join(HERE, '..', 'lab', 'setup-mission-0.py')   # the page's python block, byte for byte
M0_BODY = re.compile(r'^```python\n(.*?\n)```$', re.S | re.M)
M0_FILES = ['.truth.json', 'answers-template.txt', 'queue.txt']


class Mission0GeneratorTests(unittest.TestCase):
    """mission0.py as the Mission 0 page prints it: same seed, same files; seed 0 is the page's queue; the checker
    passes answers taken from the key and fails wrong ones; seeds outside the app's 0 to 999999 are refused."""

    @classmethod
    def setUpClass(cls):
        with open(M0_SOURCE, encoding='utf-8') as f:
            cls.page = f.read()
        m = M0_BODY.search(cls.page)
        cls.body = m.group(1) if m else None
        cls.tmp = tempfile.mkdtemp(prefix='s64-m0-', dir=os.path.expanduser('~'))
        cls.gen = os.path.join(cls.tmp, 'mission0.py')
        with open(cls.gen, 'w', encoding='utf-8', newline='\n') as f:
            f.write(cls.body or '')
        cls.n = 0

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_gen(self, *args):
        return subprocess.run([sys.executable, '-I', self.gen] + list(args), capture_output=True, text=True,
                              timeout=60)

    def make(self, seed):
        Mission0GeneratorTests.n += 1
        out = os.path.join(self.tmp, 'out%d' % self.n)
        r = self.run_gen('make', '--seed', str(seed), '--out', out)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(sorted(os.listdir(out)), M0_FILES)
        files = {}
        for name in M0_FILES:
            with open(os.path.join(out, name), 'rb') as f:
                files[name] = f.read()
        return out, files

    @staticmethod
    def key_answers(t, **over):
        lines = []
        for n in sorted(t['tickets'], key=int):
            x = t['tickets'][n]
            lines.append('%s: %s, %s, %s' % (n, x['category'][0], x['severity'][0], x['level'][0]))

        def rank(n):
            x = t['tickets'][n]
            return (0 if x['category'] == ['Security'] else 1) if x['severity'][0] == 'S1' else int(x['severity'][0][1])
        d = {'order': ' '.join(sorted(t['tickets'], key=lambda n: (rank(n), int(n)))), 'lockout': t['lockout'],
             'approvers': 'manager, owner', 'grant': 'group', 'end date': t['end_date'], 'layer': t['layer']}
        d.update(over)
        return '\n'.join(lines + ['%s: %s' % kv for kv in d.items()]) + '\n'

    def check(self, out, text):
        p = os.path.join(out, 'answers.txt')
        with open(p, 'w', encoding='utf-8', newline='\n') as f:
            f.write(text)
        return self.run_gen('check', out, p)

    def test_m0_1_page_ships_the_lab_file(self):
        self.assertIsNotNone(self.body, 'mission.md has no python block')
        with open(M0_LAB, encoding='utf-8', newline='') as f:
            self.assertEqual(self.body, f.read(), 'mission.md python block differs from tools/lab/setup-mission-0.py')
        self.assertIn('python3 mission0.py make --seed 0 --out state\n', self.page)
        self.assertNotIn(L.EM_DASH, self.body)
        course = AppTests.course_json()
        m0 = next(m for p in course['parts'] for m in p['modules'] if m['number'] == '0')
        raw = open(os.path.join(L.COURSE, build.DATA_REL), encoding='utf-8').read()
        doc = json.loads(raw[len(build.PREFIX):raw.rindex(';')])['docs'][m0['mission']['doc']]['text']
        shipped = M0_BODY.search(doc.replace('\r\n', '\n'))
        self.assertIsNotNone(shipped, 'the app copy of Mission 0 lost the generator')
        self.assertEqual(shipped.group(1), self.body)

    def test_m0_2_same_seed_byte_identical(self):
        seen = set()
        for seed in (0, 1, 4821, 999999):
            a, b = self.make(seed)[1], self.make(seed)[1]
            self.assertEqual(a, b, 'seed %d' % seed)
            seen.add(a['queue.txt'])
        self.assertEqual(len(seen), 4, 'two seeds gave the same queue')

    def test_m0_3_seed_0_is_the_page(self):
        out, f = self.make(0)
        q = f['queue.txt'].decode()
        for row in re.findall(r'^\| (\d) \| (07:\d\d) \| ([^|]+) \| ([^|]+) \|$', self.page, re.M):
            n, t, frm, text = (x.strip() for x in row)
            self.assertRegex(q, r'(?m)^ %s  %s    %s +%s$' % (n, t, re.escape(frm), re.escape(text)))
        for phrase in ('NS-LT-0412', 'June 30, 2027', '169.254.77.21', 'UpdaterSvc', 'Lab2-Staff'):
            self.assertIn(phrase, q)
            self.assertIn(phrase, self.page)

    def test_m0_4_checker_grades_decisions(self):
        for seed in (0, 7, 4821, 123456, 999999):
            out, f = self.make(seed)
            t = json.loads(f['.truth.json'])
            r = self.check(out, self.key_answers(t))
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertIn('ALL CHECKS PASSED', r.stdout)
            other = {'security': 'unlock', 'unlock': 'security'}[t['lockout']]
            wrong = [{'lockout': other}, {'grant': 'direct'}, {'approvers': 'manager'}, {'layer': 'service'},
                     {'end date': t['end_date'][:-1] + ('9' if t['end_date'][-1] != '9' else '8')},
                     {'order': ' '.join(sorted(t['tickets'], key=int, reverse=True))}]
            for over in wrong:
                r = self.check(out, self.key_answers(t, **over))
                self.assertEqual(r.returncode, 1, (seed, over, r.stdout))
                self.assertIn('SOME CHECKS FAILED', r.stdout)
            r = self.check(out, self.key_answers(t).replace('S4,', 'S1,'))
            self.assertEqual(r.returncode, 1, (seed, 'S4 -> S1'))

    def test_m0_5_rejects_seeds_outside_the_app_range(self):
        for bad in ('-1', '1000000', 'x'):
            r = self.run_gen('make', '--out', os.path.join(self.tmp, 'bad'), '--seed', bad)
            self.assertNotEqual(r.returncode, 0, bad)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, 'bad')))


class PhaseAAppTests(unittest.TestCase):
    """Expert review Phase A (December 18, 2026): display settings (light and sepia themes, text size) kept with progress,
    the phone menu, the phone Jump to list, the Pick a track button and course size line on the Roadmap, no authoring
    status pill on lessons, the logo caption, and themes whose text colours stay readable (WCAG AA 4.5:1)."""

    def read(self, rel):
        with open(os.path.join(L.COURSE, rel), encoding='utf-8') as f:
            return f.read()

    def run_app(self, body):
        node = shutil.which('node')
        self.assertIsNotNone(node, 'node not found')
        js = r"""
const fs = require('fs'), vm = require('vm'), path = require('path');
const root = process.argv[1], ctx = { console: console }; vm.createContext(ctx);
for (const f of ['App/academy-data.js', 'App/course-v3.js', 'App/app.js']) vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f });
vm.runInContext('this.__A = ACADEMY; this.__C = COURSE_V3;', ctx);
const App = ctx.NorthstarApp, A = ctx.__A, C = ctx.__C, idx = App.buildIndex(C, A), out = {};
const mk = p => ({ idx: idx, A: A, progress: p, ui: { fc: { deck: 'all', i: 0, flipped: false, order: null } }, pc: null });
""" + body + "\nconsole.log(JSON.stringify(out));"
        r = subprocess.run([node, '-e', js, L.COURSE], capture_output=True, text=True, timeout=170)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout.strip().splitlines()[-1])

    def test_a1_settings_kept_with_progress(self):
        out = self.run_app(r"""
const e = App.emptyProgress();
out.def = App.settingsOf(e);
out.clean = App.cleanSettings({ theme: 'light', text: 'large', extra: 1 });
out.dropDefaults = App.cleanSettings({ theme: 'dark', text: 'normal' });
out.bad = [App.cleanSettings({ theme: 'neon', text: 'huge' }), App.cleanSettings('light'), App.cleanSettings(null)];
let p = App.setSetting(e, 'theme', 'sepia'); p = App.setSetting(p, 'text', 'larger');
out.set = p.settings;
out.back = App.setSetting(App.setSetting(p, 'theme', 'dark'), 'text', 'normal').settings || null;
out.kept = App.setRead(p, idx.lessons[0].slug, true).settings;
const file = App.exportProgress(p), imp = App.importProgress(file, idx);
out.imported = imp.progress.settings;
out.cleanJunk = App.cleanProgress({ version: 4, lessons: {}, settings: { theme: '<script>', text: 5 } }, idx).settings || null;
out.merged = App.mergeProgress(App.setSetting(e, 'theme', 'light'), p).settings;
out.mergedOther = App.mergeProgress(e, p).settings;
out.panel = App.displayPanel(App.settingsOf(p));
""")
        self.assertEqual(out['def'], {'theme': 'dark', 'text': 'normal'})
        self.assertEqual(out['clean'], {'theme': 'light', 'text': 'large'})
        self.assertIsNone(out['dropDefaults'], 'defaults are not stored')
        self.assertEqual(out['bad'], [None, None, None])
        self.assertEqual(out['set'], {'theme': 'sepia', 'text': 'larger'})
        self.assertIsNone(out['back'], 'back to the defaults leaves no settings record')
        self.assertEqual(out['kept'], {'theme': 'sepia', 'text': 'larger'}, 'other progress changes keep the settings')
        self.assertEqual(out['imported'], {'theme': 'sepia', 'text': 'larger'}, 'export file carries the settings')
        self.assertIsNone(out['cleanJunk'])
        self.assertEqual(out['merged'], {'theme': 'light', 'text': 'larger'}, "this browser's theme wins a merge")
        self.assertEqual(out['mergedOther'], {'theme': 'sepia', 'text': 'larger'})
        for v in ('dark', 'light', 'sepia', 'small', 'normal', 'large', 'larger'):
            self.assertIn('value="%s"' % v, out['panel'])
        self.assertEqual(out['panel'].count(' checked'), 2)
        self.assertIn('value="sepia" data-display-set="theme" checked', out['panel'])

    def test_a2_views(self):
        out = self.run_app(r"""
const home = App.renderRoute(mk(App.emptyProgress()), '#home').html;
out.track = home.indexOf('href="#tracks"') >= 0 && home.indexOf('Pick a track') >= 0;
out.caption = (home.match(/<figcaption>([^<]*)<\/figcaption>/) || [])[1] || '';
out.size = (home.match(/<p class="small size-note">([\s\S]*?)<\/p>/) || [])[1] || '';
out.minutes = idx.lessons.reduce((a, l) => a + (l.minutes || 0), 0);
out.trackCounts = (C.tracks || []).map(t => t.count);
out.pills = []; out.jump = [];
for (const l of idx.lessons) {
  if (!l.doc) continue;
  const h = App.renderRoute(mk(App.emptyProgress()), '#lesson/' + l.slug).html, head = h.slice(0, h.indexOf('</header>'));
  if (/class="badge[^"]*">(published|reviewed)</.test(head)) out.pills.push(l.slug);
  const chips = (head.match(/<nav class="chips"[\s\S]*?<\/nav>/) || [''])[0], list = (head.match(/<nav class="jumplist"[\s\S]*?<\/nav>/) || [''])[0];
  if (!chips || chips.replace('class="chips"', '') !== list.replace('class="jumplist"', '')) out.jump.push(l.slug);
}
""")
        self.assertTrue(out['track'], 'Roadmap has no Pick a track button')
        self.assertIn('Northstar Research', out['caption'])
        self.assertIn('protect', out['caption'])
        hours = round(out['minutes'] / 60)
        lo, hi = min(out['trackCounts']), max(out['trackCounts'])
        self.assertIn('about %d hours' % hours, out['size'])
        self.assertIn('%d to %d lessons' % (lo, hi), out['size'])
        self.assertEqual(out['pills'], [], 'lessons still show an authoring status pill')
        self.assertEqual(out['jump'], [], 'phone Jump to list differs from the section chips')
        readme = self.read('Read_Me_First.txt')
        times = json.loads(self.read('_authoring/build/mission_times.json'))['times'].values()
        both = 'about %d hours of lessons and about %d to %d hours of Missions' % (hours, round(sum(t['low'] for t in times) / 60), round(sum(t['high'] for t in times) / 60))
        self.assertIn(both, out['size'])
        self.assertIn(both, readme, 'Read_Me_First course size is out of date')
        self.assertIn('the %d to %d lessons one entry-level job' % (lo, hi), readme, 'Read_Me_First track size is out of date')

    def test_a2b_hours_and_optional_lessons(self):
        """R-16 (January 1, 2027): hours a week become a range of months, optional lessons don't hold a module open, and
        the build refuses a page without its Python line, a Mission without a time, wrong hours and a renamed section."""
        out = self.run_app(r"""
const e = App.emptyProgress();
out.byHand = App.calendar({ lessons: 7350, missions: [560, 890] }, 5);   // the GRC track: 131.8 h / 5 / 4.33 = 6.1, 137.3 h * 1.5 / 5 / 4.33 = 9.5
out.years = App.calendar({ lessons: 28860, missions: [4295, 6290] }, 3);
out.clean = [5, 0, 61, 2.5, '5', null].map(x => App.cleanSettings({ pace: x }));
const at = p => App.renderRoute(mk(p), '#tracks').html, p10 = App.setSetting(e, 'pace', 10);
out.def = /data-action="pace" value="5"/.test(at(e)) && at(e).indexOf('At 5 hours a week') > 0;
out.ten = /data-action="pace" value="10"/.test(at(p10)) && at(p10).indexOf('At 10 hours a week') > 0;
out.kept = App.importProgress(App.exportProgress(p10), idx).progress.settings;
const m = idx.byModule['15'], optional = m.lessons.filter(l => idx.bySlug[l.slug].optional).map(l => l.slug);
let p = e; for (const l of m.lessons) if (optional.indexOf(l.slug) < 0) p = App.setRead(p, l.slug, true, '2027-01-01T00:00:00.000Z');
out.optional = optional; out.done = App.moduleState(idx, p, m).lessonsDone;
const first = m.lessons.filter(l => optional.indexOf(l.slug) < 0)[0].slug;
out.open = App.moduleState(idx, App.setRead(p, first, false, '2027-01-01T00:00:00.000Z'), m).lessonsDone;
out.inTracks = (C.tracks || []).some(t => t.lessons.some(s => idx.bySlug[s].optional));
out.times = idx.modules.filter(x => x.mission.doc && !x.mission.time).map(x => x.number);
out.left = App.renderRoute(mk(e), '#progress').html.indexOf('What is left') > 0;
""")
        self.assertEqual(out['byHand'], '6 to 10 months')
        self.assertRegex(out['years'], r'^3\.5 to \d+(\.5)? years$')
        self.assertEqual(out['clean'], [{'pace': 5}] + [None] * 5)
        self.assertTrue(out['def'] and out['ten'] and out['left'])
        self.assertEqual(out['kept'], {'pace': 10})
        self.assertEqual(out['optional'], ['detection-as-code'])
        self.assertTrue(out['done'], 'an unread optional lesson holds its module open')
        self.assertFalse(out['open'], 'an unread needed lesson does not hold its module open')
        self.assertFalse(out['inTracks'], 'a track holds an optional lesson')
        self.assertEqual(out['times'], [], 'Missions without a time')
        import pagemarks as P
        code = "\n## Before you start\n\nNothing.\n\n## X\n\n```bash\npython3 - <<'EOF'\n" + 'x = 1\n' * 20 + 'EOF\n```\n'
        mods = [{'number': '8', 'lessons': []}, {'number': '9', 'lessons': [{'slug': 'a'}]}]
        link = code.replace('Nothing.', '[x](lesson:reading-python-and-bash-scripts)')
        self.assertEqual(len(P.check_python(mods, {'a': code}, {'20': code})), 2)
        self.assertEqual(P.check_python(mods, {'a': link}, {'20': link}), [])
        self.assertEqual(len(P.check_times({'times': {'1': {'low': 5, 'high': 4}}}, {'1': '', '2': ''})), 2)
        line = '\n## Before you start\n\n**You already run DNS at work?** Start at "%s".\n\n## DNS security\n'
        self.assertEqual(P.check_start_at({'a': line % 'DNS security'}), [])
        self.assertEqual(len(P.check_start_at({'a': line % 'Old title'})), 1)
        times = {'1': {'low': 60, 'high': 120}}
        good = 'about 10 hours of lessons and about 1 to 2 hours of Missions'
        self.assertEqual(P.check_hours({'f': good}, 600, times), [])
        self.assertEqual(len(P.check_hours({'f': good}, 720, times)), 1)

    def test_a3_phone_menu_and_display_markup(self):
        page = self.read('Start_Here.html')
        self.assertRegex(page, r'<button type="button" class="menubtn" data-menu aria-expanded="false" aria-controls="main-menu">')
        self.assertIn('<span class="navlinks" id="main-menu">', page)
        self.assertRegex(page, r'<button type="button" class="dispbtn" data-display aria-expanded="false" aria-controls="display-panel"')
        self.assertIn('<div id="display-panel" class="display-panel" role="group" aria-label="Display settings" hidden></div>', page)
        css = self.read('App/app.css')
        phone = css[css.index('@media (max-width: 600px) {'):]
        phone = phone[:phone.index('\n}\n')]
        for rule in ('.mainnav { position: static; }', '.mainnav.menu-open .navlinks { display: flex; }', 'nav.chips { display: none; }',
                     'details.jumpto { display: block;'):
            self.assertIn(rule, phone, 'phone rule missing: ' + rule)
        self.assertIn('.menubtn, details.jumpto { display: none; }', css, 'menu button and Jump to list must be hidden on wide screens')
        js = self.read('App/app.js')
        for needle in ("root.setAttribute('data-theme', st.theme)", "root.setAttribute('data-text', st.text)", 'setMenu(false);', 'applyDisplay();'):
            self.assertIn(needle, js)

    def test_a4_theme_contrast(self):
        css = self.read('App/app.css')
        def block(sel):
            i = css.index(sel + ' {')
            return dict(re.findall(r'--([a-z-]+):\s*(#[0-9a-fA-F]{6})', css[i:css.index('}', i)]))
        dark = block(':root')
        names = set(dark)
        def lum(h):
            c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
            c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
            return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]
        def ratio(a, b):
            la, lb = sorted((lum(a), lum(b)), reverse=True)
            return (la + 0.05) / (lb + 0.05)
        for theme in ('light', 'sepia'):
            t = block('html[data-theme="%s"]' % theme)
            self.assertEqual(sorted(names - set(t)), [], '%s theme leaves dark colours in place' % theme)
            for fg in ('ink', 'muted', 'accent', 'ok', 'warn', 'try', 'bad', 'strong'):
                for bg in ('paper', 'card', 'card-alt'):
                    self.assertGreaterEqual(ratio(t[fg], t[bg]), 4.5, '%s: --%s on --%s' % (theme, fg, bg))
            for fg, bg in (('ok', 'ok-soft'), ('warn', 'warn-soft'), ('try', 'try-soft'), ('accent', 'accent-soft'), ('ink', 'mark')):
                self.assertGreaterEqual(ratio(t[fg], t[bg]), 4.5, '%s: --%s on --%s' % (theme, fg, bg))
            self.assertGreaterEqual(ratio('#ffffff', t['accent-strong']), 4.5, '%s: button text' % theme)


class Abilities(unittest.TestCase):
    """MF-269: abilities.json, the lessons' abilities and the page. Each fault is planted in a copy in memory."""

    def setUp(self):
        self.data = build.AB.load()
        self.modules = L.load_map()[0]['modules']
        self.missions = build.AB.read_missions(self.modules)
        self.capstones = build.AB.capstone_pages()
        with open(build.TRACKS, encoding='utf-8') as f:
            self.tracks = json.load(f)['tracks']

    def check(self):
        return build.AB.check(self.data, self.modules, self.missions, self.capstones, [t['id'] for t in self.tracks])

    def proof_of(self, kind):
        return next(a for a in self.data['abilities'] if a['proof']['kind'] == kind)

    def assertNames(self, *parts):
        errors, _w = self.check()
        self.assertTrue([e for e in errors if all(x in e for x in parts)], 'no error names %s: %s' % (parts, errors[:5]))

    def test_the_files_as_they_are(self):
        errors, warnings = self.check()
        self.assertEqual(errors, [])
        for a in self.data['abilities']:
            named = [w for w in warnings if a['id'] in w and a['name'] in w]
            self.assertEqual(len(named), a['proof']['kind'] == 'none', a['id'])

    def test_a_removed_proof_is_named(self):
        a = self.proof_of('mission')
        text = self.missions.pop(a['proof']['id'])
        self.assertNames(a['id'], 'Mission ' + a['proof']['id'], 'does not exist')
        last = a['proof']['tasks'][-1]
        self.missions[a['proof']['id']] = re.sub(r'(?m)^ ?%d\. ' % last, '- ', text)
        self.assertNames(a['id'], 'task %d' % last)
        self.missions[a['proof']['id']] = text
        self.assertEqual(self.check()[0], [])
        c = self.proof_of('capstone')
        rel, title = self.capstones.pop(c['proof']['id'])
        self.assertNames(c['id'], 'Capstone ' + c['proof']['id'])
        self.capstones[c['proof']['id']] = (rel, build.AB.PACKAGE + c['proof']['id'] + ': ' + title)   # MF-8: a package proves nothing
        self.assertNames(c['id'], 'is a portfolio package')

    def test_a_proof_set_to_none_is_a_warning(self):
        a = self.proof_of('mission')
        a['proof'] = {'kind': 'none', 'id': None, 'why': 'Planted.'}
        errors, warnings = self.check()
        self.assertEqual(errors, [])
        self.assertTrue([w for w in warnings if a['id'] in w])

    def test_lessons_and_abilities_meet(self):
        l = self.modules[3]['lessons'][0]
        kept = l['abilities']
        for bad in ([], ['no-such-ability'], kept * 2):
            l['abilities'] = bad
            self.assertNames(l['slug'])
        l['abilities'] = kept
        first, second = self.data['abilities'][0]['id'], self.data['abilities'][1]['id']
        for m in self.modules:
            for x in m['lessons']:
                x['abilities'] = [second if y == first else y for y in x['abilities'][:1]]
        self.assertNames(first, 'no lesson')

    def test_the_page_never_links_what_a_copy_lacks(self):
        n = self.proof_of('mission')['proof']['id']
        del self.missions[n]
        gone = self.modules[3]['lessons'][0]['slug']
        text = build.AB.page(self.data, self.modules, self.missions, {}, self.tracks,
                             lambda l: None if l['slug'] == gone else L.output_rel(l), lambda s: 'not yet released')
        m = next(m for m in self.modules if m['number'] == n)
        self.assertNotIn(L.module_output_folder(m).split('/')[1] + '/99_Mission.md', text)
        self.assertNotIn('Capstones/', text)
        self.assertNotIn('_%s.md' % gone, text)
        self.assertIn('Mission %s (not in this copy)' % n, text)
        self.assertIn('%s (not yet released)' % self.modules[3]['lessons'][0]['number'], text)

    def test_malformed_entries_are_errors_and_never_a_crash(self):
        """Each fault is planted alone in a fresh copy of the data; the error must name the ability and the fault."""
        clean = json.dumps(self.data)
        m = next(i for i, a in enumerate(self.data['abilities']) if a['proof']['kind'] == 'mission' and a['practiced_in'])
        c = next(i for i, a in enumerate(self.data['abilities']) if a['proof']['kind'] == 'capstone')
        n = next(i for i, a in enumerate(self.data['abilities']) if a['proof']['kind'] == 'none')
        other = self.data['abilities'][m + 1]['name']
        first = self.data['abilities'][m]
        for i, field, bad, says in (
                (m, 'name', ' ', 'name must be text'), (m, 'name', None, 'name must be text'),
                (m, 'name', other.upper(), None), (m, 'can', '', 'can must be text'), (m, 'can', 'You can .', '"can" needs'),
                (m, 'can', 'You can sort.', '"can" needs'),
                (m, 'tracks', first['tracks'] * 2, 'tracks names'), (m, 'tracks', None, 'tracks must be'),
                (m, 'practiced_in', first['practiced_in'][:1] * 2, 'practiced_in names'),
                (m, 'practiced_in', None, 'practiced_in must be'), (m, 'practiced_in', [1], 'practiced_in must be'),
                (m, 'proof.tasks', ['3', 4], 'whole numbers'), (m, 'proof.tasks', None, 'whole numbers'),
                (m, 'proof.tasks', [3, 3], 'task 3 twice'), (m, 'proof.tasks', [], 'no task'),
                (m, 'proof.limits', ' ', 'what it does not show'), (m, 'proof.without_steps', '', 'what has no printed steps'),
                (m, 'proof.id', 3, 'id of the proof'), (m, 'proof.kind', ['mission'], 'proof needs a kind'),
                (n, 'proof.why', ' ', 'says why'), (c, 'proof.id', '1', 'is a portfolio package'), (c, 'proof.id', '6', 'is a portfolio package'),
                (c, 'proof.tasks', [1], 'no task numbers')):
            with self.subTest(field=field, bad=bad):
                self.data = json.loads(clean)
                a = self.data['abilities'][i]
                target, key = (a['proof'], field.split('.')[1]) if '.' in field else (a, field)
                target[key] = bad
                if says is None:   # the later of two equal names is the one reported
                    self.assertNames('ability ' + self.data['abilities'][i + 1]['id'], 'is used twice')
                else:
                    self.assertNames('ability ' + a['id'], says)
        self.data = json.loads(clean)
        self.data['abilities'][m]['id'] = None
        self.assertNames('(entry %d)' % (m + 1), 'id must be text')

    def test_repeated_keys_are_refused(self):
        with self.assertRaisesRegex(ValueError, '"id" twice'):
            json.loads('{"id": "a", "id": "b"}', object_pairs_hook=build.AB.unique_keys)
        source = "ABILITY_OF = {'dns': 'a', 'tls': 'b', 'dns': 'c'}\nABILITY_LOOSE = ('x', 'x')\n"
        found = build.AB.listed_twice(source)
        self.assertEqual(len(found), 2, found)
        self.assertIn('lesson dns is listed twice in ABILITY_OF', found[0])
        self.assertIn('lesson x is listed twice in ABILITY_LOOSE', found[1])
        self.assertEqual(len(build.AB.listed_twice('')), 2, 'a renamed block must not pass unread')
        with open(os.path.join(L.AUTHORING, 'tools', 'curriculum', 'curriculum_map.py'), encoding='utf-8') as f:
            self.assertEqual(build.AB.listed_twice(f.read()), [])

    def test_the_page_says_which_tracks_leave_a_proof_out(self):
        a = self.proof_of('mission')
        tracks = [{'id': x, 'title': x.upper(), 'missions': [{'module': a['proof']['id'], 'keep': True}]} for x in ('one', 'two', 'three')]
        a['tracks'] = ['one', 'two']
        self.assertEqual(build.AB.not_kept(a, tracks), '')
        tracks[0]['missions'][0]['keep'] = False
        tracks[2]['missions'] = []                      # a track that does not need the ability is not named
        self.assertEqual(build.AB.not_kept(a, tracks), 'ONE track')
        tracks[1]['missions'] = []                      # a Mission the track does not list is not kept
        self.assertEqual(build.AB.not_kept(a, tracks), 'ONE track or the TWO track')
        page = self.read(build.AB.PAGE_REL)
        data = build.AB.load()['abilities']
        for x in data:
            section = page.split('\n## %s\n' % x['name'])[1].split('\n## ')[0]
            gone = build.AB.not_kept(x, self.tracks)
            self.assertEqual(('**Not in the %s:**' % gone) in section if gone else '**Not in the' not in section, True, x['id'])

    def read(self, rel):
        with open(os.path.join(build.ROOT, *rel.split('/')), encoding='utf-8') as f:
            return f.read()

    def test_the_read_me_names_the_page(self):
        self.assertIn(build.AB.PAGE_REL, self.read('Read_Me_First.txt'))

    def test_task_numbers_read_as_words(self):
        for numbers, text in (([5], 'task 5'), ([1, 2], 'tasks 1 and 2'), ([3, 4, 6], 'tasks 3, 4 and 6'),
                              ([3, 4, 5, 8], 'tasks 3 to 5 and 8'), ([], '')):
            self.assertEqual(build.AB.tasks_text(numbers), text)


if __name__ == '__main__':
    unittest.main(verbosity=2)

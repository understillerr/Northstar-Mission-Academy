"""S6 release build checks (test_all step 7):  python test_release.py

  test_1  refusal: while no lesson is reviewed or published, build.py --release DEST exits 3, prints the count and
          writes nothing (DEST is not created). Run on the real course folder through the command line.
  test_2  non-empty path: the first lesson in the map is marked "status: reviewed" in a scratch COPY of its .md only
          (lessonlib.read_lesson is pointed at the copy inside this process); the release goes to a scratch folder.
          Checks: only that lesson's page and quiz ship; every other lesson link is plain text "not yet released";
          no module test ships (its module is not fully released); the copied capstones carry no link to an unreleased
          lesson; DEST verifies the way verify.py sections 1, 4 and 5 check the working folder (Markdown links,
          in-app links, aliases, embedded text, content hashes, manifest, nothing unlisted); no learner files;
          every app view renders from DEST in node; the working folder's build files and the lesson are unchanged.
  Phase 4 P0 (added, on a standalone fixture: a copy under ~ of only what build.py needs, statuses set in the copy):
  test_3  refusal with every lesson draft in the copy: exit 3, DEST not created, the copy unchanged (keeps the refusal
          tested once real lessons are reviewed and test_1 skips itself).
  test_4  Module 1's 7 lessons reviewed in the copy: its lessons, Mission and module test ship, no other lesson, no link
          to an unreleased lesson, DEST verifies; app_render_check runs on DEST in release mode AND in full mode (its
          pure-function, progress and quiz tests); prints a REPORT line (not a failure) of em dashes in the
          Reference_Library pages the release copied.
  test_5  the em-dash report finds exactly what it should on a synthetic folder.
  November 20, 2026 (sign-off in any order, releases in course order):
  test_6  build.held_back on synthetic maps: a signed-off module after an unsigned one is held; nothing is held when
          the signed-off modules are the first ones; an unwritten lesson in an earlier module holds the later ones.
  test_7  in the fixture copy only Module 2 is reviewed: exit 3, the message names Module 1, DEST not created, the copy
          unchanged.
  November 28, 2026 (range build B2, RANGE-DESIGN.txt section 4; keyguard.py names what it reads):
  test_9  no file in the course folder holds the facilitator-key marker as a line (keyguard.scan on the real folder).
  test_10 .gitignore keeps any folder named Northstar-facilitator out of git.
  test_11 the guard has teeth: on a fixture under ~ with a key file planted two folders deep (and a CRLF copy), scan
          finds exactly the planted files and not a document that names the marker inside a sentence.
  November 30, 2026 (range build B8, RANGE-DESIGN.txt 9.2; added, none of the above weakened; test_9 to test_11 unchanged).
  The real course folder now holds the range scripts, so test_2's release gets a made-up key source (make_fake_key) and
  ships range/ too; its checks are unchanged and cover the range files (manifest, nothing unlisted). On one fixture copy
  with the range scripts, a made-up key source and Module 0 reviewed, one release:
  test_12 the release holds a pack only at range/pack.nsk; range/ ships exactly the 8 scripts, README.txt, the 3 pages
          and the pack (not range-accept.sh, captures, run-b1.sh, r2-proof.sh); keyguard.scan over the release finds no
          marker line (the pack excluded by that exact path only); Mission 3's lab scripts are not in it outside the pack;
          the manifest lists every range file with its SHA-256.
  test_13 the pack decodes with the launcher's algorithm (written again here: $PackKey from range-start.ps1, XOR, raw
          deflate), both launcher scripts hold the same key, every member starts with the marker line; an empty pack and
          a member without the marker fail the rule.
  test_14 the decoded members equal the key source's files (build.KEY_FILES, debriefs/*.txt) and the packed Mission 3
          scripts by SHA-256, nothing more; a stale pack (key file changed, debrief added) fails.
  test_15 no ticket text, must-find line or debrief line from the decoded pack appears in Capstones,
          Reference_Library, Lessons or App (app.js, app.css, academy-data.js docs, course-v3.js) of the release
          or the course folder; a must-find line pasted into a page is found.
  test_15b the same scan on the course folder with the REAL key source's answers, when it is reachable ($NORTHSTAR_KEY_SOURCE
          or ~/Northstar-facilitator); skipped otherwise (CI, a shell without it).
  test_16 .gitignore holds *.nsk.
  test_17 refusal: with the key source missing, or one key file without its marker line, build.py --release exits
          build.KEY_SOURCE_MISSING (4, not 3), says why, writes nothing and leaves the copy unchanged.
  test_18 (S7-18) the pack carries evidence/s1.txt to s5.txt (the advisory report checker's patterns), each with the
          marker line and parsing as range-evidence.ps1 reads it (items 1 to N per variant; a gap or a stray line fails);
          their pattern lines are answer fragments for test_15 and 15b; a pasted pattern in a page is found; the real
          key source's pattern files parse too, when it is reachable.
Scratch folders go under the home folder (never the course folder or My_Work) and are removed afterwards.
"""
import collections
import contextlib
import hashlib
import io
import json
import os
import posixpath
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

WORKING = [build.DATA_REL, build.COURSE_JS_REL, build.HASHES_REL, build.MANIFEST_REL]


def read(path):
    with open(path, encoding='utf-8') as f:
        return f.read()


def sha_file(path):
    with open(path, 'rb') as f:
        return hashlib.sha256(f.read()).hexdigest()


def scratch():
    return tempfile.mkdtemp(prefix='northstar-s6-release-', dir=os.path.expanduser('~'))


def working_hashes():
    return {r: sha_file(os.path.join(L.COURSE, r)) for r in WORKING + ['_authoring/build/lesson_paths.json']}


def load_js(path, prefix):
    with open(path, encoding='utf-8', newline='') as f:
        raw = f.read()
    assert raw.startswith(prefix) and raw.endswith(';\r\n'), path
    return json.loads(raw[len(prefix):-3])


def statuses():
    c = collections.Counter()
    for rel in L.lesson_files():
        c[L.read_lesson(os.path.join(L.LESSONS_DIR, rel))[0].get('status')] += 1
    return c


class Release(unittest.TestCase):
    def test_1_refuses_while_nothing_is_reviewed(self):
        c = statuses()
        if c['reviewed'] or c['published']:
            self.skipTest('lessons are reviewed now; the refusal path is no longer reachable on the real folder')
        top = scratch()
        dest = os.path.join(top, 'release')
        before = working_hashes()
        try:
            r = subprocess.run([sys.executable, os.path.join(HERE, 'build.py'), '--release', dest],
                               capture_output=True, text=True, timeout=170)
            self.assertEqual(r.returncode, build.RELEASE_REFUSED, r.stdout[-1500:] + r.stderr[-1500:])
            self.assertIn('0 of %d lessons have status reviewed or published' % sum(c.values()), r.stdout)
            self.assertIn('%d draft' % c['draft'], r.stdout)
            self.assertFalse(os.path.exists(dest), 'refused release still wrote DEST')
            self.assertEqual(os.listdir(top), [])
            self.assertEqual(working_hashes(), before)
        finally:
            shutil.rmtree(top, ignore_errors=True)

    def test_2_one_reviewed_lesson_on_a_scratch_copy(self):
        lessons = L.load_map()[1]
        first = lessons[0]
        src = os.path.join(L.LESSONS_DIR, L.source_rel(first))
        top = scratch()
        dest = os.path.join(top, 'release')
        copy = os.path.join(top, 'lesson-copy.md')
        lesson_before = sha_file(src)
        before = working_hashes()
        shutil.copyfile(src, copy)
        with open(copy, encoding='utf-8', newline='') as f:
            text = f.read()
        # The first lesson may be draft, reviewed (after Module 1's sign-off) or published (after release 1, P5);
        # the copy is reviewed either way,
        # and every other lesson is forced to draft in memory below, so exactly one reviewed lesson exists.
        new, n = re.subn(r'^status: (?:draft|reviewed|published)(\r?)$', r'status: reviewed\1', text, count=1, flags=re.M)
        self.assertEqual(n, 1, 'first lesson has no "status: draft", "status: reviewed" or "status: published" line')
        with open(copy, 'w', encoding='utf-8', newline='') as f:
            f.write(new)
        orig = L.read_lesson
        self.assertEqual(orig(copy)[0].get('status'), 'reviewed')
        self.assertEqual(orig(copy)[1], orig(src)[1], 'the copy differs in more than its status')
        key = os.path.normcase(os.path.abspath(src))

        def patched(path, *a, **k):
            if os.path.normcase(os.path.abspath(path)) == key:
                return orig(copy, *a, **k)
            r = orig(path, *a, **k)
            meta = dict(r[0])
            if 'status' in meta:
                meta['status'] = 'draft'
            return type(r)((meta,) + tuple(r[1:])) if isinstance(r, tuple) else [meta] + list(r[1:])
        try:
            L.read_lesson = patched
            out = io.StringIO()
            fake_key = make_fake_key(os.path.join(top, 'key'))   # B8: the course folder holds the range scripts now
            with contextlib.redirect_stdout(out):
                rc = build.release(dest, key_source=fake_key)
            L.read_lesson = orig
            log = out.getvalue()
            self.assertEqual(rc, 0, log[-2000:])
            self.assertIn('Released 1 of %d lessons' % len(lessons), log)
            self.assertEqual(sha_file(src), lesson_before, 'the real lesson changed')
            self.assertEqual(working_hashes(), before, 'the working folder changed')
            self.check_dest(dest, first, lessons)
        finally:
            L.read_lesson = orig
            shutil.rmtree(top, ignore_errors=True)

    def check_dest(self, dest, first, lessons):
        os.chdir(dest)
        try:
            self._check_dest(dest, first, lessons)
        finally:
            os.chdir(HERE)

    def _check_dest(self, dest, first, lessons):
        work_cv3 = load_js(os.path.join(L.COURSE, build.COURSE_JS_REL), build.COURSE_JS_PREFIX)
        cv3 = load_js(build.COURSE_JS_REL, build.COURSE_JS_PREFIX)
        A = load_js(build.DATA_REL, build.PREFIX)
        docs, aliases = A['docs'], A['documentAliases']
        mods = [m for p in cv3['parts'] for m in p['modules']]
        ls = [l for m in mods for l in m['lessons']]
        # course index: one released lesson, every other lesson listed with no doc and marked unreleased
        self.assertEqual(len(ls), len(lessons))
        self.assertEqual([l['slug'] for l in ls if l['doc']], [first['slug']])
        self.assertTrue(all(l.get('unreleased') is True and l['doc'] is None for l in ls if l['slug'] != first['slug']))
        self.assertNotIn('unreleased', next(l for l in ls if l['slug'] == first['slug']))
        self.assertEqual(sorted(cv3['quizzes']), [first['slug']])
        self.assertEqual([m['number'] for m in mods if 'test' in m], [], 'a module test shipped for an unreleased module')
        self.assertTrue(cv3['glossary'] and all(r[2] == first['slug'] for r in cv3['glossary']))
        self.assertEqual([m['mission'] for m in mods], [m['mission'] for p in work_cv3['parts'] for m in p['modules']])
        # Lessons: course map, every overview and Mission, and the one lesson; nothing else
        want = {cv3['course_map'], cv3['abilities']} | {m['overview'] for m in mods} | {m['mission']['doc'] for m in mods if m['mission']['doc']}
        want |= {next(l for l in ls if l['slug'] == first['slug'])['doc']}
        files = {os.path.relpath(os.path.join(r, f), dest).replace(os.sep, '/') for r, _, fs in os.walk(dest) for f in fs}
        pics = pictures_of(docs, want)   # P4 (N5): the pictures the released pages use, and nothing else
        self.assertEqual({f for f in files if f.startswith('Lessons/')}, {k[:-5] + '.md' for k in want} | pics)
        for pic in pics:
            with open(os.path.join(dest, pic), 'rb') as f, open(os.path.join(L.COURSE, pic), 'rb') as g:
                self.assertEqual(f.read(), g.read(), 'released picture differs from the working copy: ' + pic)
        self.assertEqual({k for k in docs if k.startswith('Lessons/')}, want)
        # links to unreleased lessons are plain text everywhere (build pages and copied pages)
        outs = {}
        for m in L.load_map()[0]['modules']:
            for l in m['lessons']:
                outs[L.output_rel(dict(l, module=m))] = l
        for f in [f for f in files if f.endswith('.md')]:
            t = read(f)
            for mm in re.finditer(r'\]\(([^)#\s]+)(#[^)]*)?\)', t):
                tgt = os.path.normpath(os.path.join(os.path.dirname(f), mm.group(1).replace('%20', ' '))).replace(os.sep, '/')
                self.assertFalse(tgt in outs and outs[tgt]['slug'] != first['slug'], '%s links unreleased %s' % (f, tgt))
        overview1 = read(next(m for m in mods if any(l['slug'] == first['slug'] for l in m['lessons']))['overview'][:-5] + '.md')
        self.assertIn('not yet released', overview1)
        self.assertNotIn('not yet written', overview1)
        cmap = read(cv3['course_map'][:-5] + '.md')
        self.assertIn('1 of %d lessons are released so far' % len(lessons), cmap)
        cap = read('Capstones/02_Network_Investigation.md')
        self.assertNotIn('04-06_packet-capture.md', cap)
        self.assertIn('(Lesson 4.6, not yet released)', cap)
        for k in [k for k in files if k.startswith('Lessons/') or k == build.COURSE_JS_REL]:   # what the build writes
            self.assertNotIn('\u2014', read(k), k)
        # verify.py-style consistency inside DEST (sections 1, 4 and 5)
        broken = []
        for f in [f for f in files if f.endswith('.md')]:
            for mm in re.finditer(r'\]\(([^)#\s]+)(#[^)]*)?\)', read(f)):
                link = mm.group(1)
                if re.match(r'(https?:|mailto:|lesson:)', link):
                    continue
                if not os.path.exists(os.path.normpath(os.path.join(os.path.dirname(f), link.replace('%20', ' ')))):
                    broken.append((f, link))
        self.assertEqual(broken, [])
        self.assertEqual(dead_kit_links(docs, dest), [])
        dangling = sorted({d for doc in docs.values() for d in re.findall(r'data-doc="([^"]+)"', doc['html'])
                           if d not in docs and aliases.get(d) not in docs})
        self.assertEqual(dangling, [])
        self.assertEqual([k for k, v in aliases.items() if v not in docs], [])
        stale = [k for k in docs if os.path.exists(k[:-5] + '.md')
                 and read(k[:-5] + '.md') != docs[k]['text']]
        self.assertEqual(stale, [])
        self.assertEqual([k for k in docs if not os.path.exists(k[:-5] + '.md') and k.startswith('Lessons/')], [])
        ch = json.loads(read(build.HASHES_REL))
        self.assertEqual(set(ch), set(docs))
        self.assertEqual([k for k in docs if ch[k] != hashlib.sha256(docs[k]['text'].encode()).hexdigest()], [])
        man = json.loads(read(build.MANIFEST_REL))
        self.assertEqual([k for k, v in man.items() if not os.path.exists(k) or sha_file(k) != v], [])
        self.assertEqual(sorted(files - set(man) - {build.MANIFEST_REL}), [], 'files in DEST outside its manifest')
        self.assertEqual(sorted(set(man) - files), [])
        # no authoring or learner files
        self.assertEqual([f for f in files if f.startswith(('_authoring/', 'App/Local/')) or f in ('My_Work/progress.json', 'My_Work/progress.previous.json')], [])
        self.assertEqual([f for f in files if f.startswith('My_Work/') and not (f.startswith('My_Work/templates/')
                          or f == 'My_Work/README.md' or f.endswith('/00_HAND_IN_HERE.txt'))], [])
        for f in build.APP_FILES:
            if f == build.ENTRY_PAGE:   # December 18, 2026: same page apart from DEST's own cache keys (checked by check_cache_keys)
                self.assertEqual(untagged(f), untagged(os.path.join(L.COURSE, f)), f)
                check_cache_keys(self, dest)
                continue
            self.assertEqual(sha_file(f), sha_file(os.path.join(L.COURSE, f)), f)
        # every app view renders from DEST
        node = shutil.which('node')
        self.assertIsNotNone(node, 'node not found')
        js = os.path.join(HERE, 'app_render_check.js')
        r = subprocess.run([node, '-e', FROM_FILE, js, dest, 'release'], capture_output=True, text=True, timeout=170)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        o = json.loads(r.stdout)
        first_mod = next(m['number'] for m in mods if any(l['slug'] == first['slug'] for l in m['lessons']))
        self.assertEqual(sorted(o['errors']), sorted(2 * ['flashcard deck %s empty' % m['number'] for m in mods
                                                          if m['number'] != first_mod]),
                         'only empty decks (front and flipped) may differ')
        for k in ('badLinks', 'badDocs', 'lessonProblems', 'pure'):
            self.assertEqual(o[k], [], '%s: %s' % (k, o[k][:10]))
        c = o['counts']
        self.assertEqual(c['rendered'], 2 * c['routes'], 'some routes did not render')
        self.assertEqual((c['modules'], c['lessons'], c['glossary']), (len(mods), len(lessons), len(cv3['glossary'])))
        n_docs = len([k for k in docs if re.match(r'(Lessons|Capstones|03_Challenges|Lab_Toolkit|Reference_Library)/', k)])
        # 11 fixed views + the two Phase 5 views and one per track + one per shipped checkpoint (P5-3: none here) + every
        # module page + every Mission + the one lesson + every doc
        self.assertEqual(cv3['checkpoints'], [], 'a one-lesson release ships no checkpoint')
        # December 11, 2026: + portfolio/export and one writeup/<n> route per Mission (lab write-ups)
        self.assertEqual(c['routes'], 17 + len(cv3['cases']) + len(cv3['exammaps']) + len(cv3['tracks']) + len(cv3['checkpoints']) + len(mods) + 2 * len([m for m in mods if m['mission']['doc']]) + 1 + n_docs)
        check_tracks_released(self, dest, cv3)
        probe = ("const fs=require('fs'),vm=require('vm'),path=require('path');const root=process.argv[1];"
                 "const ctx={console:console};vm.createContext(ctx);"
                 "for(const f of ['App/academy-data.js','App/course-v3.js','App/app.js'])"
                 "vm.runInContext(fs.readFileSync(path.join(root,f),'utf8'),ctx);"
                 "vm.runInContext('this.__A=ACADEMY;this.__C=COURSE_V3;',ctx);const App=ctx.NorthstarApp;"
                 "const idx=App.buildIndex(ctx.__C,ctx.__A);const out={};"
                 "for(const m of idx.modules){const h=App.renderRoute({idx:idx,A:ctx.__A,progress:App.emptyProgress(),"
                 "ui:{fc:{deck:'all',i:0,flipped:false,order:null}},pc:null,now:0},'#module/'+m.number).html;"
                 "out[m.number]=[(h.match(/class=\"badge muted\">not yet released</g)||[]).length,(h.match(/not yet written/g)||[]).length];}"
                 "console.log(JSON.stringify(out));")
        r = subprocess.run([node, '-e', probe, dest], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        badges = json.loads(r.stdout)
        for m in mods:
            n_un = sum(1 for l in m['lessons'] if l.get('unreleased'))
            self.assertEqual(badges[str(m['number'])], [n_un, 0], 'module %s page badges' % m['number'])


# ------------------------------------------------------------------ Phase 4 P0 (added; test_1 and test_2 unchanged)
# A standalone fixture: a copy of only what build.py needs, under a scratch folder in the home folder. build.py run from
# the copy treats the copy as its course root (lessonlib derives the root from the tool's own path), so every lesson
# status change happens in the copy only, and the release runs through the real command line.
FIXTURE_TOOLS = {'build': ['build.py', 'lessonlib.py', 'quizlib.py', 'tracklib.py', 'abilitylib.py', 'pagemarks.py', 'minutes.py', 'caselib.py'], 'render': ['mdrender.py'],
                 'curriculum': ['curriculum_v3.json']}
STATUS_LINE = re.compile(r'^status: (draft|reviewed|published)(\r?)$', re.M)
EM_DASH = '\u2014'
REFERENCE_ROOT = 'Reference_Library/'
BADGE_PROBE = (
    "const fs=require('fs'),vm=require('vm'),path=require('path');const root=process.argv[1];"
    "const ctx={console:console};vm.createContext(ctx);"
    "for(const f of ['App/academy-data.js','App/course-v3.js','App/app.js'])"
    "vm.runInContext(fs.readFileSync(path.join(root,f),'utf8'),ctx);"
    "vm.runInContext('this.__A=ACADEMY;this.__C=COURSE_V3;',ctx);const App=ctx.NorthstarApp;"
    "const idx=App.buildIndex(ctx.__C,ctx.__A);const out={};"
    "for(const m of idx.modules){const h=App.renderRoute({idx:idx,A:ctx.__A,progress:App.emptyProgress(),"
    "ui:{fc:{deck:'all',i:0,flipped:false,order:null}},pc:null,now:0},'#module/'+m.number).html;"
    "out[m.number]=[(h.match(/class=\"badge muted\">not yet released</g)||[]).length,(h.match(/not yet written/g)||[]).length];}"
    "console.log(JSON.stringify(out));")


# Phase 5 (November 20, 2026): in a release, each role track lists every one of its lessons; a released lesson is a
# link, an unreleased one is "not yet released" with no link; the Security+ map never links an unreleased lesson.
TRACK_PROBE = (
    "const fs=require('fs'),vm=require('vm'),path=require('path');const root=process.argv[1];"
    "const ctx={console:console};vm.createContext(ctx);"
    "for(const f of ['App/academy-data.js','App/course-v3.js','App/app.js'])"
    "vm.runInContext(fs.readFileSync(path.join(root,f),'utf8'),ctx);"
    "vm.runInContext('this.__A=ACADEMY;this.__C=COURSE_V3;',ctx);const App=ctx.NorthstarApp;"
    "const idx=App.buildIndex(ctx.__C,ctx.__A);const c={idx:idx,A:ctx.__A,progress:App.emptyProgress(),ui:{},pc:null,now:0};"
    "const out={secplus:App.renderRoute(c,'#secplus').html};"
    "for(const k of Object.keys(ctx.__C.exammaps||{})){out['exam/'+k]=App.renderRoute(c,'#exam/'+k).html;}"
    "for(const t of ctx.__C.tracks){out[t.id]=App.renderRoute(c,'#tracks/'+t.id).html;}"
    "console.log(JSON.stringify(out));")


def check_tracks_released(tc, dest, cv3):
    node = shutil.which('node')
    r = subprocess.run([node, '-e', TRACK_PROBE, dest], capture_output=True, text=True, timeout=120)
    tc.assertEqual(r.returncode, 0, r.stderr[-2000:])
    html = json.loads(r.stdout)
    ls = {l['slug']: l for p in cv3['parts'] for m in p['modules'] for l in m['lessons']}
    unreleased = {s for s, l in ls.items() if l.get('unreleased')}
    tc.assertTrue(unreleased, 'the fixture release should hold lessons back')
    tc.assertEqual(len(cv3['tracks']), 3)
    for t in cv3['tracks']:
        h = html[t['id']]
        held = [s for s in t['lessons'] if s in unreleased]
        shown = t['lessons'] + t['project'].get('lessons', []) + [s for x in t['extras'] for s in x['lessons'] + x['needs']]
        tc.assertEqual(h.count('class="badge muted">not yet released<'), sum(s in unreleased for s in shown), 'track %s badges' % t['id'])
        tc.assertEqual([s for s in held if 'href="#lesson/%s"' % s in h], [], 'track %s links an unreleased lesson' % t['id'])
        tc.assertEqual([s for s in t['lessons'] if s not in unreleased and 'href="#lesson/%s"' % s not in h], [],
                       'track %s misses a released lesson link' % t['id'])
        tc.assertEqual(t['minutes'], sum(ls[s]['minutes'] for s in t['lessons']), 'track %s minutes' % t['id'])
    tc.assertEqual([s for s in unreleased if 'href="#lesson/%s"' % s in html['secplus']], [], 'the map links an unreleased lesson')
    tc.assertIn('not yet released', html['secplus'])
    tc.assertEqual(sorted(cv3['exammaps']), ['cysa', 'sc200'])   # Phase G: the same rule for the CySA+ and SC-200 maps
    for k in cv3['exammaps']:
        tc.assertEqual([s for s in unreleased if 'href="#lesson/%s"' % s in html['exam/' + k]], [], 'map %s links an unreleased lesson' % k)


def pictures_of(docs, keys):
    """Phase 4 P4 (N5): Lessons paths of the picture files the given pages (doc keys) use."""
    out = set()
    for k in keys:
        for _alt, target in build.IMAGE_LINE.findall(docs.get(k, {}).get('text', '')):
            out.add(posixpath.join(posixpath.dirname(k), target))
    return out


def make_fixture(top):
    """Copy into top/course: every package file the working SHA256_Manifest.json lists except Lessons (a release
    regenerates those) plus the manifest; _authoring/lessons; _authoring/build/lab_tools.json and lesson_paths.json;
    build.py, lessonlib.py, quizlib.py, mdrender.py and curriculum_v3.json. Returns the copy's root."""
    root = os.path.join(top, 'course')
    man = json.loads(read(os.path.join(L.COURSE, build.MANIFEST_REL)))
    for rel in [k for k in man if not k.startswith(L.OUTPUT_ROOT + '/')] + [build.MANIFEST_REL]:
        os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
        shutil.copyfile(os.path.join(L.COURSE, rel), os.path.join(root, rel))
    shutil.copytree(L.LESSONS_DIR, os.path.join(root, '_authoring', 'lessons'),
                    ignore=shutil.ignore_patterns('__pycache__'))
    os.makedirs(os.path.join(root, '_authoring', 'build'))
    for n in ('lab_tools.json', 'computer_needs.json', 'lesson_paths.json', 'tracks.json', 'prereq_marks.json', 'mission_times.json', 'minutes_reasons.json', 'secplus_sy0-801.json',   # P5 adds tracks and secplus
              'exam_cysa_cs0-004.json', 'exam_sc-200.json', 'release.json', 'abilities.json'):   # Phase G; MF-269
        shutil.copyfile(os.path.join(L.AUTHORING, 'build', n), os.path.join(root, '_authoring', 'build', n))
    shutil.copytree(os.path.join(L.AUTHORING, 'build', 'checkpoints'), os.path.join(root, '_authoring', 'build', 'checkpoints'))   # P5-3
    shutil.copytree(os.path.join(L.AUTHORING, 'cases'), os.path.join(root, '_authoring', 'cases'))   # R-23
    for sub, names in FIXTURE_TOOLS.items():
        os.makedirs(os.path.join(root, '_authoring', 'tools', sub))
        for n in names:
            shutil.copyfile(os.path.join(L.TOOLS, sub, n), os.path.join(root, '_authoring', 'tools', sub, n))
    return root


def set_statuses(root, reviewed):
    """In the fixture copy only: every lesson's front-matter status becomes draft, except the slugs in reviewed
    (status reviewed). Works whatever the real statuses are, so these tests keep running once Phase 4 reviews lessons.
    Returns slug -> status as lessonlib reads it back from the copy."""
    got = {}
    for l in L.load_map()[1]:
        path = os.path.join(root, '_authoring', 'lessons', L.source_rel(l))
        if not os.path.exists(path):
            continue
        with open(path, encoding='utf-8', newline='') as f:
            text = f.read()
        want = 'reviewed' if l['slug'] in reviewed else 'draft'
        new, n = STATUS_LINE.subn(lambda mm: 'status: %s%s' % (want, mm.group(2)), text, count=1)
        assert n == 1, 'no status line: ' + path
        if new != text:
            with open(path, 'w', encoding='utf-8', newline='') as f:
                f.write(new)
        got[l['slug']] = L.read_lesson(path)[0].get('status')
    return got


def tree_hashes(root):
    out = {}
    for r, ds, fs in os.walk(root):
        ds[:] = [d for d in ds if d != '__pycache__']
        for f in fs:
            out[os.path.relpath(os.path.join(r, f), root).replace(os.sep, '/')] = sha_file(os.path.join(r, f))
    return out


def em_dash_report(base, rels):
    """P0 (d): [(rel, count)] for the Reference_Library pages among rels (paths under base) that hold an em dash.
    A report, not a failure: Owner decides in P5 whether to fix them."""
    out = []
    for rel in sorted(rels):
        if rel.startswith(REFERENCE_ROOT) and rel.endswith('.md'):
            n = read(os.path.join(base, rel)).count(EM_DASH)
            if n:
                out.append((rel, n))
    return out


def release_reference_pages():
    """The Reference_Library pages a release copies: the working manifest's entries there (release() copies every
    manifest entry outside Lessons and the three build-written files)."""
    man = json.loads(read(os.path.join(L.COURSE, build.MANIFEST_REL)))
    return [k for k in man if k.startswith(REFERENCE_ROOT)]


def dead_kit_links(docs, root):
    """MF-177: the lab kit links of every doc, followed as the app's page follows them (base App/), that hit no file in root."""
    return sorted({(k, h) for k, d in docs.items() for h in re.findall(r'href="([^"]*Lab_Toolkit/[^"]*)"(?! data-doc)', d['html'])
                   if not h.startswith('../Lab_Toolkit/') or not build.real_file(posixpath.normpath('App/' + h), root)})


class ReleaseFixture(unittest.TestCase):
    """P0 (a) to (d) on a standalone fixture copy under ~ (one copy per run, removed afterwards)."""

    @classmethod
    def setUpClass(cls):
        cls.top = tempfile.mkdtemp(prefix='northstar-p0-fixture-', dir=os.path.expanduser('~'))
        cls.root = make_fixture(cls.top)
        cls.lessons = L.load_map()[1]
        cls.real_lessons = {rel: sha_file(os.path.join(L.LESSONS_DIR, rel)) for rel in L.lesson_files()}
        cls.real_working = working_hashes()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.top, ignore_errors=True)

    def real_untouched(self):
        self.assertEqual(working_hashes(), self.real_working, 'the working folder changed')
        self.assertEqual({rel: sha_file(os.path.join(L.LESSONS_DIR, rel)) for rel in L.lesson_files()},
                         self.real_lessons, 'a real lesson or quiz changed')

    def run_release(self, dest):
        return subprocess.run([sys.executable, '-B', os.path.join(self.root, '_authoring', 'tools', 'build', 'build.py'),
                               '--release', dest], capture_output=True, text=True, timeout=170, cwd=self.top)

    def test_3_fixture_refuses_with_every_lesson_draft(self):
        """(a) the refusal keeps a test after real lessons are reviewed: every lesson draft in the copy, exit 3,
        DEST not created, the copy unchanged."""
        got = set_statuses(self.root, set())
        self.assertEqual(len(got), len(self.lessons))
        self.assertEqual(set(got.values()), {'draft'})
        before = tree_hashes(self.root)
        dest = os.path.join(self.top, 'refused-release')
        r = self.run_release(dest)
        self.assertEqual(r.returncode, build.RELEASE_REFUSED, r.stdout[-1500:] + r.stderr[-1500:])
        self.assertIn('RELEASE REFUSED, nothing written: 0 of %d lessons have status reviewed or published (%d draft).'
                      % (len(self.lessons), len(self.lessons)), r.stdout)
        self.assertFalse(os.path.exists(dest), 'refused release still wrote DEST')
        self.assertEqual(sorted(os.listdir(self.top)), ['course'])
        self.assertEqual(tree_hashes(self.root), before, 'a refused release changed the fixture copy')
        self.real_untouched()

    def test_4_fixture_releases_module_1_whole(self):
        """(b) The first module in the map reviewed in the copy only (Module 1's 7 lessons until S6-5; Module 0's 6 since
        Module 0 moved to the top on November 28, 2026): its lessons, Mission and module test ship, no other
        lesson, no link to an unreleased lesson; (c) app_render_check's pure-function, progress and quiz tests run on
        the release; (d) report the em dashes in the Reference_Library pages it copied."""
        mods_map = L.load_map()[0]['modules']
        m1 = mods_map[0]
        slugs1 = [l['slug'] for l in m1['lessons']]
        self.assertEqual((m1['number'], len(slugs1)), ('0', 6))
        n = len(slugs1)
        got = set_statuses(self.root, set(slugs1))
        self.assertEqual(sorted(s for s, v in got.items() if v == 'reviewed'), sorted(slugs1))
        self.assertEqual(collections.Counter(got.values()), {'draft': len(self.lessons) - n, 'reviewed': n})
        dest = os.path.join(self.top, 'release-module-1')
        r = self.run_release(dest)
        self.assertEqual(r.returncode, 0, r.stdout[-2000:] + r.stderr[-2000:])
        self.assertIn('Released %d of %d lessons' % (n, len(self.lessons)), r.stdout)
        self.real_untouched()
        os.chdir(dest)
        try:
            self._check_module_1(dest, m1, slugs1)
        finally:
            os.chdir(HERE)

    def _check_module_1(self, dest, m1, slugs1):
        work_cv3 = load_js(os.path.join(L.COURSE, build.COURSE_JS_REL), build.COURSE_JS_PREFIX)
        work_mods = [m for p in work_cv3['parts'] for m in p['modules']]
        cv3 = load_js(build.COURSE_JS_REL, build.COURSE_JS_PREFIX)
        A = load_js(build.DATA_REL, build.PREFIX)
        docs, aliases = A['docs'], A['documentAliases']
        mods = [m for p in cv3['parts'] for m in p['modules']]
        ls = [l for m in mods for l in m['lessons']]
        n1 = m1['number']
        # MF-177: the toolkit page ships, and every kit link in the release finds its file; a kit taken away is found
        self.assertEqual(dead_kit_links(docs, dest), [])
        self.assertIn('href="../Lab_Toolkit/Module27/mission27-lab-kit.zip" download', docs['Lab_Toolkit/README.html']['html'])
        self.assertTrue(dead_kit_links(docs, os.path.join(dest, 'App')))
        # course index: exactly Module 1's lessons have docs; every other lesson is listed, unreleased, with no doc
        self.assertEqual(len(ls), len(self.lessons))
        self.assertEqual([l['slug'] for l in ls if l['doc']], slugs1)
        self.assertTrue(all(l.get('unreleased') is True and l['doc'] is None for l in ls if l['slug'] not in slugs1))
        self.assertTrue(all('unreleased' not in l and l['status'] == 'reviewed' for l in ls if l['slug'] in slugs1))
        self.assertEqual(sorted(cv3['quizzes']), sorted(slugs1), 'quizzes shipped must be the first module\'s')
        for s in slugs1:
            self.assertEqual(cv3['quizzes'][s], work_cv3['quizzes'][s], 'quiz of %s changed in the release' % s)
        # module test: Module 1's ships, the same questions as the working build; no other module's
        self.assertEqual([m['number'] for m in mods if 'test' in m], [n1])
        self.assertEqual(next(m for m in mods if m['number'] == n1)['test'],
                         next(m for m in work_mods if m['number'] == n1)['test'])
        self.assertTrue(next(m for m in mods if m['number'] == n1)['test'])
        # Missions: as in the working folder; Module 1's Mission page is in DEST
        self.assertEqual([m['mission'] for m in mods], [m['mission'] for m in work_mods])
        mis1 = next(m for m in mods if m['number'] == n1)['mission']['doc']
        self.assertTrue(mis1 and mis1 in docs and os.path.exists(mis1[:-5] + '.md'), 'Module 1 Mission missing')
        self.assertTrue(all(l['slug'] in slugs1 for l in ls if l['doc']))
        self.assertTrue(set(g[2] for g in cv3['glossary']) <= set(slugs1) and cv3['glossary'])
        # Lessons: course map, every overview and Mission, the first module's lessons; nothing else (files and docs)
        lesson_docs = {l['doc'] for l in ls if l['doc']}
        self.assertEqual(len(lesson_docs), len(slugs1))
        want = {cv3['course_map'], cv3['abilities']} | {m['overview'] for m in mods} | {m['mission']['doc'] for m in mods if m['mission']['doc']}
        want |= lesson_docs
        files = {os.path.relpath(os.path.join(r, f), dest).replace(os.sep, '/') for r, _, fs in os.walk(dest) for f in fs}
        pics = pictures_of(docs, want)   # P4 (N5): the pictures the released pages use, and nothing else
        self.assertEqual({f for f in files if f.startswith('Lessons/')}, {k[:-5] + '.md' for k in want} | pics)
        for pic in pics:
            with open(os.path.join(dest, pic), 'rb') as f, open(os.path.join(L.COURSE, pic), 'rb') as g:
                self.assertEqual(f.read(), g.read(), 'released picture differs from the working copy: ' + pic)
        self.assertEqual({k for k in docs if k.startswith('Lessons/')}, want)
        # no link to an unreleased lesson: Markdown links in every copied or built page, data-doc in every doc
        unrel = {}
        for m in L.load_map()[0]['modules']:
            for l in m['lessons']:
                if l['slug'] not in slugs1:
                    unrel[L.output_rel(dict(l, module=m))] = l
        unrel_keys = {k[:-3] + '.html' for k in unrel}
        for f in [f for f in files if f.endswith('.md')]:
            for mm in re.finditer(r'\]\(([^)#\s]+)(#[^)]*)?\)', read(f)):
                tgt = os.path.normpath(os.path.join(os.path.dirname(f), mm.group(1).replace('%20', ' '))).replace(os.sep, '/')
                self.assertNotIn(tgt, unrel, '%s links unreleased %s' % (f, tgt))
        for k, d in docs.items():
            for t in re.findall(r'data-doc="([^"]+)"', d['html']):
                self.assertNotIn(aliases.get(t, t), unrel_keys, '%s links unreleased %s' % (k, t))
        self.assertEqual([k for k, v in aliases.items() if v in unrel_keys], [])
        ov = {m['number']: read(m['overview'][:-5] + '.md') for m in mods}
        self.assertNotIn('not yet released', ov[n1])
        self.assertNotIn('not yet written', ov[n1])
        self.assertTrue(all('not yet released' in t and 'not yet written' not in t for n, t in ov.items() if n != n1))
        last = read(next(l for l in ls if l['slug'] == slugs1[-1])['doc'][:-5] + '.md')
        self.assertIn('](99_Mission.md)', last, 'Lesson %s should lead to the Mission' % slugs1[-1])
        cmap = read(cv3['course_map'][:-5] + '.md')
        self.assertIn('%d of %d lessons are released so far' % (len(slugs1), len(self.lessons)), cmap)
        for k in [k for k in files if k.startswith('Lessons/') or k == build.COURSE_JS_REL]:   # what the build writes
            self.assertNotIn(EM_DASH, read(k), k)
        # verify.py-style consistency inside DEST (sections 1, 4 and 5)
        broken = []
        for f in [f for f in files if f.endswith('.md')]:
            for mm in re.finditer(r'\]\(([^)#\s]+)(#[^)]*)?\)', read(f)):
                link = mm.group(1)
                if re.match(r'(https?:|mailto:|lesson:)', link):
                    continue
                if not os.path.exists(os.path.normpath(os.path.join(os.path.dirname(f), link.replace('%20', ' ')))):
                    broken.append((f, link))
        self.assertEqual(broken, [])
        self.assertEqual(dead_kit_links(docs, dest), [])
        dangling = sorted({d for doc in docs.values() for d in re.findall(r'data-doc="([^"]+)"', doc['html'])
                           if d not in docs and aliases.get(d) not in docs})
        self.assertEqual(dangling, [])
        self.assertEqual([k for k, v in aliases.items() if v not in docs], [])
        self.assertEqual([k for k in docs if os.path.exists(k[:-5] + '.md') and read(k[:-5] + '.md') != docs[k]['text']], [])
        self.assertEqual([k for k in docs if not os.path.exists(k[:-5] + '.md') and k.startswith('Lessons/')], [])
        ch = json.loads(read(build.HASHES_REL))
        self.assertEqual(set(ch), set(docs))
        self.assertEqual([k for k in docs if ch[k] != hashlib.sha256(docs[k]['text'].encode()).hexdigest()], [])
        man = json.loads(read(build.MANIFEST_REL))
        self.assertEqual([k for k, v in man.items() if not os.path.exists(k) or sha_file(k) != v], [])
        self.assertEqual(sorted(files - set(man) - {build.MANIFEST_REL}), [], 'files in DEST outside its manifest')
        self.assertEqual(sorted(set(man) - files), [])
        self.assertEqual([f for f in files if f.startswith(('_authoring/', 'App/Local/')) or f in ('My_Work/progress.json', 'My_Work/progress.previous.json')], [])
        self.assertEqual([f for f in files if f.startswith('My_Work/') and not (f.startswith('My_Work/templates/')
                          or f == 'My_Work/README.md' or f.endswith('/00_HAND_IN_HERE.txt'))], [])
        for f in build.APP_FILES:
            if f == build.ENTRY_PAGE:   # December 18, 2026: same page apart from DEST's own cache keys (checked by check_cache_keys)
                self.assertEqual(untagged(f), untagged(os.path.join(L.COURSE, f)), f)
                check_cache_keys(self, dest)
                continue
            self.assertEqual(sha_file(f), sha_file(os.path.join(L.COURSE, f)), f)
        # every view renders from DEST (release mode), with the same expectations as test_2 scaled to the first module's lessons
        node = shutil.which('node')
        self.assertIsNotNone(node, 'node not found')
        js = os.path.join(HERE, 'app_render_check.js')
        empty_decks = sorted(2 * ['flashcard deck %s empty' % m['number'] for m in mods if m['number'] != n1])
        r = subprocess.run([node, '-e', FROM_FILE, js, dest, 'release'], capture_output=True, text=True, timeout=170)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        o = json.loads(r.stdout)
        self.assertEqual(sorted(o['errors']), empty_decks, 'only empty decks (front and flipped) may differ')
        for k in ('badLinks', 'badDocs', 'lessonProblems'):
            self.assertEqual(o[k], [], '%s: %s' % (k, o[k][:10]))
        c = o['counts']
        self.assertEqual(c['rendered'], 2 * c['routes'], 'some routes did not render')
        n_docs = len([k for k in docs if re.match(r'(Lessons|Capstones|03_Challenges|Lab_Toolkit|Reference_Library)/', k)])
        self.assertEqual(cv3['checkpoints'], [], 'P5-3: checkpoint 1 needs Modules 0 to 7, so a first-module release ships none')
        # December 11, 2026: + portfolio/export and one writeup/<n> route per Mission (lab write-ups)
        self.assertEqual(c['routes'], 17 + len(cv3['cases']) + len(cv3['exammaps']) + len(cv3['tracks']) + len(cv3['checkpoints']) + len(mods) + 2 * len([m for m in mods if m['mission']['doc']]) + len(slugs1) + n_docs)
        check_tracks_released(self, dest, cv3)
        # (c) the same script without "release": pure functions, boot, progress, safe save and S4 quiz/module-test
        # tests run on the release (they need lessons 1 and 2 released, which Module 1 gives)
        r = subprocess.run([node, '-e', FROM_FILE, js, dest], capture_output=True, text=True, timeout=170)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        o = json.loads(r.stdout)
        self.assertEqual(o['pure'], [], 'pure-function tests failed on the release: %s' % o['pure'][:10])
        self.assertEqual(sorted(o['errors']), empty_decks, 'full run errors: %s' % o['errors'][:10])
        for k in ('badLinks', 'badDocs', 'lessonProblems'):
            self.assertEqual(o[k], [], 'full run %s: %s' % (k, o[k][:10]))
        c = o['counts']
        self.assertEqual((c['quizLessons'], c['moduleTests']), (len(slugs1), 1), 'S4 tests did not run on the first module\'s quizzes and 1 test')
        self.assertEqual(c['rendered'], 2 * c['routes'])
        self.assertGreater(c['searchPhishing'], 0)
        self.assertGreater(c['quizItems'], 0)
        # module pages: badges for unreleased lessons only
        r = subprocess.run([node, '-e', BADGE_PROBE, dest], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        badges = json.loads(r.stdout)
        for m in mods:
            self.assertEqual(badges[str(m['number'])], [sum(1 for l in m['lessons'] if l.get('unreleased')), 0],
                             'module %s page badges' % m['number'])
        # (d) report, not a failure: em dashes in the Reference_Library pages this release copied
        rep = em_dash_report(dest, files)
        self.assertEqual(rep, em_dash_report(L.COURSE, release_reference_pages()), 'the release changed reference pages')
        print('\nREPORT (not a failure): em dashes in %d of %d Reference_Library pages a release copies (%d in all)%s'
              % (len(rep), len([f for f in files if f.startswith(REFERENCE_ROOT) and f.endswith('.md')]),
                 sum(n for _r, n in rep), ''.join('\n  %s: %d' % x for x in rep[:5]) + ('\n  ... and %d more' % (len(rep) - 5) if len(rep) > 5 else '')))

    def test_5_em_dash_report_finds_what_it_should(self):
        """(d) the report itself: finds em dashes only in Reference_Library .md pages, counts them, ignores en
        dashes and other folders. Then prints the report for the working folder's release pages."""
        top = tempfile.mkdtemp(prefix='northstar-p0-emdash-', dir=os.path.expanduser('~'))
        try:
            pages = {'Reference_Library/a.md': 'one \u2014 here', 'Reference_Library/b.md': 'en \u2013 dash only',
                     'Reference_Library/sub/d.md': '\u2014 two \u2014', 'Lab_Toolkit/c.md': 'other \u2014 folder',
                     'Reference_Library/e.txt': 'not a page \u2014'}
            for rel, t in pages.items():
                os.makedirs(os.path.dirname(os.path.join(top, rel)), exist_ok=True)
                with open(os.path.join(top, rel), 'w', encoding='utf-8') as f:
                    f.write(t)
            self.assertEqual(em_dash_report(top, pages), [('Reference_Library/a.md', 1), ('Reference_Library/sub/d.md', 2)])
        finally:
            shutil.rmtree(top, ignore_errors=True)
        rels = release_reference_pages()
        self.assertTrue(rels, 'no Reference_Library pages in the manifest')
        rep = em_dash_report(L.COURSE, rels)
        print('\nREPORT (not a failure): working folder, %d of %d Reference_Library pages a release copies hold em dashes'
              % (len(rep), len([r for r in rels if r.endswith('.md')])))

    def test_6_held_back_rule(self):
        mods = [{'number': 1, 'lessons': [{'slug': 'a'}, {'slug': 'b'}]}, {'number': 2, 'lessons': [{'slug': 'c'}]},
                {'number': 3, 'lessons': [{'slug': 'd'}, {'slug': 'e'}]}]
        held = lambda st: build.held_back(mods, st.get)
        self.assertEqual(held({}), [])
        self.assertEqual(held({'a': 'reviewed'}), [])
        self.assertEqual(held({'a': 'reviewed', 'b': 'published', 'c': 'reviewed'}), [])
        self.assertEqual(held({'a': 'reviewed', 'b': 'reviewed', 'c': 'reviewed', 'd': 'reviewed', 'e': 'published'}), [])
        self.assertEqual(held({'c': 'reviewed'}), ['c'])
        self.assertEqual(held({'a': 'reviewed', 'c': 'reviewed'}), ['c'], 'Module 1 is only partly signed off')
        self.assertEqual(held({'a': 'reviewed', 'b': 'draft', 'c': 'reviewed'}), ['c'])
        self.assertEqual(held({'a': 'reviewed', 'b': 'reviewed', 'd': 'reviewed', 'e': 'published'}), ['d', 'e'])
        self.assertEqual(held({'a': 'reviewed', 'b': 'reviewed', 'c': 'reviewed', 'd': 'reviewed'}), [],
                         'a partly signed-off module ships its signed-off lessons when every earlier module is done')

    def test_7_fixture_refuses_module_2_alone(self):
        mods_map = L.load_map()[0]['modules']
        slugs2 = [l['slug'] for l in mods_map[1]['lessons']]
        got = set_statuses(self.root, set(slugs2))
        self.assertEqual(sorted(s for s, v in got.items() if v == 'reviewed'), sorted(slugs2))
        before = tree_hashes(self.root)
        dest = os.path.join(self.top, 'refused-held-release')
        r = self.run_release(dest)
        self.assertEqual(r.returncode, build.RELEASE_REFUSED, r.stdout[-1500:] + r.stderr[-1500:])
        self.assertIn('RELEASE REFUSED, nothing written: %d lessons are reviewed or published, but a release ships '
                      'modules in course order and Module %s is not signed off yet' % (len(slugs2), mods_map[0]['number']),
                      r.stdout)
        self.assertFalse(os.path.exists(dest), 'refused release still wrote DEST')
        self.assertEqual(tree_hashes(self.root), before, 'a refused release changed the fixture copy')
        self.real_untouched()

    @staticmethod
    def cases_all():
        with open(os.path.join(L.AUTHORING, 'cases', 'cases.json'), encoding='utf-8') as f:
            return json.load(f)['cases']

    def test_8_fixture_checkpoint_ships_with_its_modules(self):
        """P5-3: with Modules 0 to 7 reviewed in the copy (Modules 1 to 7 until S6-5 moved Module 0 to the top), the release ships checkpoint 1 (the same questions as its
        file) and no other; its card is on Module 7's page only, the roadmap has one checkpoint row, its page renders
        with every question, and checkpoint 2's route is not found."""
        mods_map = L.load_map()[0]['modules']
        slugs = {l['slug'] for m in mods_map[:8] for l in m['lessons']}
        self.assertEqual([m['number'] for m in mods_map[:8]], ['0', '1', '2', '3', '4', '5', '6', '7'])
        got = set_statuses(self.root, slugs)
        self.assertEqual({s for s, v in got.items() if v == 'reviewed'}, slugs)
        dest = os.path.join(self.top, 'release-modules-0-to-7')
        r = self.run_release(dest)
        self.assertEqual(r.returncode, 0, r.stdout[-2000:] + r.stderr[-2000:])
        self.assertIn('Released %d of %d lessons' % (len(slugs), len(self.lessons)), r.stdout)
        self.real_untouched()
        cv3 = load_js(os.path.join(dest, build.COURSE_JS_REL), build.COURSE_JS_PREFIX)
        with open(os.path.join(build.CHECKPOINTS, 'checkpoint-1.json'), encoding='utf-8') as f:
            src = json.load(f)
        self.assertEqual([c['number'] for c in cv3['checkpoints']], [1])
        self.assertEqual(cv3['checkpoints'][0]['questions'], src['questions'])
        # R-23: a case ships only when every lesson it needs, and the one it follows, is released; never its plain key
        want = [c['id'] for c in self.cases_all() if set(c['needs']) | set(c['tracks'].values()) <= slugs]
        self.assertEqual([c['id'] for c in cv3['cases']], want)
        self.assertEqual(want, ['boatyard', 'loom'])
        self.assertFalse(os.path.exists(os.path.join(dest, '_authoring')))
        self.assertEqual(cv3['checkpoints'][0]['covers'], [m['number'] for m in mods_map[:8]])
        probe = ("const fs=require('fs'),vm=require('vm'),path=require('path');const root=process.argv[1];"
                 "const ctx={console:console};vm.createContext(ctx);"
                 "for(const f of ['App/academy-data.js','App/course-v3.js','App/app.js'])"
                 "vm.runInContext(fs.readFileSync(path.join(root,f),'utf8'),ctx);"
                 "vm.runInContext('this.__A=ACADEMY;this.__C=COURSE_V3;',ctx);const App=ctx.NorthstarApp;"
                 "const idx=App.buildIndex(ctx.__C,ctx.__A);const c={idx:idx,A:ctx.__A,progress:App.emptyProgress(),ui:{},pc:null,now:0};"
                 "const out={home:App.renderRoute(c,'#home').html,cp1:App.renderRoute(c,'#checkpoint/1').html,"
                 "cp2:App.renderRoute(c,'#checkpoint/2').route.view,cards:{}};"
                 "for(const m of idx.modules){out.cards[m.number]=App.renderRoute(c,'#module/'+m.number).html.indexOf('id=\"checkpoint\"')>=0;}"
                 "console.log(JSON.stringify(out));")
        node = shutil.which('node')
        r = subprocess.run([node, '-e', probe, dest], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        o = json.loads(r.stdout)
        self.assertEqual([n for n, v in o['cards'].items() if v], ['7'])
        self.assertEqual(o['home'].count('class="checkpoint-row"'), 1)
        self.assertEqual(o['cp1'].count('<fieldset class="qitem">'), 25)
        self.assertNotIn('not yet released', o['cp1'])
        self.assertEqual(o['cp2'], 'notfound')


class KeyGuard(unittest.TestCase):
    """Range build B2: the facilitator's key never sits in the course folder or its git repo."""

    def test_9_no_facilitator_key_in_the_course_folder(self):
        import keyguard
        hits, big = keyguard.scan(L.COURSE)
        print('keyguard: %d files over 4 MB skipped: %s' % (len(big), ', '.join(big)))
        self.assertEqual(hits, [], 'facilitator key marker found in the course folder')

    def test_10_gitignore_keeps_the_facilitator_folder_out(self):
        lines = [x.strip() for x in read(os.path.join(L.COURSE, '.gitignore')).splitlines()]
        self.assertIn('**/Northstar-facilitator/', lines)

    def test_11_guard_finds_a_planted_key(self):
        import keyguard
        root = tempfile.mkdtemp(prefix='northstar-keyguard-', dir=os.path.expanduser('~'))
        try:
            os.makedirs(os.path.join(root, 'a', 'b'))
            with open(os.path.join(root, 'a', 'b', 'inject.py'), 'w', encoding='utf-8', newline='\n') as f:
                f.write(keyguard.MARKER + '\nprint("fault")\n')
            with open(os.path.join(root, 'a', 'judge-crlf.txt'), 'w', encoding='utf-8', newline='\r\n') as f:
                f.write('notes\n  ' + keyguard.MARKER + '  \nmore\n')
            with open(os.path.join(root, 'design.txt'), 'w', encoding='utf-8') as f:
                f.write('every key file starts with the marker line ' + keyguard.MARKER + '; a test fails on it\n')
            hits, _big = keyguard.scan(root)
            self.assertEqual(sorted(hits), [os.path.join('a', 'b', 'inject.py'), os.path.join('a', 'judge-crlf.txt')])
        finally:
            shutil.rmtree(root)


# Phase 5 step 7, range build B8 (RANGE-DESIGN.txt 9.2; chat S7-12, November 30, 2026). The fixture key source holds made-up
# files with the marker line (never the real answers); every test writes under ~ only and removes what it wrote.
FAKE_TICKET = "Fixture ticket %s: the zebra printer in room 7 has said hello since %%s. Can you look?"
FAKE_ITEM = "Fixture must-find %s: the quokka log on host fixture-%s shows the change at %%s local."
FAKE_DEBRIEF = "Fixture debrief: the wombat service on fixture-portal was changed; the proof is in the fixture log."
FAKE_PATTERN = "re:fixture-%s.*quokka (log|journal) changed at"   # S7-18: a made-up evidence pattern
PACK_LAUNCHER_KEY = re.compile(r"^\$PackKey = '([^']+)'", re.M)
ANSWER_PH = re.compile(r'%[-#0 +]*\d*(?:\.\d+)?[sdifrxX]|\{[^{}]*\}')
ANSWER_ROOTS = ('Capstones', 'Reference_Library', 'Lessons')


def make_fake_key(root):
    """A key source shaped like the real one (build.KEY_FILES plus one debrief), every file starting with the marker."""
    import keyguard
    m = keyguard.MARKER + '\n'
    files = {'seeds.json': m + '{"s1": [1, 2], "s2": [3], "s3": [4], "s4": [5]}\n',
             'debriefs/s1-v0.txt': m + FAKE_DEBRIEF + '\n', 's5/inject.ps1': m + '# fixture S5 injector\n'}
    for s in ('s1', 's2', 's3', 's4', 's5'):   # S7-18: the evidence patterns (build.KEY_FILES lists them)
        files['evidence/%s.txt' % s] = m + '[all]\n1: %s\n' % (FAKE_PATTERN % s)
    for s in ('s1', 's2', 's3', 's4', 's5'):
        if s != 's5':
            files[s + '/inject.py'] = m + 'TICKET = %r\n' % (FAKE_TICKET % s)
        files[s + '/judge.py'] = m + 'def main(f):\n    items = [%r %% f]\n    return items\n' % (FAKE_ITEM % (s, s))
    for rel, text in files.items():
        path = os.path.join(root, *rel.split('/'))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8', newline='\n') as f:
            f.write(text)
    return root


def launcher_decode(pack, script):
    """The launcher's algorithm, written again here (not build.py's): $PackKey from the script, each member XORed with it
    byte by byte, then raw deflate (System.IO.Compression.DeflateStream)."""
    key = PACK_LAUNCHER_KEY.search(read(script)).group(1).encode('ascii')
    import zipfile
    import zlib
    out = {}
    with zipfile.ZipFile(pack) as z:
        for name in z.namelist():
            raw = z.read(name)
            out[name] = zlib.decompress(bytes(b ^ key[i % len(key)] for i, b in enumerate(raw)), -15)
    return out


def pack_problems(decoded):
    """test_13's rule: a pack with no member, or a member that does not start with the marker line, fails."""
    import keyguard
    if not decoded:
        return ['empty pack']
    return ['no marker line first: ' + n for n, d in sorted(decoded.items())
            if d.split(b'\n', 1)[0].rstrip(b'\r').strip() != keyguard.MARKER.encode('ascii')]


def pack_vs_sources(decoded, keysrc, course_root):
    """test_14's rule, read from the files directly: every key file (build.KEY_FILES, debriefs/*.txt) and every packed course
    file (marker line + the file) is a member with the same SHA-256, and the pack holds nothing else."""
    import keyguard
    want = {}
    names = list(build.KEY_FILES) + sorted('debriefs/' + n for n in os.listdir(os.path.join(keysrc, 'debriefs'))
                                           if n.endswith('.txt'))
    for n in names:
        with open(os.path.join(keysrc, *n.split('/')), 'rb') as f:
            want[n] = f.read()
    for rel in build.RANGE_PACKED:
        with open(os.path.join(course_root, *build.packed_source(rel).split('/')), 'rb') as f:
            want['course/' + rel] = keyguard.MARKER.encode('ascii') + b'\n' + f.read()
    h = lambda b: hashlib.sha256(b).hexdigest()
    out = ['missing from the pack: ' + n for n in sorted(set(want) - set(decoded))]
    out += ['not in the sources: ' + n for n in sorted(set(decoded) - set(want))]
    out += ['differs: ' + n for n in sorted(set(want) & set(decoded)) if h(want[n]) != h(decoded[n])]
    return out


def answer_fragments(members):
    """What test_15 looks for: the ticket texts (injectors' TICKET* assignments), the must-find lines (judges' items
    assignments) and the debrief lines, cut at their format placeholders; pieces of 25 characters or more (40 for debriefs)."""
    import ast
    out = set()

    def pieces(s, n):
        for x in ANSWER_PH.split(s):
            x = ' '.join(x.split())
            if len(x) >= n:
                out.add(x)
    for name, data in members.items():
        text = data.decode('utf-8').split('\n', 1)[-1]
        if name.endswith(('/inject.py', '/judge.py')):
            for node in ast.walk(ast.parse(text)):
                if isinstance(node, ast.Assign) and any(
                        isinstance(t, ast.Name) and (t.id.startswith('TICKET') if name.endswith('inject.py') else t.id == 'items')
                        for t in node.targets):
                    for c in ast.walk(node.value):
                        if isinstance(c, ast.Constant) and isinstance(c.value, str):
                            pieces(c.value, 25)
        elif name.startswith('debriefs/'):
            for line in text.split('\n'):
                pieces(line, 40)
        elif name.startswith('evidence/'):
            # S7-18: every whole pattern line, and each single pattern in it that is a regex or holds a space, of 25
            # characters or more. A single plain word is a technical name the lessons teach (an AD attribute), not an answer.
            for line in text.split('\n'):
                hit = re.match(r'^\s*\d+:\s*(.+)$', line)
                if hit:
                    pieces(hit.group(1), 25)
                    for pat in re.split(r'\s\|\s', hit.group(1)):
                        if pat.startswith('re:') or ' ' in pat.strip():
                            pieces(pat, 25)
    return out


def untagged(path):
    """Start_Here.html with its cache keys blanked (build.cache_tag), so two copies compare on everything else."""
    with open(path, encoding='utf-8') as f:
        return build.cache_tag(f.read(), lambda name: '')


def check_cache_keys(test, dest):
    """December 18, 2026: DEST's Start_Here.html loads each app file by DEST's own key (first 12 hex of its SHA-256)."""
    with open(os.path.join(dest, build.ENTRY_PAGE), encoding='utf-8') as f:
        page = f.read()
    for name in build.CACHE_TAGGED:
        with open(os.path.join(dest, 'App', name), 'rb') as f:
            want = hashlib.sha256(f.read()).hexdigest()[:build.CACHE_TAG_LEN]
        test.assertEqual(re.findall(r'(?:href|src)="%s\?v=([0-9a-f]+)"' % re.escape(name), page), [want],
                         'release Start_Here.html cache key for %s' % name)


def page_texts(base):
    """rel -> whitespace-normalised text of every page under ANSWER_ROOTS and of App (app.js, app.css, the docs'
    text in academy-data.js, course-v3.js), in a course folder or a release."""
    out = {}
    for r in ANSWER_ROOTS:
        for d, _ds, fs in os.walk(os.path.join(base, r)):
            for f in fs:
                with open(os.path.join(d, f), encoding='utf-8', errors='replace') as fh:
                    out[os.path.relpath(os.path.join(d, f), base).replace(os.sep, '/')] = ' '.join(fh.read().split())
    for n in ('App/app.js', 'App/app.css'):
        out[n] = ' '.join(read(os.path.join(base, n)).split())
    docs = load_js(os.path.join(base, build.DATA_REL), build.PREFIX)['docs']
    for k, v in docs.items():
        out['App/academy-data.js:' + k] = ' '.join((v.get('text') or '').split())
    cv3 = load_js(os.path.join(base, build.COURSE_JS_REL), build.COURSE_JS_PREFIX)
    out[build.COURSE_JS_REL] = ' '.join(json.dumps(cv3, ensure_ascii=False).split())
    return out


def evidence_spec_problems(text):
    """S7-18: an evidence pattern file must parse the way range-evidence.ps1 reads it: after the marker, only blank lines,
    # comments, [all] or [vN] headers and "N: pattern | pattern" lines; for every variant (and for [all] alone when there is
    no [vN]) the items are numbered 1 to N with no gap and none twice."""
    out, sections, cur = [], {}, None
    for i, line in enumerate(text.split('\n')[1:], 2):
        l = line.strip()
        if not l or l.startswith('#'):
            continue
        h = re.match(r'^\[(all|v\d+)\]$', l)
        if h:
            cur = h.group(1)
            sections.setdefault(cur, [])
            continue
        m = re.match(r'^(\d+):\s*(\S.*)$', l)
        if not m or cur is None:
            out.append('line %d is not a section or an item line' % i)
            continue
        sections[cur].append(int(m.group(1)))
    variants = [k for k in sections if k != 'all'] or ['all']
    for v in variants:
        nums = sections.get('all', []) + (sections[v] if v != 'all' else [])
        if sorted(nums) != list(range(1, len(nums) + 1)):
            out.append('%s: items %s, not 1 to %d once each' % (v, sorted(nums), len(nums)))
    return out


def answer_hits(fragments, texts):
    return sorted((rel, frag[:50]) for rel, t in texts.items() for frag in fragments if frag in t)


class RangePack(unittest.TestCase):
    """B8: the release ships range\\ with its answers in range\\pack.nsk (encoded, not encrypted). One fixture course
    copy with the range scripts and a made-up key source, one release of the copy's Module 0, all under ~."""

    @classmethod
    def setUpClass(cls):
        cls.top = tempfile.mkdtemp(prefix='northstar-b8-pack-', dir=os.path.expanduser('~'))
        cls.root = make_fixture(cls.top)
        for n in build.RANGE_SHIP + (build.RANGE_README,):
            os.makedirs(os.path.join(cls.root, build.RANGE_SRC), exist_ok=True)
            shutil.copyfile(os.path.join(L.COURSE, build.RANGE_SRC, n), os.path.join(cls.root, build.RANGE_SRC, n))
        for rel in build.RANGE_PACKED:
            src = build.packed_source(rel)
            os.makedirs(os.path.dirname(os.path.join(cls.root, src)), exist_ok=True)
            shutil.copyfile(os.path.join(L.COURSE, src), os.path.join(cls.root, src))
        cls.key = make_fake_key(os.path.join(cls.top, 'key'))
        slugs0 = [l['slug'] for l in L.load_map()[0]['modules'][0]['lessons']]
        set_statuses(cls.root, set(slugs0))
        cls.dest = os.path.join(cls.top, 'release')
        cls.rel_run = cls.release(cls.dest, cls.key)
        cls.pack = os.path.join(cls.dest, *build.PACK_REL.split('/'))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.top, ignore_errors=True)

    @classmethod
    def release(cls, dest, key):
        return subprocess.run([sys.executable, '-B', os.path.join(cls.root, '_authoring', 'tools', 'build', 'build.py'),
                               '--release', dest, '--key-source', key], capture_output=True, text=True, timeout=170,
                              cwd=cls.top)

    def setUp(self):
        self.assertEqual(self.rel_run.returncode, 0, self.rel_run.stdout[-2000:] + self.rel_run.stderr[-2000:])
        self.assertIn("range\\: ", self.rel_run.stdout)

    def test_12_release_holds_the_pack_only_at_range_pack(self):
        import keyguard
        files = {os.path.relpath(os.path.join(r, f), self.dest).replace(os.sep, '/') for r, _, fs in os.walk(self.dest) for f in fs}
        self.assertEqual(sorted(f for f in files if f.endswith('.nsk')), [build.PACK_REL])
        want = ({build.RANGE_DEST + '/' + n for n in build.RANGE_SHIP} | {build.RANGE_DEST + '/README.txt', build.RANGE_TEMPLATE, build.PACK_REL}
                | {build.RANGE_PAGES_DEST + '/' + r + '.txt' for r in build.RANGE_PAGES})
        self.assertEqual({f for f in files if f.startswith(build.RANGE_DEST + '/')}, want,
                         'range\\ ships exactly the %d scripts, the README, the blank report, the 3 pages and the pack (no range-accept.sh, captures)'
                         % len(build.RANGE_SHIP))
        hits, _big = keyguard.scan(self.dest)
        self.assertEqual([h for h in hits if h != os.path.join(build.RANGE_DEST, 'pack.nsk')], [], 'marker line in the release')
        plain = {sha_file(os.path.join(L.COURSE, build.packed_source(rel))) for rel in build.RANGE_PACKED}
        self.assertEqual([f for f in files if sha_file(os.path.join(self.dest, f)) in plain], [],
                         "Mission 3's lab scripts ship only inside the pack")
        man = json.loads(read(os.path.join(self.dest, build.MANIFEST_REL)))
        self.assertEqual({k for k in man if k.startswith(build.RANGE_DEST + '/')}, want, 'the manifest lists every range file')
        self.assertEqual([k for k in want if man[k] != sha_file(os.path.join(self.dest, k))], [])
        self.assertEqual(sorted(files - set(man) - {build.MANIFEST_REL}), [], 'files in DEST outside its manifest')

    def test_13_pack_decodes_with_the_launchers_algorithm(self):
        script = os.path.join(self.dest, build.RANGE_DEST, 'range-start.ps1')
        decoded = launcher_decode(self.pack, script)
        self.assertEqual(pack_problems(decoded), [])
        self.assertEqual(PACK_LAUNCHER_KEY.findall(read(os.path.join(self.dest, build.RANGE_DEST, 'range-handin.ps1'))),
                         PACK_LAUNCHER_KEY.findall(read(script)), 'both launcher scripts hold the same key')
        with open(self.pack, 'rb') as f:
            self.assertNotIn(b'Fixture', f.read(), 'the pack is plain text')
        import zipfile
        empty = os.path.join(self.top, 'empty.nsk')
        with zipfile.ZipFile(empty, 'w'):
            pass
        self.assertEqual(pack_problems(launcher_decode(empty, script)), ['empty pack'])
        self.assertEqual(pack_problems({'x.txt': b'no marker\n'}), ['no marker line first: x.txt'])

    def test_14_pack_equals_the_key_source(self):
        decoded = launcher_decode(self.pack, os.path.join(self.dest, build.RANGE_DEST, 'range-start.ps1'))
        self.assertEqual(pack_vs_sources(decoded, self.key, self.root), [])
        stale = os.path.join(self.top, 'key-stale')
        shutil.copytree(self.key, stale)
        with open(os.path.join(stale, 's1', 'judge.py'), 'a', encoding='utf-8') as f:
            f.write('# changed after the pack was built\n')
        os.makedirs(os.path.join(stale, 'debriefs'), exist_ok=True)
        with open(os.path.join(stale, 'debriefs', 's2-v0.txt'), 'w', encoding='utf-8') as f:
            f.write('new debrief\n')
        self.assertEqual(pack_vs_sources(decoded, stale, self.root),
                         ['missing from the pack: debriefs/s2-v0.txt', 'differs: s1/judge.py'], 'a stale pack fails')

    def test_15_no_answer_in_any_page(self):
        decoded = launcher_decode(self.pack, os.path.join(self.dest, build.RANGE_DEST, 'range-start.ps1'))
        frags = answer_fragments(decoded)
        self.assertGreaterEqual(len(frags), 10, sorted(frags))
        texts = page_texts(self.dest)
        self.assertEqual(answer_hits(frags, texts), [], 'an answer from the pack is in a release page')
        self.assertEqual(answer_hits(frags, page_texts(L.COURSE)), [], 'an answer from the pack is in a course page')
        k = 'Capstones/02_Network_Investigation.md'
        texts[k] += ' ' + (FAKE_ITEM % ('s3', 's3')).split('%')[0]
        self.assertEqual([h[0] for h in answer_hits(frags, texts)], [k], 'a pasted must-find line is found')

    def test_15b_real_answers_in_no_course_page(self):
        ks = os.environ.get(build.KEY_SOURCE_ENV) or build.KEY_SOURCE_DEFAULT
        if not os.path.isdir(ks):
            self.skipTest('the real key source is not reachable here (CI or a shell without it); test_15 ran on the fixture')
        members, problems = build.key_source_members(ks)
        self.assertEqual(problems, [])
        frags = answer_fragments(members)
        self.assertGreaterEqual(len(frags), 50)
        self.assertEqual(answer_hits(frags, page_texts(L.COURSE)), [], 'a real answer is in a course page')
        print('test_15b: %d answer fragments from the real key source, none in a course page' % len(frags))

    def test_18_pack_carries_the_evidence_patterns(self):
        """S7-18: the advisory report checker's patterns ride in the pack (one per scenario, marker first), are answer
        fragments for test_15 and 15b, parse as range-evidence.ps1 reads them, and a pasted pattern in a page is found."""
        decoded = launcher_decode(self.pack, os.path.join(self.dest, build.RANGE_DEST, 'range-start.ps1'))
        names = ['evidence/s%d.txt' % n for n in range(1, 6)]
        self.assertEqual([n for n in names if n not in decoded], [], 'an evidence pattern file is missing from the pack')
        self.assertEqual(pack_problems({n: decoded[n] for n in names}), [])
        for n in names:
            self.assertEqual(evidence_spec_problems(decoded[n].decode('utf-8')), [], n)
        self.assertEqual(evidence_spec_problems('M\n[v0]\n1: a\n3: b\nnot a line\n'),
                         ['line 5 is not a section or an item line', 'v0: items [1, 3], not 1 to 2 once each'])
        frags = answer_fragments(decoded)
        self.assertIn(FAKE_PATTERN % 's2', frags)
        texts = page_texts(self.dest)
        self.assertEqual(answer_hits(frags, texts), [], 'a pattern from the pack is in a release page')
        k = 'Capstones/02_Network_Investigation.md'
        texts[k] += ' ' + FAKE_PATTERN % 's4'
        self.assertEqual([h[0] for h in answer_hits(frags, texts)], [k], 'a pasted pattern is found')
        ks = os.environ.get(build.KEY_SOURCE_ENV) or build.KEY_SOURCE_DEFAULT
        if os.path.isdir(ks):
            members, problems = build.key_source_members(ks)
            self.assertEqual(problems, [])
            for n in names:
                self.assertEqual(evidence_spec_problems(members[n].decode('utf-8')), [], 'real key source ' + n)

    def test_19_every_path_named_in_range_exists(self):
        """MF-255, MF-6 (December 31, 2026): Releases 5 to 12 shipped a hand-in that read a folder renamed long before."""
        import range_check
        self.assertEqual(range_check.path_problems(self.dest), [])
        copy = os.path.join(self.top, 'paths')
        shutil.copytree(os.path.join(self.dest, build.RANGE_DEST), os.path.join(copy, build.RANGE_DEST))
        shutil.copytree(os.path.join(self.dest, 'Capstones'), os.path.join(copy, 'Renamed'))
        found = range_check.path_problems(copy)
        self.assertTrue([x for x in found if x.startswith('range/range-handin.ps1 names Capstones')], found)
        self.assertTrue([x for x in found if x.startswith('range/README.txt names Capstones')], found)
        with open(os.path.join(self.dest, build.RANGE_TEMPLATE), encoding='utf-8') as f:
            self.assertIn(f.read(), read(os.path.join(L.COURSE, build.RANGE_GUIDE)), "the shipped blank report is the page's own")

    def test_20_the_packed_hand_in_runs(self):
        """MF-255, MF-207, MF-208: range-handin.ps1 from the release, run by PowerShell with stand-ins for wsl.exe and VBoxManage."""
        import range_check
        if os.name == 'nt' or not range_check.pwsh():
            if os.environ.get('CI'):
                self.fail('no pwsh on the CI runner: the packed hand-in was not run')
            self.skipTest('needs pwsh and Linux; CI runs it. On Windows hand in for real from the packed ZIP before a release')
        self.assertEqual(range_check.handin_problems(self.dest), [])

    def test_21_nothing_ships_from_the_review_records(self):
        """MF-263: live scripts among old records were skipped by course-wide changes."""
        for rel in [build.RANGE_SRC] + [build.packed_source(r) for r in build.RANGE_PACKED]:
            self.assertFalse(rel.startswith('_authoring/reviews'), rel)

    def test_16_gitignore_keeps_packs_out(self):
        lines = [x.strip() for x in read(os.path.join(L.COURSE, '.gitignore')).splitlines()]
        self.assertIn('*.nsk', lines)

    def test_17_refuses_without_the_key_source(self):
        before = tree_hashes(self.root)
        for name, key in (('missing', os.path.join(self.top, 'no-such-key')), ('unmarked', None)):
            if key is None:
                key = os.path.join(self.top, 'key-unmarked')
                shutil.copytree(self.key, key)
                with open(os.path.join(key, 's2', 'inject.py'), 'w', encoding='utf-8') as f:
                    f.write('TICKET = "no marker line"\n')
            dest = os.path.join(self.top, 'refused-' + name)
            r = self.release(dest, key)
            self.assertEqual(r.returncode, build.KEY_SOURCE_MISSING, r.stdout[-1500:] + r.stderr[-1500:])
            self.assertNotEqual(build.KEY_SOURCE_MISSING, build.RELEASE_REFUSED)
            self.assertIn('RELEASE REFUSED, nothing written: the release would ship range', r.stdout)
            self.assertFalse(os.path.exists(dest), 'refused release still wrote DEST')
            self.assertIn('key source folder not found' if name == 'missing' else 'key file without the marker line first: s2/inject.py',
                          r.stdout)
        self.assertEqual(tree_hashes(self.root), before, 'a refused release changed the fixture copy')


class SignRelease(unittest.TestCase):
    """December 11, 2026 security pass: sign_release.py lists and hashes every file of a package, signs the list with an
    SSH key, and the signature verifies; changing a listed file or the list breaks it. Uses a throwaway key under a
    scratch folder, never the real signing key. The learner checker is shipped and carries the real public key."""

    def setUp(self):
        import sign_release
        self.sr = sign_release
        self.top = tempfile.mkdtemp(prefix='northstar-sign-')
        self.addCleanup(shutil.rmtree, self.top, True)
        self.key = os.path.join(self.top, 'key')
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', self.key], check=True)
        with open(self.key + '.pub', encoding='utf-8') as f:
            pub = f.read().split()
        self.allowed = os.path.join(self.top, 'allowed')
        with open(self.allowed, 'w', encoding='utf-8', newline='\n') as f:
            f.write('%s namespaces="%s" %s %s\n' % (sign_release.IDENTITY, sign_release.NAMESPACE, pub[0], pub[1]))
        self.dest = os.path.join(self.top, 'dest')
        for rel, data in (('Start_Here.html', b'<p>x</p>'), ('App/app.js', b'1;'), ('App/Verification/SHA256_Manifest.json', b'{}'),
                          ('My_Work/README.md', b'# work\n')):
            os.makedirs(os.path.dirname(os.path.join(self.dest, rel)), exist_ok=True)
            with open(os.path.join(self.dest, rel), 'wb') as f:
                f.write(data)

    def test_1_sign_list_and_verify(self):
        self.assertIsNone(self.sr.sign(self.dest, self.key, self.allowed))
        with open(os.path.join(self.dest, self.sr.LIST), encoding='utf-8') as f:
            lines = f.read().splitlines()
        self.assertEqual([l.split('  ', 1)[1] for l in lines],
                         ['App/Verification/Check_Download.ps1', 'App/Verification/SHA256_Manifest.json', 'App/app.js',
                          'My_Work/README.md', 'Start_Here.html'])
        self.assertTrue(all(re.match(r'[0-9a-f]{64}  ', l) for l in lines))
        self.assertTrue(self.sr.verify(self.dest, self.allowed)[0])

    def test_2_a_changed_list_fails(self):
        self.assertIsNone(self.sr.sign(self.dest, self.key, self.allowed))
        with open(os.path.join(self.dest, self.sr.LIST), 'ab') as f:
            f.write(b'0' * 64 + b'  App/evil.js\n')
        self.assertFalse(self.sr.verify(self.dest, self.allowed)[0])

    def test_3_a_changed_file_no_longer_matches_the_list(self):
        self.assertIsNone(self.sr.sign(self.dest, self.key, self.allowed))
        signed = open(os.path.join(self.dest, self.sr.LIST), 'rb').read()
        with open(os.path.join(self.dest, 'App/app.js'), 'ab') as f:
            f.write(b'alert(1);')
        self.assertNotEqual(self.sr.make_list(self.dest), signed)

    def test_4_wrong_key_is_refused_and_leaves_no_signature(self):
        other = os.path.join(self.top, 'other')
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', other], check=True)
        self.assertIn('does not verify', self.sr.sign(self.dest, other, self.allowed))
        self.assertFalse(os.path.exists(os.path.join(self.dest, self.sr.SIG)))

    def test_5_checker_carries_the_real_public_key(self):
        with open(os.path.join(self.sr.SIGNING, 'northstar-signing.pub'), encoding='utf-8') as f:
            key = ' '.join(f.read().split()[:2])
        with open(os.path.join(self.sr.SIGNING, 'Check_Download.ps1'), encoding='utf-8') as f:
            ps = f.read()
        self.assertIn("$publicKey = '%s'" % key, ps)
        with open(os.path.join(self.sr.SIGNING, 'allowed_signers'), encoding='utf-8') as f:
            self.assertIn(key, f.read())


if __name__ == '__main__':
    unittest.main(verbosity=2)

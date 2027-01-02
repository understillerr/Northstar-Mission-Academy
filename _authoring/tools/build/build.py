"""Build lesson Markdown into the course app.

Usage:   python build.py                 build and write
         python build.py --check         build in memory, report, write nothing
         python build.py --release DEST  write a separate learner package to DEST (outside the course folder) with only
                                         the lessons whose status is reviewed or published (S6). Exit 3, nothing
                                         written, while no lesson is reviewed or published.
         python build.py --release DEST [--key-source PATH]
                                         B8 (Phase 5 step 7): when the course folder holds the range scripts, the
                                         release also ships range/ with its answers in range/pack.nsk, read from the key
                                         source (PATH, else $NORTHSTAR_KEY_SOURCE, else ~/Northstar-facilitator).
                                         Exit 4, nothing written, while that key source is missing or incomplete.

Markdown in _authoring/lessons is the only source. One run:
  1. writes learner copies to Lessons/<module>/ (CRLF), with lesson: links resolved,
     plus a module overview per module and a course map,
  2. updates the docs in App/academy-data.js (title, LF text, HTML),
  3. keeps old paths working: a lesson whose path changed (renumbered) gets a
     documentAliases entry from every path it ever had (_authoring/build/lesson_paths.json),
  4. regenerates Content_Source_Hashes.json and the SHA256_Manifest.json entries it owns,
  5. writes App/course-v3.js, the course index the new app shell reads (parts > modules > lessons),
     plus the glossary (every lesson's "### Key terms" list; the flashcards use it too) and the
     PC & lab setup tool table (_authoring/build/lab_tools.json).
     S4: also the section checks, Try it boxes (quizzes) and module tests, read and validated by
     quizlib.py from _authoring/lessons/<module>/<lesson>.quiz.json and module-test.json; a bad file fails the build.
     S5: for the modules in quizlib.REQUIRED_MODULES a missing quiz file or module test also fails the build.
     Phase 5 (November 20, 2026): also the role tracks (_authoring/build/tracks.json, chosen by tracks_select.py) and
     the Security+ SY0-801 objective map (_authoring/build/secplus_sy0-801.json), both validated by tracklib.py
     against every written lesson (unknown lesson ids, a lesson twice in a track, prerequisites out of order, a
     section heading the lesson does not have, and the rest fail the build). Track minutes are summed here.
     Phase G (December 19, 2026): also the CySA+ CS0-004 and SC-200 maps (_authoring/build/exam_*.json), validated
     by tracklib.check_exam_map the same way, in course-v3.js as exammaps.
     MF-269: also the abilities (_authoring/build/abilities.json), checked by abilitylib and written as the page
     Lessons/00_Abilities.md beside the course map.
     Phase 5 step 3: the cumulative checkpoints (_authoring/build/checkpoints/checkpoint-N.json), validated by
     quizlib.load_checkpoints (25 new questions each, lessons only from the modules a checkpoint covers, no prompt
     copied from a lesson quiz, a module test or another checkpoint) and written into course-v3.js as "checkpoints".
It never touches My_Work, and it never deletes files (stale ones are reported).

S6 release (--release DEST): the same build with every lesson whose status is not reviewed or published left out:
its page, quiz and glossary terms are dropped, links to it become plain text "(Lesson n, not yet released)" (the trick
used for unwritten lessons, applied also to links from capstones and other pages copied into DEST), the course map
lists it as not yet released, and a module test ships only when every lesson of its module is released. DEST gets the
files the working manifest lists (minus the ones the build writes); learner files (progress.json, hand-ins,
App/Local) are never copied. The working folder is not written.
"""
import collections
import hashlib
import json
import os
import posixpath
import re
import sys
import zipfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'render'))
import lessonlib as L
import quizlib as Q  # noqa: E402
import tracklib as T  # noqa: E402
import abilitylib as AB  # noqa: E402
import minutes  # noqa: E402
import pagemarks as P  # noqa: E402
import caselib as CL  # noqa: E402
import mdrender  # noqa: E402

ROOT = L.COURSE
DATA_REL = 'App/academy-data.js'
HASHES_REL = 'App/Verification/Content_Source_Hashes.json'
MANIFEST_REL = 'App/Verification/SHA256_Manifest.json'
REGISTRY = os.path.join(L.AUTHORING, 'build', 'lesson_paths.json')
PREFIX = 'const ACADEMY = '
# App source files the build may have patched (entry points to the lessons); rehashed every run.
CAPSTONE_ROOT = 'Capstones'   # hand-written pages; the build re-embeds one only when its Markdown changed
REFERENCE_ROOT = 'Reference_Library'   # Phase 4 P3: hand-written too (the safety guide); same rule as the capstones
TOOLKIT_ROOT = 'Lab_Toolkit'   # MF-177 (January 1, 2027): its README is a hand-written page too; the kits beside it are only linked
HAND_ROOTS = (CAPSTONE_ROOT, REFERENCE_ROOT, TOOLKIT_ROOT)
# Phase 3 S2: the new shell (app.js, app.css), the page that loads it and the read-me are hashed here too.
# Phase 3 S2b: the legacy app scripts (academy.js, search-experience.js and the rest) were removed from the package.
# S5 M3 fix: the launcher exe is hashed by the build too (its folder marker was patched from academy.js to app.js).
APP_FILES = ['Start_Here.html', 'Read_Me_First.txt', 'App/app.js', 'App/app.css', 'Northstar Mission Academy.exe',
             'App/assets/northstar.ico', 'App/assets/northstar-mark.png',
             'App/assets/northstar-logo.png', 'desktop.ini',
             'LICENSE', 'LICENSE-CONTENT.txt', 'THIRD-PARTY-NOTICES.md', 'README.md',   # open source licenses ship with every copy
             'index.html', '.nojekyll']   # GitHub Pages: index.html redirects to Start_Here.html; .nojekyll stops the Jekyll build
LAB_TOOLS = os.path.join(L.AUTHORING, 'build', 'lab_tools.json')
COMPUTER_NEEDS = os.path.join(L.AUTHORING, 'build', 'computer_needs.json')   # MF-167: what each kind of lab asks of a computer
TRACKS = os.path.join(L.AUTHORING, 'build', 'tracks.json')             # Phase 5 step 1
SECPLUS = os.path.join(L.AUTHORING, 'build', 'secplus_sy0-801.json')   # Phase 5 step 2
EXAM_MAPS = {k: os.path.join(L.AUTHORING, 'build', v['file']) for k, v in T.EXAM_MAPS.items()}   # Phase G: CySA+, SC-200
CHECKPOINTS = os.path.join(L.AUTHORING, 'build', 'checkpoints')        # Phase 5 step 3 (quizlib.load_checkpoints)
RELEASE_INFO = os.path.join(L.AUTHORING, 'build', 'release.json')      # MF-261: the release's name and date, set by hand
README_TXT = 'Read_Me_First.txt'
VERSION_LINE = re.compile(r'^THIS COPY: .*$', re.M)
MONTHS = ('January February March April May June July August September October November December').split()
CAREERS_SLUG = 'careers'   # Lesson 1.2: the NICE work role ids a track names must appear in it
KEY_TERMS = re.compile(r'\n### Key terms\n(.*?)(?=\n#{1,3} |\Z)', re.S)
KEY_TERM_LINE = re.compile(r'^- \*\*(.+?)\*\*\s*(.*)$')
MD_LINK = re.compile(r'\[([^\]]+)\]\([^)]*\)')
COURSE_JS_REL = 'App/course-v3.js'
COURSE_JS_PREFIX = 'const COURSE_V3 = '
SEED_MARK = '--seed'             # a Mission whose mission.md contains this ships a seeded data generator
RELEASED = ('reviewed', 'published')   # S6: lesson statuses a release build ships (lessonlib.STATUSES has these and draft)
RELEASE_REFUSED = 3                    # S6: exit code while no lesson is reviewed or published


ENTRY_PAGE = 'Start_Here.html'
CACHE_TAGGED = ('app.css', 'academy-data.js', 'course-v3.js', 'app.js')   # in App/; Local/pc-readiness.js is the PC's own
CACHE_TAG_LEN = 12
CACHE_REF = re.compile(r'((?:href|src)=")(' + '|'.join(re.escape(n) for n in CACHE_TAGGED) + r')(?:\?v=[0-9a-f]*)?(")')


def release_info(path=None):
    """MF-261: which copy this is, from build/release.json, never from the clock (two builds of one source stay equal).
    working_copy true: the state after that release, not a release itself. Set name, date and false when making one."""
    with open(path or RELEASE_INFO, encoding='utf-8') as f:
        d = json.load(f)
    m = re.fullmatch(r'(\d{4})-(\d{2})-(\d{2})', d['date']) if isinstance(d.get('date'), str) else None
    if set(d) != {'name', 'date', 'working_copy'} or not re.fullmatch(r'Release \d+', str(d['name'])) or not m \
            or not 1 <= int(m.group(2)) <= 12 or type(d['working_copy']) is not bool:
        raise ValueError('release.json needs name (Release N), date (YYYY-MM-DD) and working_copy (true or false)')
    when = '%s %d, %s' % (MONTHS[int(m.group(2)) - 1], int(m.group(3)), m.group(1))
    d['label'] = ('Working copy, newer than %s (%s)' if d['working_copy'] else '%s (%s)') % (d['name'], when)
    return d


def cache_tag(page, tag_of):
    """Start_Here.html with every CACHE_TAGGED reference set to name?v=tag_of(name) (December 18, 2026)."""
    return CACHE_REF.sub(lambda m: '%s%s?v=%s%s' % (m.group(1), m.group(2), tag_of(m.group(2)), m.group(3)), page)


def held_back(modules, status_of):
    """November 20, 2026 (Owner): modules may be signed off in any order, but a release still ships them in course
    order. Returns the slugs whose status is reviewed or published that a release leaves out all the same, because
    some lesson of an earlier module is not reviewed or published yet. modules: the course map's modules in order;
    status_of(slug): that lesson's status, None when it is not written."""
    held, earlier_done = [], True
    for m in modules:
        slugs = [l['slug'] for l in m['lessons']]
        if not earlier_done:
            held += [s for s in slugs if status_of(s) in RELEASED]
        if not all(status_of(s) in RELEASED for s in slugs):
            earlier_done = False
    return held
MD_LINK_TARGET = re.compile(r'\[([^\]]+)\]\(([^)\s]+)\)')
# Phase 4 P4 (N5): a line holding only ![alt](assets/<name>.svg|.png) is a picture. The file sits in an assets folder
# beside the lesson or Mission source; the build copies it beside the learner copy (Lessons/<module>/assets/,
# hashed in the manifest) and the renderer embeds it in the page HTML as a data: URI.
IMAGE_LINE = re.compile(r'^!\[([^\]]*)\]\(([^)\s]*)\)\s*$', re.M)
IMAGE_TARGET = re.compile(r'^assets/[a-z0-9][a-z0-9-]*\.(svg|png)$')
SVG_UNSAFE = re.compile(r'<script|<foreignObject|\son[a-z]+\s*=|(?:href|src)\s*=\s*["\'](?!#)', re.I)


def p(rel):
    return os.path.join(ROOT, rel)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read_bytes(rel):
    with open(p(rel), 'rb') as f:
        return f.read()


def dump_crlf_json(obj):
    return json.dumps(obj, indent=2).replace('\n', '\r\n').encode('utf-8')


MD_LINK = re.compile(r'\]\(([^)\s#]+)(?:#[^)\s]*)?\)')


def real_file(rel, root=None):
    """True when rel is a file of the course folder spelled exactly so: a web server minds capitals, Windows does not."""
    at = root or ROOT
    for part in rel.split('/'):
        if not os.path.isdir(at) or part not in os.listdir(at):
            return False
        at = os.path.join(at, part)
    return os.path.isfile(at)


def kit_link_problems(rel, text, listed, root=None):
    """MF-177: every link of page rel to a lab kit names a real file that a release ships. listed: the manifest's files."""
    out = []
    for target in MD_LINK.findall(text):
        path = posixpath.normpath(posixpath.join(posixpath.dirname(rel), target))
        if re.match(r'[a-z]+:', target) or path.endswith('.md') or not (TOOLKIT_ROOT + '/' in target or path.startswith(TOOLKIT_ROOT + '/')):
            continue
        where = '%s: lab kit link %s' % (rel, target)
        if not path.startswith(TOOLKIT_ROOT + '/'):
            out.append('%s points to %s, outside %s/' % (where, path, TOOLKIT_ROOT))
        elif not real_file(path, root):
            out.append(where + ': no such file (capitals count)')
        elif path not in listed:
            out.append('%s: the file is not in %s, so a release would leave it out' % (where, MANIFEST_REL))
    return out


# What a module's overview adds under its Mission: where the scope ends (MF-1409 and MF-2604, January 1, 2027).
OVERVIEW_NOTES = {
    'A': "The Mission builds mostly on Lessons A.2 and A.4, with a part of A.3 and A.5. Lesson A.6 isn't part of it. Read A.6 all the same if you use an AI tool at work: it says which data you may give one.",
    'C': 'Each pair runs one attack, its trail, a detection and a control. Most pairs end with a short list of what comes next on a real network. The full response is taught in [Containment decisions](lesson:containment) and [Eradication and recovery](lesson:eradication), and Mission C asks you for it.',
}


class Build:
    def __init__(self, release=False):
        self.cur, self.lessons = L.load_map()
        self.by_slug = {l['slug']: l for l in self.lessons}
        self.sources = {}          # slug -> (front matter, body)
        self.problems = []
        self.outputs = {}          # rel md path -> LF text
        self.titles = {}           # rel md path -> doc title
        self.assets = {}           # N5: rel path of a copied picture (Lessons/<module>/assets/...) -> bytes
        for rel in L.lesson_files():
            fm, body, _ = L.read_lesson(os.path.join(L.LESSONS_DIR, rel))
            slug = fm.get('id')
            l = self.by_slug.get(slug)
            if l is None:
                self.problems.append('%s: id %r is not in the map' % (rel, slug))
                continue
            if rel != L.source_rel(l):
                self.problems.append('%s: should be at %s' % (rel, L.source_rel(l)))
                continue
            self.sources[slug] = (fm, body)
        self.missions = {}         # module number -> body
        for m in self.cur['modules']:
            path = os.path.join(L.LESSONS_DIR, L.mission_source_rel(m))
            if os.path.exists(path):
                with open(path, encoding='utf-8') as f:
                    self.missions[m['number']] = f.read().replace('\r\n', '\n')
        # Phase 5: role tracks and the Security+ map, checked against every written lesson before a release drops any
        self.optional, self.times = set(), {}
        self.tracks, self.secplus, self.marks = self.load_phase5()
        self.exammaps = self.load_exam_maps()
        self.abilities = self.load_abilities()
        # S4: section checks + Try it boxes (<lesson>.quiz.json) and module tests (module-test.json); a bad file fails the build
        self.quizzes, self.tests, qp = Q.load_all(self.cur, self.lessons, self.sources)
        self.problems += qp
        self.problems += ['module %s test: looking back asks about %s, an optional lesson' % (n, q['lesson'])
                          for n, t in self.tests.items() for q in t.get('review') or [] if q['lesson'] in self.optional]
        # Phase 5 step 3: cumulative checkpoints, checked against every lesson quiz and module test before a release drops any
        self.checkpoints, cpp = Q.load_checkpoints(CHECKPOINTS, self.cur['modules'], set(self.sources), self.quizzes, self.tests)
        self.problems += cpp
        # R-23 (January 2027): unguided cases, checked against every written lesson and track before a release drops any
        self.cases = self.load_cases()
        # S6: everything above is loaded and validated as in a normal build; a release then drops unreleased lessons.
        self.release = release
        self.status_counts = collections.Counter(fm.get('status') for fm, _b in self.sources.values())
        self.unreleased = {}       # slug -> front matter of a written lesson left out of a release
        self.held = []             # release only: reviewed or published slugs that wait for an earlier module
        if release:
            self.held = held_back(self.cur['modules'], lambda s: self.sources[s][0].get('status') if s in self.sources else None)
            for slug in [s for s, (fm, _b) in self.sources.items() if fm.get('status') not in RELEASED or s in self.held]:
                self.unreleased[slug] = self.sources.pop(slug)[0]
                self.quizzes.pop(slug, None)
            for m in self.cur['modules']:   # a module test covers every lesson of its module
                if any(l['slug'] not in self.sources for l in m['lessons']):
                    self.tests.pop(m['number'], None)
            # Phase 5 step 3: a checkpoint ships only when every lesson of every module it covers is released
            mods = {m['number']: m for m in self.cur['modules']}
            self.checkpoints = [c for c in self.checkpoints
                                if all(l['slug'] in self.sources for n in c['covers'] for l in mods[n]['lessons'])]
            self.cases = [c for c in self.cases if all(s in self.sources for s in c['needs'] + list(c['tracks'].values()))]

    def load_phase5(self):
        """tracks.json, prereq_marks.json, abilities.json and secplus_sy0-801.json, validated by tracklib; the build adds each track's lesson count, minutes
        (summed from the lessons' front matter, never typed) and per-module counts, and the map's coverage counts."""
        out = []
        for path in (TRACKS, SECPLUS, T.MARKS_FILE, T.ABILITIES_FILE):
            try:
                with open(path, encoding='utf-8') as f:
                    out.append(json.load(f))
            except (OSError, ValueError) as e:
                self.problems.append('%s: %s' % (os.path.relpath(path, ROOT), e))
                out.append(None)
        tracks, secplus, marks, abilities = out
        if None in out:
            return [], {}, {}
        abilities = {a['id']: a for a in abilities['abilities']}
        fm = {s: v[0] for s, v in self.sources.items()}
        bodies = {s: v[1] for s, v in self.sources.items()}
        role_text = bodies.get(CAREERS_SLUG, '')
        capstones = {}
        for name in os.listdir(os.path.join(ROOT, 'Capstones')):
            if re.match(r'0[1-9]_.*\.md$', name):
                with open(os.path.join(ROOT, 'Capstones', name), encoding='utf-8') as f:
                    capstones[name[1]] = f.read().replace('\r\n', '\n')
        p = T.check_marks(marks, self.cur['modules'], fm, bodies, self.missions)
        p = p or T.check(tracks, self.cur['modules'], fm, self.missions, role_text, bodies, marks['marks'], capstones, abilities)
        p += T.check_secplus(secplus, self.cur['modules'], bodies)
        # R-16 (January 1, 2027): the line about Python, Mission times, hours in the text files, lesson minutes against the model
        with open(P.TIMES_FILE, encoding='utf-8') as f:
            times = json.load(f)
        p += P.check_python(self.cur['modules'], bodies, self.missions) + P.check_times(times, self.missions) + P.check_start_at(bodies)
        texts = {}
        for name in P.HOUR_PAGES:
            with open(os.path.join(ROOT, name), encoding='utf-8') as f:
                texts[name] = f.read()
        p = p or P.check_hours(texts, sum(x['minutes'] for x in fm.values()), times['times'])
        p += ['%s %s: states %d minutes, the model says %d. Correct it, or give the reason in minutes_reasons.json'
              % (x['number'], x['slug'], x['minutes'], x['estimate']) for x in minutes.without_reason(minutes.rows(), minutes.load_reasons())]
        self.problems += p
        if p:
            return [], {}, {}
        by_number = {l['number']: l['slug'] for m in self.cur['modules'] for l in m['lessons']}

        def needs(s):
            return T.needs_of(s, fm, bodies, by_number, marks['marks'])
        self.times = times['times']
        self.optional = set(P.optional_lessons(self.cur['modules'], tracks['tracks'], self.missions, capstones, fm, bodies, marks['marks']))
        built = [dict(t, **T.computed(t, fm, self.cur['modules'], abilities, needs)) for t in tracks['tracks']]
        return built, dict(secplus, summary=T.secplus_summary(secplus)), marks['marks']

    def load_cases(self):
        """The cases of _authoring/cases, checked by caselib; each gets its title, its page as HTML and its sealed key."""
        cases, problems = CL.load()
        if self.tracks and not problems:
            fm, bodies = {s: v[0] for s, v in self.sources.items()}, {s: v[1] for s, v in self.sources.items()}
            by_number = {l['number']: l['slug'] for m in self.cur['modules'] for l in m['lessons']}
            problems += CL.check_places(cases, self.tracks, self.cur['modules'], fm, lambda s: T.needs_of(s, fm, bodies, by_number, self.marks),
                                        dict(bodies, **{'Mission ' + n: b for n, b in self.missions.items()}))
        self.problems += problems
        return [] if problems else [dict({k: c[k] for k in ('id', 'org', 'module', 'minutes', 'needs', 'tracks')}, title=c['text'].split('\n', 1)[0][2:].strip(),
                                         html=mdrender.render(c['text'], 'cases/%s.md' % c['id']), key=c['sealed']) for c in cases]

    def load_exam_maps(self):
        """Phase G: the CySA+ CS0-004 and SC-200 maps, validated by tracklib.check_exam_map; the build adds the
        coverage counts. Any problem keeps every map out of course-v3.js."""
        bodies = {s: v[1] for s, v in self.sources.items()}
        out, bad = {}, False
        for key, path in EXAM_MAPS.items():
            try:
                with open(path, encoding='utf-8') as f:
                    data = json.load(f)
            except (OSError, ValueError) as e:
                self.problems.append('%s: %s' % (os.path.relpath(path, ROOT), e))
                bad = True
                continue
            p = T.check_exam_map(key, data, self.cur['modules'], bodies)
            self.problems += p
            bad = bad or bool(p)
            out[key] = dict(data, id=key, summary=T.exam_map_summary(data))
        return {} if bad else out

    def load_abilities(self):
        """MF-269: abilities.json, checked against the map, the Missions and the capstones. None when it has a problem."""
        try:
            data = AB.load()
        except (OSError, ValueError) as e:
            self.problems.append('%s: %s' % (os.path.relpath(AB.PATH, ROOT), e))
            return None
        found, _warnings = AB.check(data, self.cur['modules'], self.missions, AB.capstone_pages(ROOT),
                                    [t['id'] for t in self.tracks] or None)
        self.problems += ['abilities: ' + x for x in found]
        return None if found else data

    def abilities_page(self):
        if not self.abilities or not self.tracks:   # load_abilities or load_phase5 has already reported why
            return
        self.outputs[AB.PAGE_REL] = AB.page(
            self.abilities, self.cur['modules'], self.missions, AB.capstone_pages(ROOT), self.tracks,
            lambda l: L.output_rel(l) if l['slug'] in self.sources else None, self.not_yet)
        self.titles[AB.PAGE_REL] = 'Abilities: what you can do at the end'

    def not_yet(self, slug):
        return 'not yet released' if slug in self.unreleased else 'not yet written'

    def strip_unreleased(self, text, rel):
        """S6 release: in a page copied into DEST (capstones and the rest), a Markdown link to an unreleased lesson's
        page becomes plain text, as build-made pages do."""
        targets = {L.output_rel(self.by_slug[s]): self.by_slug[s] for s in self.unreleased}

        def sub(m):
            t = posixpath.normpath(posixpath.join(posixpath.dirname(rel), m.group(2).split('#')[0].replace('%20', ' ')))
            l = targets.get(t)
            return m.group(0) if l is None else '%s (Lesson %s, not yet released)' % (m.group(1), l['number'])
        return MD_LINK_TARGET.sub(sub, text) if targets else text

    # ------------------------------------------------------------ links
    def link_target(self, slug, from_rel):
        """Relative .md path to a written lesson, or None if it isn't written yet."""
        if slug not in self.sources:
            return None
        return posixpath.relpath(L.output_rel(self.by_slug[slug]), posixpath.dirname(from_rel))

    def resolve_links(self, text, from_rel, where):
        def sub(m):
            label, slug, frag = m.group(1), m.group(2), m.group(3) or ''
            l = self.by_slug.get(slug)
            if l is None:
                self.problems.append('%s: link to unknown lesson %r' % (where, slug))
                return label
            ref = 'Lesson ' + l['number']
            target = self.link_target(slug, from_rel)
            if target is None:   # not written (or, in a release, not released) yet: plain text, never a dead link
                return '%s (%s, %s)' % (label, ref, self.not_yet(slug))
            return '[%s](%s%s) (%s)' % (label, target, frag, ref)
        return L.LESSON_LINK.sub(sub, text)

    # ------------------------------------------------------------ pages
    def lesson_page(self, l):
        fm, body = self.sources[l['slug']]
        rel = L.output_rel(l)
        m = l['module']
        text = body.lstrip('\n')
        if not text.startswith('# '):
            self.problems.append('%s: body must start with "# <title>"' % l['slug'])
            return
        first, rest = text.split('\n', 1)
        title = 'Lesson %s: %s' % (l['number'], fm.get('title', l['title']))
        meta = '%s: %s · about %s minutes · status: %s · facts checked %s' % (
            m['label'], m['title'], fm.get('minutes'), fm.get('status'), fm.get('verified'))
        nav = self.nav(l, rel)
        out = '# %s\n\n%s\n%s\n\n---\n\n%s\n' % (title, meta, rest.rstrip('\n'), nav)
        self.outputs[rel] = self.resolve_links(out, rel, l['slug'])
        self.titles[rel] = title
        self.collect_assets(L.source_rel(l), rel)

    def nav(self, l, rel):
        m = l['module']
        idx = m['lessons'].index(next(x for x in m['lessons'] if x['slug'] == l['slug']))
        parts = []
        if idx > 0:
            prev = m['lessons'][idx - 1]
            parts.append('Previous: [%s](lesson:%s)' % (prev['title'], prev['slug']))
        parts.append('[%s overview](%s)' % (m['label'], posixpath.relpath(L.overview_rel(m), posixpath.dirname(rel))))
        if idx + 1 < len(m['lessons']):
            nxt = m['lessons'][idx + 1]
            parts.append('Next: [%s](lesson:%s)' % (nxt['title'], nxt['slug']))
        else:
            if m['number'] in self.missions:
                parts.append('Next: [%s](%s)' % (m['mission']['title'], posixpath.relpath(L.mission_output_rel(m), posixpath.dirname(rel))))
            else:
                parts.append('Next: %s, %s (not yet written)' % (m['mission']['title'], m['mission']['assignment']))
        return '\n\n'.join(parts)

    def overview_page(self, m):
        rel = L.overview_rel(m)
        lines = ['# %s: %s' % (m['label'], m['title']), '',
                 'Part: %s · Level: %s' % (m['part'], m['level']), '', '## Lessons', '']
        for i, l in enumerate(m['lessons'], 1):
            mark = '' if l['slug'] in self.sources else ' (%s)' % self.not_yet(l['slug'])
            if l['slug'] in self.sources:
                lines.append('%d. [Lesson %s: %s](lesson:%s)%s' % (i, l['number'], l['title'], l['slug'], ' (optional)' if l['slug'] in self.optional else ''))
            else:
                lines.append('%d. Lesson %s: %s%s' % (i, l['number'], l['title'], mark))
        extra = any(l['slug'] in self.optional for l in m['lessons'])
        if extra:
            lines += ['', 'Optional means extra depth: no Mission, capstone, role track or needed lesson builds on it.']
        lines += ['', '## %s' % m['mission']['title'], '',
                  m['mission']['assignment'] + ' The Mission comes after the last lesson and uses only what the lessons taught.'
                  + (' Its required tasks need none of the optional lessons.' if extra else ''), '']
        if m['number'] in OVERVIEW_NOTES:
            # a partial release may lack the lesson: then only its title stands there
            lines += [L.LESSON_LINK.sub(lambda mm: mm.group(0) if mm.group(2) in self.sources else mm.group(1), OVERVIEW_NOTES[m['number']]), '']
        if m['number'] in self.missions:
            lines += ['[Open %s](99_Mission.md)' % m['mission']['title'], '']
        else:
            lines += ['(not yet written)', '']
        lines += ['[Back to the course map](../00_Course_map.md)', '']
        text = '\n'.join(lines)
        # links here carry the lesson title already, so drop the "(Lesson n)" suffix
        text = L.LESSON_LINK.sub(lambda mm: '[%s](%s)' % (mm.group(1), self.link_target(mm.group(2), rel)), text)
        self.outputs[rel] = text
        self.titles[rel] = '%s: %s' % (m['label'], m['title'])

    def mission_page(self, m):
        rel = L.mission_output_rel(m)
        body = self.missions[m['number']].lstrip('\n')
        if not body.startswith('# '):
            self.problems.append('%s: must start with "# <title>"' % L.mission_source_rel(m))
            return
        title = '%s: %s' % (m['mission']['title'], m['mission']['assignment'].rstrip('.'))
        rest = body.split('\n', 1)[1]
        out = '# %s\n\n%s: %s\n%s\n\n---\n\n[%s overview](00_Module_overview.md)\n' % (
            title, m['label'], m['title'], rest.rstrip('\n'), m['label'])
        self.outputs[rel] = self.resolve_links(out, rel, L.mission_source_rel(m))
        self.titles[rel] = title
        self.collect_assets(L.mission_source_rel(m), rel)

    def installed_problems(self, root=None):
        """MF-256 (December 31, 2026): what this build would write under Lessons/, compared byte for byte with the files there.
        A page changed by hand, missing, or left over from an older build is a problem even when the manifest agrees with it."""
        root, out = root or ROOT, []
        want = {rel: text.replace('\n', '\r\n').encode('utf-8') for rel, text in self.outputs.items()}
        want.update(self.assets)
        for rel in sorted(want):
            path = os.path.join(root, *rel.split('/'))
            if not os.path.isfile(path):
                out.append(rel + ': missing (run build.py)')
                continue
            with open(path, 'rb') as f:
                if f.read() != want[rel]:
                    out.append(rel + ': not what build.py writes from its source (run build.py, and never edit a page under Lessons)')
        for d, _ds, fs in os.walk(os.path.join(root, L.OUTPUT_ROOT)):
            for n in fs:
                rel = os.path.relpath(os.path.join(d, n), root).replace(os.sep, '/')
                if rel not in want:
                    out.append(rel + ': no source makes this file')
        return out

    def collect_assets(self, src_rel, out_rel):
        """N5: every picture line of a page names a real, safe file in the source's assets folder."""
        for alt, target in IMAGE_LINE.findall(self.outputs[out_rel]):
            where = '%s: picture %s' % (src_rel, target)
            if len(alt.strip()) < 20:
                self.problems.append(where + ': alt text missing or under 20 characters')
            if not IMAGE_TARGET.match(target):
                self.problems.append(where + ': must be assets/<lowercase-name>.svg or .png')
                continue
            src = os.path.join(L.LESSONS_DIR, *(posixpath.dirname(src_rel).split('/') + target.split('/')))
            if not os.path.isfile(src):
                self.problems.append(where + ': file not found')
                continue
            with open(src, 'rb') as f:
                data = f.read()
            if target.endswith('.svg'):
                text = data.decode('utf-8')
                if not text.lstrip().startswith('<svg') or SVG_UNSAFE.search(text):
                    self.problems.append(where + ': SVG must start with <svg and hold no script, event handler, '
                                         'foreignObject or outside link')
                if L.EM_DASH in text:
                    self.problems.append(where + ': contains an em dash')
            elif not data.startswith(b'\x89PNG\r\n\x1a\n'):
                self.problems.append(where + ': not a PNG file')
            if len(data) > 200000:
                self.problems.append(where + ': over 200 KB')
            self.assets[posixpath.join(posixpath.dirname(out_rel), target)] = data

    def index_page(self):
        written = len(self.sources)
        word = 'released' if self.release else 'written'
        lines = ['# Northstar Mission Academy: course map', '',
                 'The course is organized as Part, then Module, then Lesson. Each module ends with its Mission. '
                 'It prepares for entry-level security work. Some lessons go further, but this is not a specialist course. '
                 '%d of %d lessons are %s so far.' % (written, len(self.lessons), word), '',
                 '[What you can do at the end](00_Abilities.md): the abilities the course aims at, and the work that proves each one, or "none yet".', '']
        for part in self.cur['parts']:
            mods = [m for m in self.cur['modules'] if m['part'] == part['title']]
            lines += ['## %s (%s)' % (part['title'], part['level']), '']
            for m in mods:
                done = sum(1 for l in m['lessons'] if l['slug'] in self.sources)
                rel = posixpath.relpath(L.overview_rel(m), L.OUTPUT_ROOT)
                lines.append('- [%s: %s](%s) · %d of %d lessons %s' % (m['label'], m['title'], rel, done, len(m['lessons']), word))
            lines.append('')
        self.outputs[L.INDEX_REL] = '\n'.join(lines)
        self.titles[L.INDEX_REL] = 'Course map: modules and lessons'

    def doc_key(self, rel):
        return rel[:-3] + '.html'

    def key_terms(self, slug):
        """[(term, definition)] from a lesson's "### Key terms" list, in lesson order. Links become their label."""
        body = self.sources[slug][1]
        m = KEY_TERMS.search(body)
        if not m:
            self.problems.append('%s: no "### Key terms" list' % slug)
            return []
        out = []
        for line in m.group(1).strip().split('\n'):
            if not line.strip():
                continue
            k = KEY_TERM_LINE.match(line.strip())
            if not k:
                self.problems.append('%s: key term line not "- **Term:** definition": %r' % (slug, line[:60]))
                continue
            term = k.group(1).strip().rstrip(':').strip()
            definition = MD_LINK.sub(lambda mm: mm.group(1), k.group(2).strip().lstrip(':').strip())
            if not term or not definition:
                self.problems.append('%s: empty key term or definition: %r' % (slug, line[:60]))
                continue
            out.append((term, definition))
        return out

    def glossary(self):
        """Every key term of every written lesson: [term, definition, lesson slug], sorted by term, then map order."""
        order = {l['slug']: i for i, l in enumerate(self.lessons)}
        rows = []
        for slug in self.sources:
            for term, definition in self.key_terms(slug):
                rows.append([term, definition, slug])
        rows.sort(key=lambda r: (r[0].lower(), order[r[2]]))
        return rows

    def lab_tools(self):
        with open(LAB_TOOLS, encoding='utf-8') as f:
            raw = json.load(f)
        with open(COMPUTER_NEEDS, encoding='utf-8') as f:
            check = json.load(f)['check']
        return {'setupDoc': raw['setupDoc'],
                'check': [{k: c[k] for k in ('id', 'name', 'tight', 'fits', 'disk')} for c in check],                    # MF-167
                'needs': [{k: n[k] for k in ('id', 'name', 'first', 'tool', 'url', 'what')} for n in raw['needs']],      # P3
                'packages': [{k: p[k] for k in ('via', 'name', 'first', 'module', 'source')} for p in raw['packages']],  # P3
                'tools': [{k: t[k] for k in ('id', 'name', 'where', 'url', 'setup', 'limits', 'doc', 'first', 'use')} for t in raw['tools']]}

    def course_index(self):
        """App/course-v3.js: the course as data for the app. Order is map order; keys inside objects are sorted."""
        parts = []
        for part in self.cur['parts']:
            mods = []
            for m in [x for x in self.cur['modules'] if x['part'] == part['title']]:
                lessons = []
                for l in m['lessons']:
                    fm = self.sources.get(l['slug'], (self.unreleased.get(l['slug'], {}), ''))[0]
                    lessons.append({
                        'slug': l['slug'], 'number': l['number'], 'title': fm.get('title', l['title']),
                        'doc': self.doc_key(L.output_rel(dict(l, module=m))) if l['slug'] in self.sources else None,
                        'status': fm.get('status'), 'minutes': fm.get('minutes'),
                        'concepts': list(fm.get('concepts') or []) if l['slug'] in self.sources else [],
                    })
                    if l['slug'] in self.optional:
                        lessons[-1]['optional'] = True
                    if l['slug'] in self.unreleased:   # S6 release only: the app shows "not yet released"
                        lessons[-1]['unreleased'] = True
                written = m['number'] in self.missions
                mods.append({
                    'number': m['number'], 'label': m['label'], 'slug': m['slug'], 'title': m['title'],
                    'level': m['level'], 'overview': self.doc_key(L.overview_rel(m)),
                    'mission': {'title': m['mission']['title'], 'assignment': m['mission']['assignment'],
                                'doc': self.doc_key(L.mission_output_rel(m)) if written else None,
                                'seeded': written and SEED_MARK in self.missions[m['number']],
                                'time': [self.times[m['number']][k] for k in ('low', 'high')] if written and m['number'] in self.times else None},
                    'lessons': lessons,
                })
                if m['number'] in self.tests:
                    mods[-1]['test'] = self.tests[m['number']]['questions']
                    t = self.tests[m['number']]
                    for k, v in (('testEvidence', t.get('evidence')), ('testRevised', t.get('revised')),
                                 ('testReview', [q for q in t.get('review') or [] if q['lesson'] in self.sources])):
                        if v:
                            mods[-1][k] = v
            parts.append({'title': part['title'], 'level': part['level'], 'modules': mods})
        data = {'version': 1, 'map_version': self.cur.get('version'), 'course_map': self.doc_key(L.INDEX_REL),
                'abilities': self.doc_key(AB.PAGE_REL),          # MF-269: the page beside the course map
                'parts': parts, 'quizzes': self.quizzes, 'glossary': self.glossary(), 'lab': self.lab_tools(),
                'tracks': self.tracks, 'marks': self.marks, 'secplus': self.secplus,   # Phase 5 steps 1 and 2
                'exammaps': self.exammaps,   # Phase G
                'cases': self.cases,         # R-23: unguided cases; 'key' is sealed by caselib
                'checkpoints': self.checkpoints,                   # Phase 5 step 3
                'release': release_info()}                          # MF-261: shown in the footer, Progress & backup and exports
        places = '_authoring/build/saved_places.json'   # not in the small test courses; test_14c fails when the real one is gone
        moves = (json.loads(read_bytes(places)).get('moves') or []) if os.path.exists(os.path.join(ROOT, places)) else []
        if moves:   # MF-48: where saved work has to go because a box, table, step, rubric line or lesson moved (app_places.js)
            data['places'] = {'n': max(x['n'] for x in moves), 'moves': moves}
        return COURSE_JS_PREFIX + json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(',', ':')) + ';\r\n'

    def generate(self):
        for l in self.lessons:
            if l['slug'] in self.sources:
                self.lesson_page(l)
        for m in self.cur['modules']:
            self.overview_page(m)
            if m['number'] in self.missions:
                self.mission_page(m)
        self.index_page()
        self.abilities_page()
        for rel, text in self.outputs.items():
            if L.EM_DASH in text:
                self.problems.append('%s: contains an em dash' % rel)
        listed = set(json.loads(read_bytes(MANIFEST_REL)))
        for rel, text in self.outputs.items():
            self.problems += kit_link_problems(rel, text, listed)
        for root in HAND_ROOTS:
            for dirpath, _d, files in os.walk(p(root)):
                for name in sorted(f for f in files if f.endswith('.md')):
                    rel = os.path.relpath(os.path.join(dirpath, name), ROOT).replace(os.sep, '/')
                    self.problems += kit_link_problems(rel, read_bytes(rel).decode('utf-8'), listed)
        self.course_js = self.course_index()
        if L.EM_DASH in self.course_js:
            self.problems.append('%s: contains an em dash' % COURSE_JS_REL)

    # ------------------------------------------------------------ write
    def apply(self, write, dest=None, relinked=()):
        """dest (S6 release): write there instead of the course folder; relinked = .md files copied into dest whose
        links to unreleased lessons were made plain text (their docs are re-embedded and rehashed)."""
        def q(rel):
            return os.path.join(dest or ROOT, rel)

        def q_bytes(rel):
            with open(q(rel), 'rb') as f:
                return f.read()
        raw = read_bytes(DATA_REL).decode('utf-8')
        assert raw.startswith(PREFIX) and raw.endswith(';\r\n'), 'unexpected academy-data.js framing'
        academy = json.loads(raw[len(PREFIX):-3])
        docs, aliases = academy['docs'], academy['documentAliases']
        registry = {}
        if os.path.exists(REGISTRY):
            with open(REGISTRY, encoding='utf-8') as f:
                registry = json.load(f)

        new_keys = {rel[:-3] + '.html' for rel in self.outputs}
        # 1. docs
        for rel, text in self.outputs.items():
            docs[rel[:-3] + '.html'] = {'title': self.titles[rel], 'text': text,
                                        'html': mdrender.render(text, rel, self.assets)}
        stale = sorted(k for k in docs if k.startswith(L.OUTPUT_ROOT + '/') and k not in new_keys)
        for k in stale:
            del docs[k]
        # 1b. capstones: not generated, but kept in step with their Markdown (text, HTML, hash, manifest)
        # P7F (November 22, 2026): a new hand-written page under HAND_ROOTS becomes a doc too; its key is added here
        # and the loop below fills its text, HTML and manifest entry like any other hand-written page
        for root in HAND_ROOTS:
            for dirpath, _d, files in os.walk(q(root)):
                for name in sorted(files):
                    if name.endswith('.md'):
                        rel = os.path.relpath(os.path.join(dirpath, name), dest or ROOT).replace(os.sep, '/')
                        docs.setdefault(rel[:-3] + '.html', {'title': '', 'text': None, 'html': ''})
        # December 11, 2026 (PC & lab setup thread): a hand-written page whose Markdown was taken out of the working
        # folder leaves the app too (its doc, its hash and its manifest entry), so a removed page can't linger as a doc
        # with no source. A release copies only some pages into DEST, so this runs on the working folder only.
        removed_hand = []
        if dest is None:
            for key in sorted(k for k in docs if k.startswith(tuple(r + '/' for r in HAND_ROOTS))):
                if not os.path.exists(q(key[:-5] + '.md')):
                    del docs[key]
                    removed_hand.append(key[:-5] + '.md')
        capstones, capstone_changes = [], []
        for key in sorted(k for k in docs if k.startswith(tuple(r + '/' for r in HAND_ROOTS) + ('My_Work/',))):   # My_Work: only the pages that are docs already, never a learner's own file
            rel = key[:-5] + '.md'
            if not os.path.exists(q(rel)):
                continue
            capstones.append(rel)
            text = q_bytes(rel).decode('utf-8').replace('\r\n', '\n')
            if docs[key]['text'] != text:
                docs[key] = {'title': mdrender.title_of(text), 'text': text, 'html': mdrender.render(text, rel)}
                capstone_changes.append(rel)
        relinked_other = []
        for rel in relinked:      # S6 release: other copied pages whose lesson links became plain text
            key = rel[:-3] + '.html'
            if key in docs and rel not in capstones:
                text = q_bytes(rel).decode('utf-8').replace('\r\n', '\n')
                docs[key] = {'title': docs[key]['title'], 'text': text, 'html': mdrender.render(text, rel)}
                relinked_other.append(rel)
        # 2. aliases: every earlier path of a lesson points at its current path
        changes = []
        for l in self.lessons:
            if l['slug'] not in self.sources:
                continue
            key = L.output_rel(l)[:-3] + '.html'
            entry = registry.setdefault(l['slug'], {'current': key, 'previous': []})
            if entry['current'] != key:
                entry['previous'].append(entry['current'])
                changes.append('%s: %s -> %s' % (l['slug'], entry['current'], key))
                entry['current'] = key
            for old in entry['previous']:
                if old != key:
                    aliases[old] = key
        for k, v in list(aliases.items()):        # never leave an alias pointing at a removed lesson path
            if v in stale and k not in docs:
                slug = next((s for s, e in registry.items() if v in e['previous']), None)
                if slug:
                    aliases[k] = registry[slug]['current']
        for k in [k for k in aliases if k in docs]:   # a path that is a live doc again (lesson moved back) is not an alias
            del aliases[k]
        dropped_aliases = sorted(k for k, v in aliases.items() if v not in docs)   # S2b: never keep an alias to a removed doc
        for k in dropped_aliases:
            del aliases[k]
        # 3. hashes
        hashes = {k: sha(d['text'].encode('utf-8')) for k, d in docs.items()}

        report = {'lessons': len(self.sources), 'pages': len(self.outputs), 'renamed': changes,
                  'removed_docs': stale, 'removed_hand': removed_hand, 'stale_files': [],
                  'capstones': capstone_changes, 'dropped_aliases': dropped_aliases, 'assets': len(self.assets)}
        if not write:
            return report

        for rel, text in self.outputs.items():
            data = text.replace('\n', '\r\n').encode('utf-8')
            if not os.path.exists(q(rel)) or q_bytes(rel) != data:
                os.makedirs(os.path.dirname(q(rel)), exist_ok=True)
                with open(q(rel), 'wb') as f:
                    f.write(data)
        for rel, data in self.assets.items():
            if not os.path.exists(q(rel)) or q_bytes(rel) != data:
                os.makedirs(os.path.dirname(q(rel)), exist_ok=True)
                with open(q(rel), 'wb') as f:
                    f.write(data)
        os.makedirs(os.path.dirname(q(HASHES_REL)), exist_ok=True)
        with open(q(DATA_REL), 'wb') as f:
            f.write((PREFIX + json.dumps(academy, ensure_ascii=False) + ';\r\n').encode('utf-8'))
        with open(q(HASHES_REL), 'wb') as f:
            f.write(dump_crlf_json(hashes))
        course_js = self.course_js.encode('utf-8')
        if not os.path.exists(q(COURSE_JS_REL)) or q_bytes(COURSE_JS_REL) != course_js:
            with open(q(COURSE_JS_REL), 'wb') as f:
                f.write(course_js)
        if dest is None:          # the path registry belongs to the working folder; a release never writes it
            os.makedirs(os.path.dirname(REGISTRY), exist_ok=True)
            with open(REGISTRY, 'w', encoding='utf-8', newline='\n') as f:
                json.dump(registry, f, indent=2, sort_keys=True)
                f.write('\n')

        # 3b. cache keys (December 18, 2026, Owner: a browser kept showing the old app.css after a new release replaced it).
        # Start_Here.html loads the app files as name?v=<first 12 hex of the file's SHA-256>, so a changed file has a new
        # address and the browser fetches it fresh. Written here, after the data files, and in DEST for a release.
        page = q_bytes(ENTRY_PAGE).decode('utf-8')
        tagged = cache_tag(page, lambda name: sha(q_bytes('App/' + name))[:CACHE_TAG_LEN])
        if tagged != page:
            with open(q(ENTRY_PAGE), 'wb') as f:
                f.write(tagged.encode('utf-8'))

        # 3c. MF-261: the read-me's THIS COPY line names the same release as the app
        read_me = q_bytes(README_TXT).decode('utf-8')
        stamped = VERSION_LINE.sub(lambda m: 'THIS COPY: ' + release_info()['label'], read_me)
        if stamped != read_me:
            with open(q(README_TXT), 'wb') as f:
                f.write(stamped.encode('utf-8'))

        # 4. manifest: the build owns Lessons, the app data, the hashes, the course index and the app entry points
        manifest = json.loads(read_bytes(MANIFEST_REL))
        for rel in removed_hand:
            manifest.pop(rel, None)
        for k in [k for k in manifest if k.startswith(L.OUTPUT_ROOT + '/')]:
            if k not in self.outputs and k not in self.assets:
                del manifest[k]
        for dirpath, _d, files in os.walk(q(L.OUTPUT_ROOT)):
            for name in files:
                rel = os.path.relpath(os.path.join(dirpath, name), dest or ROOT).replace(os.sep, '/')
                if rel not in self.outputs and rel not in self.assets:
                    report['stale_files'].append(rel)
        for rel in sorted(self.outputs) + sorted(self.assets) + capstones + relinked_other + [DATA_REL, HASHES_REL, COURSE_JS_REL] + APP_FILES:
            manifest[rel] = sha(q_bytes(rel))
        with open(q(MANIFEST_REL), 'wb') as f:
            f.write(dump_crlf_json(manifest))
        return report


# ------------------------------------------------------------ range pack (Phase 5 step 7, build B8)
# RANGE-DESIGN.txt 9.2 (B8 built by chat S7-12, November 30, 2026). When the course folder holds the range scripts
# (RANGE_SRC), build.py --release ships them as range\ in DEST with the answers in range\pack.nsk. The pack is a zip
# (members stored, fixed dates, sorted) whose members are each raw-deflate compressed and then XORed with a fixed key that
# range-start.ps1 and range-handin.ps1 hold ($PackKey). That is ENCODING, NOT ENCRYPTION: it stops grep, a file preview
# and the app's search from showing a line; the launcher holds the key, so any learner can decode it. The pack is written
# into DEST only, never into the course folder. Members: the key source's files (KEY_FILES and debriefs\*.txt, each
# starting with the marker line, packed byte for byte) and, under course/, the two Mission 3 lab-runner scripts range-up
# runs (Owner's answer in S7-12: they are Mission 3's answer, so they ride in the pack with the marker line put in front;
# range-start strips it). The three lesson pages range-up reads ship plain in range\course\ as .txt (their text ships
# in every release anyway). With RANGE_SRC present and the key source missing or incomplete, the release refuses with
# KEY_SOURCE_MISSING and writes nothing; a normal build.py run never reads the key source.
RANGE_SRC = '_authoring/range'               # MF-263: moved here from _authoring/reviews/phase5-s7/range, December 31, 2026
RANGE_DEST = 'range'
RANGE_SHIP = ('range-start.ps1', 'range-handin.ps1', 'range-up.sh', 'range-down.sh', 'range-history.py', 'range-snapshot.sh',
              'range-ad-baseline.ps1', 'range-ad-snapshot.ps1',
              'range-vm.ps1',                     # Dec 31, 2026: the VirtualBox steps both launcher scripts share (MF-208)
              'range-evidence.ps1')               # S7-18: the advisory report checker (no answers in it; patterns in the pack)
RANGE_README = 'README-release.txt'          # in RANGE_SRC; ships as range/README.txt
RANGE_GUIDE = 'Capstones/07_Unscripted_Range.md'      # the learner page; its hand-in template block is the only copy
RANGE_TEMPLATE = RANGE_DEST + '/report-template.md'   # MF-6: that block ships beside range-handin.ps1, so no rename can lose it
RANGE_PAGES = ('03-linux-fundamentals/mission.md', '05-core-network-services/05-01-dns.md', '06-network-defenses/mission.md')
RANGE_PAGES_DEST = RANGE_DEST + '/course'    # range/course/<lesson folder>/<name>.txt (range-start stages them back)
RANGE_PACKED = ('_authoring/reviews/lab-runner/solve-mission-3.sh', '_authoring/reviews/lab-runner/check-mission-3.sh')
# (the names above are pack member names, which range-start.ps1 and range-up.sh look up; the files are in RANGE_SRC/lab-runner)
PACK_REL = RANGE_DEST + '/pack.nsk'
PACK_COURSE = 'course/'                      # pack member prefix for RANGE_PACKED
KEY_FILES = ('seeds.json', 's1/inject.py', 's1/judge.py', 's2/inject.py', 's2/judge.py', 's3/inject.py', 's3/judge.py',
             's4/inject.py', 's4/judge.py', 's5/inject.ps1', 's5/judge.py',
             # S7-18: the advisory report checker's evidence patterns, one per scenario; a release refuses without them
             'evidence/s1.txt', 'evidence/s2.txt', 'evidence/s3.txt', 'evidence/s4.txt', 'evidence/s5.txt')
KEY_DEBRIEFS = 'debriefs'                    # every debriefs/*.txt goes in too (B9 adds S5's)
KEY_SOURCE_ENV = 'NORTHSTAR_KEY_SOURCE'
KEY_SOURCE_DEFAULT = os.path.join(os.path.expanduser('~'), 'Northstar-facilitator')
KEY_SOURCE_MISSING = 4                       # B8: exit code of a release that would ship range\ without its key source
PACK_MARKER = ('NORTHSTAR-' + 'FACILITATOR-KEY').encode('ascii')   # two halves, so this file never carries the marker line
PACK_KEY_LINE = re.compile(r"^\$PackKey = '([!-~]{16,64})'[ \t]*$", re.M)
PACK_DATE = (1980, 1, 1, 0, 0, 0)


def hand_in_template(text):
    """The first code block under '## Hand-in template' of the range's page, as the learner copies it. Raises ValueError."""
    m = re.search(r'^## Hand-in template[ \t]*\n.*?^```[a-z]*[ \t]*\n(.*?)^```[ \t]*$', text.replace('\r\n', '\n'), re.M | re.S)
    if not m or '## 1.' not in m.group(1):
        raise ValueError('no hand-in template block in ' + RANGE_GUIDE)
    return m.group(1)


def packed_source(member):
    """Where the course folder keeps the file behind a RANGE_PACKED member name."""
    return RANGE_SRC + '/lab-runner/' + member.rsplit('/', 1)[1]


def range_ships(root=None):
    return os.path.isdir(os.path.join(root or ROOT, RANGE_SRC))


def pack_key(script):
    """The fixed key from a launcher script's $PackKey line (one line, printable ASCII). Raises ValueError."""
    with open(script, encoding='utf-8') as f:
        found = PACK_KEY_LINE.findall(f.read())
    if len(found) != 1:
        raise ValueError('expected one $PackKey line in %s, found %d' % (script, len(found)))
    return found[0].encode('ascii')


def _xor(data, key):
    n = len(key)
    return bytes(b ^ key[i % n] for i, b in enumerate(data))


def encode_member(plain, key):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return _xor(c.compress(plain) + c.flush(), key)


def decode_member(data, key):
    return zlib.decompress(_xor(data, key), -15)


def starts_with_marker(data):
    return data.split(b'\n', 1)[0].rstrip(b'\r').strip() == PACK_MARKER


def key_source_members(keysrc):
    """(members, problems): pack member name -> bytes of every key file, as they are on disk."""
    members, problems = {}, []
    if not keysrc or not os.path.isdir(keysrc):
        return {}, ['key source folder not found: %s' % keysrc]
    deb = os.path.join(keysrc, KEY_DEBRIEFS)
    names = list(KEY_FILES)
    if os.path.isdir(deb):
        names += sorted(KEY_DEBRIEFS + '/' + n for n in os.listdir(deb) if n.endswith('.txt'))
    if not any(n.startswith(KEY_DEBRIEFS + '/') for n in names):
        problems.append('no debriefs\\*.txt in the key source')
    for n in names:
        path = os.path.join(keysrc, *n.split('/'))
        if not os.path.isfile(path):
            problems.append('missing key file ' + n)
            continue
        with open(path, 'rb') as f:
            data = f.read()
        if not starts_with_marker(data):
            problems.append('key file without the marker line first: ' + n)
            continue
        members[n] = data
    return members, problems


def course_pack_members(root=None):
    """Pack members for RANGE_PACKED: the marker line, then the course file byte for byte."""
    out = {}
    for rel in RANGE_PACKED:
        with open(os.path.join(root or ROOT, packed_source(rel)), 'rb') as f:
            out[PACK_COURSE + rel] = PACK_MARKER + b'\n' + f.read()
    return out


def write_pack(path, members, key):
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_STORED) as z:
        for name in sorted(members):
            info = zipfile.ZipInfo(name, PACK_DATE)
            info.compress_type = zipfile.ZIP_STORED
            info.external_attr = 0o644 << 16
            z.writestr(info, encode_member(members[name], key))


def read_pack(path, key):
    with zipfile.ZipFile(path) as z:
        return {name: decode_member(z.read(name), key) for name in z.namelist()}


def range_preflight(key_source):
    """Before anything is written: (members, key, problems, refuse). refuse is True when the key source is the problem."""
    src = p(RANGE_SRC)
    missing = [n for n in RANGE_SHIP + (RANGE_README,) if not os.path.isfile(os.path.join(src, n))]
    missing += ['_authoring/lessons/' + r for r in RANGE_PAGES if not os.path.isfile(os.path.join(L.LESSONS_DIR, *r.split('/')))]
    missing += [r for r in [packed_source(x) for x in RANGE_PACKED] + [RANGE_GUIDE] if not os.path.isfile(p(r))]
    if missing:
        return None, None, ['range files missing in the course folder: ' + ', '.join(missing)], False
    try:
        hand_in_template(read_bytes(RANGE_GUIDE).decode('utf-8'))
        key = pack_key(os.path.join(src, 'range-start.ps1'))
        if pack_key(os.path.join(src, 'range-handin.ps1')) != key:
            return None, None, ['range-start.ps1 and range-handin.ps1 hold different $PackKey lines'], False
    except ValueError as e:
        return None, None, [str(e)], False
    members, problems = key_source_members(key_source)
    if problems:
        return None, None, problems, True
    members.update(course_pack_members())
    return members, key, [], False


def write_range(dest, members, key):
    """Copy range\\ into dest, write the pack, read it back, and add every range file to dest's manifest."""
    src = p(RANGE_SRC)
    out = os.path.join(dest, RANGE_DEST)
    os.makedirs(out)
    files = {}
    for n in RANGE_SHIP:
        files[RANGE_DEST + '/' + n] = read_bytes(RANGE_SRC + '/' + n)
    files[RANGE_DEST + '/README.txt'] = read_bytes(RANGE_SRC + '/' + RANGE_README)
    files[RANGE_TEMPLATE] = hand_in_template(read_bytes(RANGE_GUIDE).decode('utf-8')).encode('utf-8')
    for r in RANGE_PAGES:
        with open(os.path.join(L.LESSONS_DIR, *r.split('/')), 'rb') as f:
            files[RANGE_PAGES_DEST + '/' + r + '.txt'] = f.read()
    for rel, data in files.items():
        os.makedirs(os.path.dirname(os.path.join(dest, rel)), exist_ok=True)
        with open(os.path.join(dest, rel), 'wb') as f:
            f.write(data)
    write_pack(os.path.join(dest, PACK_REL), members, key)
    if read_pack(os.path.join(dest, PACK_REL), key) != members:
        raise RuntimeError('the pack does not read back to its members')
    man_path = os.path.join(dest, MANIFEST_REL)
    with open(man_path, 'rb') as f:
        manifest = json.loads(f.read())
    for rel in sorted(files) + [PACK_REL]:
        with open(os.path.join(dest, rel), 'rb') as f:
            manifest[rel] = sha(f.read())
    with open(man_path, 'wb') as f:
        f.write(dump_crlf_json(manifest))
    return len(files), os.path.getsize(os.path.join(dest, PACK_REL))


def release(dest, key_source=None):
    """S6: build.py --release DEST. Returns the exit code. B8: key_source (else $NORTHSTAR_KEY_SOURCE, else
    KEY_SOURCE_DEFAULT) is read only when the course folder holds the range scripts."""
    b = Build(release=True)
    if b.problems:
        print('BUILD FAILED, nothing written:')
        print('\n'.join('  ' + x for x in b.problems))
        return 1
    counts = ', '.join('%d %s' % (n, s) for s, n in sorted(b.status_counts.items(), key=lambda x: str(x[0])))
    if not b.sources and b.held:
        print('RELEASE REFUSED, nothing written: %d lessons are reviewed or published, but a release ships modules in '
              'course order and Module %s is not signed off yet (%s).'
              % (len(b.held), next(m['number'] for m in b.cur['modules']
                                   if any(l['slug'] not in b.held for l in m['lessons'])), counts))
        return RELEASE_REFUSED
    if not b.sources:
        print('RELEASE REFUSED, nothing written: 0 of %d lessons have status reviewed or published (%s).'
              % (len(b.lessons), counts))
        print('Mark at least one lesson "status: reviewed" in its front matter first. The working folder is unchanged.')
        return RELEASE_REFUSED
    pack = None
    if range_ships():   # B8: the range ships with its pack or the release refuses; checked before anything is written
        ks = key_source or os.environ.get(KEY_SOURCE_ENV) or KEY_SOURCE_DEFAULT
        members, key, problems, refuse = range_preflight(ks)
        if problems:
            print(('RELEASE REFUSED' if refuse else 'RELEASE FAILED') + ', nothing written: the release would ship range\\ '
                  'but its pack cannot be built:')
            print('\n'.join('  ' + x for x in problems))
            if refuse:
                print('Pass the key source with --key-source PATH (or set %s). Releases without it ship no range.'
                      % KEY_SOURCE_ENV)
                return KEY_SOURCE_MISSING
            return 1
        pack = (members, key, ks)
    root = os.path.normcase(os.path.realpath(ROOT))
    dest = os.path.realpath(dest)
    if os.path.normcase(dest) == root or os.path.normcase(dest).startswith(root + os.sep):
        print('RELEASE FAILED, nothing written: DEST must be outside the course folder: ' + dest)
        return 1
    if os.path.exists(dest) and (not os.path.isdir(dest) or os.listdir(dest)):
        print('RELEASE FAILED, nothing written: DEST must not exist or be an empty folder: ' + dest)
        return 1
    b.generate()
    if b.problems:
        print('BUILD FAILED, nothing written:')
        print('\n'.join('  ' + x for x in b.problems))
        return 1
    # Every file copied as is must match the working manifest, so DEST's manifest is true without rehashing it.
    manifest = json.loads(read_bytes(MANIFEST_REL))
    copy = sorted(k for k in manifest if not k.startswith(L.OUTPUT_ROOT + '/')
                  and k not in (DATA_REL, HASHES_REL, COURSE_JS_REL))
    bad = [k for k in copy if not os.path.exists(p(k)) or sha(read_bytes(k)) != manifest[k]]
    if bad:
        print('RELEASE FAILED, nothing written: the working folder does not match its manifest (run build.py and '
              'test_all.py first): ' + ', '.join(bad[:5]))
        return 1
    relinked = []
    for rel in copy:
        data = read_bytes(rel)
        if rel.endswith('.md'):
            text = data.decode('utf-8')
            new = b.strip_unreleased(text, rel)
            if new != text:
                relinked.append(rel)
                data = new.encode('utf-8')
        os.makedirs(os.path.dirname(os.path.join(dest, rel)), exist_ok=True)
        with open(os.path.join(dest, rel), 'wb') as f:
            f.write(data)
    r = b.apply(True, dest=dest, relinked=relinked)
    if pack:
        nfiles, nbytes = write_range(dest, pack[0], pack[1])
        print('  range\\: %d files plus pack.nsk (%d members, %d bytes; encoded, not encrypted) from key source %s'
              % (nfiles, len(pack[0]), nbytes, pack[2]))
    info = release_info()
    print('  names itself: %s%s' % (info['label'], '. NOT A NUMBERED RELEASE: set _authoring/build/release.json and run '
                                    'build.py before you make a real one.' if info['working_copy'] else ''))
    print('Released %d of %d lessons (%s) into %s: %d pages, %d files copied, %d copied pages relinked.'
          % (r['lessons'], len(b.lessons), counts, dest, r['pages'], len(copy), len(relinked)))
    if b.held:
        print('  held back, %d lessons signed off after a module that is not: %s' % (len(b.held), ', '.join(b.held)))
    for rel in relinked:
        print('  links to unreleased lessons made plain text: ' + rel)
    return 0


def main():
    if '--release' in sys.argv:
        i = sys.argv.index('--release')
        ks = None
        if '--key-source' in sys.argv:
            j = sys.argv.index('--key-source')
            if j + 1 >= len(sys.argv) or sys.argv[j + 1].startswith('--'):
                print('Usage: python build.py --release DEST [--key-source PATH]')
                sys.exit(1)
            ks = sys.argv[j + 1]
        if i + 1 >= len(sys.argv) or sys.argv[i + 1].startswith('--') or '--check' in sys.argv:
            print('Usage: python build.py --release DEST [--key-source PATH]')
            sys.exit(1)
        sys.exit(release(sys.argv[i + 1], ks))
    write = '--check' not in sys.argv
    b = Build()
    b.generate()
    if b.problems:
        print('BUILD FAILED, nothing written:')
        print('\n'.join('  ' + x for x in b.problems))
        sys.exit(1)
    r = b.apply(write)
    print('%s %d lessons into %d pages.' % ('Built' if write else 'Checked', r['lessons'], r['pages']))
    for c in r['renamed']:
        print('  renamed (old path kept as alias): ' + c)
    for c in r['capstones']:
        print('  hand-written page re-embedded from its Markdown: ' + c)
    for k in r['dropped_aliases']:
        print('  alias dropped, its doc is gone: ' + k)
    for k in r['removed_docs']:
        print('  removed doc no longer generated: ' + k)
    for k in r.get('removed_hand', []):
        print('  hand-written page removed from the app, its Markdown is gone: ' + k)
    for f in r['stale_files']:
        print('  STALE FILE (delete it by hand, then rebuild): ' + f)
    if r['stale_files']:
        sys.exit(2)


if __name__ == '__main__':
    main()

"""Phase 5 step 1: role tracks. Shared by tracks_select.py (writes _authoring/build/tracks.json) and build.py
(validates it and adds the computed fields to App/course-v3.js). No third-party packages."""
import os
import re

MARKS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'build', 'prereq_marks.json')
ABILITIES_FILE = os.path.join(os.path.dirname(MARKS_FILE), 'abilities.json')
PAGE_TEXTS = ('moved', 'start', 'abilities', 'job', 'lacks', 'project', 'extras')     # what a track page says besides its lists
# Minutes of lessons a track may ask for, without Module 0 (January 1, 2027, Owner: a track is limited by hours and holds
# every lesson its lessons need). It replaced a limit of 70 lessons, which counted a 65 and a 355 minute lesson alike.
# Set again the same day, when 64 lessons got corrected minutes (audit R-16): the lists did not change, the numbers did.
# GRC from 7400 to 7500 on January 1, 2027 (Owner's choice on a card): new parts that learners write from blank in 18.5 and 25.2.
# SOC from 9400 to 9500 on January 2, 2027 (Owner's choice on a card): the same kind of parts, and the longer Lessons 16.4 and 16.6.
TRACK_LIMITS = {'soc': 9500, 'sysadmin': 9000, 'grc': 7500}
MARKS = ('recall', 'helpful')
BEFORE = re.compile(r'\n## Before you start\n(.*?)(?=\n## |\Z)', re.S)
LINK = re.compile(r'\]\(lesson:([a-z0-9-]+)(?:#[^)\s]*)?\)')
WHOLE = re.compile(r'whole module|all of Module|applies what Module [0-9A-B]+ taught', re.I)
RANGE = re.compile(r'Lessons ([0-9A-B]+)\.([0-9]+) to \1\.([0-9]+)')
REMINDERS = '**If you have not read one of these, this is enough to start:**'
REMINDER = re.compile(r'^- \[[^\]]+\]\(lesson:([a-z0-9-]+)\): \S', re.M)


def before(text):
    m = BEFORE.search(text.replace('\r\n', '\n'))
    return m.group(1) if m else ''


def named_before(text, by_number):
    """Every lesson a page names in its "## Before you start" section: lesson: links and "Lessons N.a to N.b" ranges."""
    sec = before(text)
    out = list(LINK.findall(sec))
    for r in RANGE.finditer(sec):
        out += [by_number[n] for n in ('%s.%d' % (r.group(1), i) for i in range(int(r.group(2)), int(r.group(3)) + 1))
                if n in by_number]
    return list(dict.fromkeys(out))


def mission_needs(text, module, by_number, marks=None):
    """The lessons a Mission needs, read from its own "## Before you start" section: every lesson it names there, and the
    whole module when the section says the Mission uses the whole module, without those prereq_marks.json marks as recall
    or helpful for this Mission. module: the map's module dict; by_number: lesson number -> slug."""
    sec, out = before(text), named_before(text, by_number)
    if not sec or WHOLE.search(sec):        # no section: assume it needs its whole module
        out += [l['slug'] for l in module['lessons']]
    soft = (marks or {}).get('mission-' + module['number'], {})
    return [s for s in dict.fromkeys(out) if s not in soft]


def mission_decisions(slugs, modules, missions, by_number, number_of, marks=None):
    """For every module with at least one lesson in the track: [module number, keep, note]."""
    inset, out = set(slugs), []
    for m in modules:
        if not any(l['slug'] in inset for l in m['lessons']) or m['number'] not in missions:
            continue
        needs = mission_needs(missions[m['number']], m, by_number, marks)
        missing = [s for s in needs if s not in inset]
        nums = ', '.join(number_of[s] for s in needs)
        if missing:
            note = 'Needs Lessons %s; this track leaves out %s, so the Mission is not part of it.' % (
                nums, ', '.join(number_of[s] for s in missing))
        else:
            note = 'Needs Lessons %s; all are in this track.' % nums
        out.append([m['number'], not missing, note])
    return out


def check_marks(data, modules, fm, bodies, missions):
    """Problems with prereq_marks.json: {"marks": {lesson slug or "mission-N": {named lesson slug: "recall" | "helpful"}}}.
    A lesson named under "Before you start" counts as needed unless it is marked here. recall: one or two sentences are
    enough, and the page prints them under REMINDERS. helpful: the page works without it."""
    marks = data.get('marks') if isinstance(data, dict) else None
    if not isinstance(marks, dict):
        return ['prereq_marks.json: no "marks"']
    problems = []
    by_number = {l['number']: l['slug'] for m in modules for l in m['lessons']}
    pages = dict(bodies, **{'mission-' + n: t for n, t in missions.items()})
    for page, row in marks.items():
        if page not in pages:
            problems.append('prereq_marks.json: unknown page %r' % page)
            continue
        text = pages[page]
        named = set(named_before(text, by_number)) | set((fm.get(page) or {}).get('uses') or [])
        for other, mark in row.items():
            w = 'prereq_marks.json %s: %s' % (page, other)
            if mark not in MARKS:
                problems.append('%s: mark must be one of %s' % (w, MARKS))
            if other not in named:
                problems.append('%s is not named under "Before you start" (an old mark?)' % w)
    for page, text in pages.items():
        sec = before(text)
        told = set(REMINDER.findall(sec.split(REMINDERS, 1)[1])) if REMINDERS in sec else set()
        recall = {o for o, mark in marks.get(page, {}).items() if mark == 'recall'}
        for o in sorted(recall - told):
            problems.append('prereq_marks.json %s: %s is marked recall, but the page has no reminder for it' % (page, o))
        for o in sorted(told - recall):
            problems.append('%s: the reminder for %s is not marked recall in prereq_marks.json' % (page, o))
    return problems


def capstone_needs(text, by_number):
    """What the "Prerequisites:" line of a capstone names: (lesson slugs, Mission numbers)."""
    line = next((x for x in text.split('\n') if x.startswith('Prerequisites:')), '')
    nums = ['%s.%d' % (m.lstrip('0') or '0', int(n)) for m, n in re.findall(r'/([0-9A-C]{1,2})-([0-9]{2})_', line)]
    return [by_number[n] for n in nums if n in by_number], re.findall(r'\[Mission ([0-9A-C]+):', line)


def needs_of(slug, fm, bodies, by_number, marks):
    """The lessons a lesson needs: its uses and what it names under "Before you start", without what the marks soften."""
    return [u for u in dict.fromkeys((fm[slug].get('uses') or []) + named_before(bodies[slug], by_number))
            if u != slug and u not in marks.get(slug, {})]


def check_page(t, w, pos, kept, by_number, capstones, abilities):
    """Problems with what a track page says besides its lists: who it is for, the first job, the project, the extras, and what a
    learner can do after it (ids of abilities.json, each shown in a Mission that the track keeps)."""
    problems = []
    for k in ('job', 'lacks'):
        if len(t.get(k) or '') < 40:
            problems.append('%s: no %r text' % (w, k))
    if not t.get('start') or any(len(x) < 30 for x in t['start']):
        problems.append('%s: "start" must say who starts where' % w)
    for x in t.get('extras') or []:
        for s in x['lessons']:
            if s not in pos or s in t['lessons']:
                problems.append('%s: extra lesson %r is unknown or already in the track' % (w, s))
    if len(t.get('abilities') or []) < 3:
        problems.append('%s: name at least three abilities' % w)
    for a in t.get('abilities') or []:
        x = abilities.get(a) or {}
        proof = x.get('proof') or {}
        if t['id'] not in (x.get('tracks') or []) or proof.get('kind') != 'mission' or proof.get('id') not in kept:
            problems.append('%s: ability %r is not one that a Mission of this track shows' % (w, a))
    pr = t.get('project') or {}
    if not pr.get('note'):
        problems.append('%s: no project' % w)
    elif 'capstone' in pr:
        have = set(t['lessons']) | set(pr['lessons'])
        lessons, missions = capstone_needs(capstones.get(pr['capstone'], ''), by_number)
        lack = [s for s in lessons if s not in have] + ['Mission ' + n for n in missions if n not in kept]
        if lack or not lessons + missions:
            problems.append('%s: project Capstone %s needs %s, which the track does not reach' % (w, pr['capstone'], ', '.join(lack) or 'something unknown'))
    elif not pr.get('missions') or any(n not in kept for n in pr['missions']):
        problems.append('%s: project names a Mission the track does not keep' % w)
    return problems


def check(data, modules, fm, missions, role_text, bodies, marks, capstones, abilities):
    """Problems with tracks.json (a list of strings; empty means valid). modules: the map's modules in order;
    fm: slug -> front matter of every written lesson; missions: module number -> mission.md text;
    role_text: the text of the lesson the work role ids must come from; bodies: slug -> lesson Markdown;
    marks: the "marks" of prereq_marks.json; capstones: number -> the text of its brief;
    abilities: id -> entry of abilities.json. The promise on the track page is this check: what a lesson needs is in the track and comes earlier."""
    problems = []
    order = [l['slug'] for m in modules for l in m['lessons']]
    pos = {s: i for i, s in enumerate(order)}
    module_of = {l['slug']: m for m in modules for l in m['lessons']}
    by_number = {l['number']: l['slug'] for m in modules for l in m['lessons']}
    number_of = {v: k for k, v in by_number.items()}
    tracks = data.get('tracks') if isinstance(data, dict) else None
    if not isinstance(tracks, list) or not tracks:
        return ['tracks.json: no "tracks" list']
    ids = [t.get('id') for t in tracks]
    if len(ids) != len(set(ids)):
        problems.append('tracks.json: duplicate track id')
    for t in tracks:
        w = 'tracks.json track %r' % t.get('id')
        for k in ('id', 'title', 'summary', 'roles', 'lessons', 'missions', 'skipped'):
            if k not in t:
                problems.append('%s: missing %r' % (w, k))
        if any(k in t for k in ('minutes', 'hours', 'total')):
            problems.append('%s: minutes are summed by the build, never typed' % w)
        lessons = t.get('lessons') or []
        seen = set()
        for s in lessons:
            if s not in pos:
                problems.append('%s: unknown lesson id %r' % (w, s))
            elif s in seen:
                problems.append('%s: lesson %r listed twice' % (w, s))
            elif s not in fm:
                problems.append('%s: lesson %r is not written' % (w, s))
            seen.add(s)
        if problems:
            continue
        # Module 0 stays outside the limit (Owner, November 28, 2026).
        mins = sum(int(fm[s].get('minutes') or 0) for s in lessons if module_of[s]['number'] != '0')
        if mins > TRACK_LIMITS.get(t['id'], 0):
            problems.append('%s: %d minutes of lessons outside Module 0, the limit is %d' % (w, mins, TRACK_LIMITS.get(t['id'], 0)))
        # Course order, except for the lessons the track moves and says so on its page (Owner, January 1, 2027).
        moved = [s for x in t.get('moved') or [] for s in x.get('lessons') or []]
        stay = [pos[s] for s in lessons if s not in moved]
        if stay != sorted(stay) or any(s not in seen for s in moved):
            problems.append('%s: lessons are not in course order, and "moved" does not say why' % w)
        if any(len(x.get('note') or '') < 40 for x in t.get('moved') or []):
            problems.append('%s: every "moved" entry needs a note' % w)
        for i, s in enumerate(lessons):
            for u in needs_of(s, fm, bodies, by_number, marks):
                if u not in lessons[:i]:
                    problems.append('%s: Lesson %s (%s) needs Lesson %s (%s), which is not earlier in the track' % (
                        w, number_of[s], s, number_of.get(u, '?'), u))
        # All of Module 1 first. Module 0 is whole or absent, and its Mission needs the terminal Lesson 1.7 sets up.
        m0 = [l['slug'] for m in modules if m['number'] == '0' for l in m['lessons']]
        m1 = [l['slug'] for m in modules if m['number'] == '1' for l in m['lessons']]
        first = m1 + (m0 if any(s in seen for s in m0) else [])
        if not m1 or lessons[:len(first)] != first:
            problems.append('%s: must start with all of Module 1%s' % (w, ', then all of Module 0' if first != m1 else ''))
        # The page has a button that leaves Module 0 out: nothing else in the track may need it.
        for s in lessons if first != m1 else []:
            if s not in m0 and set(needs_of(s, fm, bodies, by_number, marks)) & set(m0):
                problems.append('%s: Lesson %s needs Module 0, which the learner may leave out' % (w, number_of[s]))
        for r in t.get('roles') or []:
            if not re.fullmatch(r'[A-Z]{2}-WRL-[0-9]{3}', r.get('id', '')) or r['id'] not in role_text \
                    or r.get('name', '\0') not in role_text:
                problems.append('%s: work role %r is not named in Lesson 1.2' % (w, r))
        if not t.get('roles'):
            problems.append('%s: no work roles' % w)
        want = mission_decisions(lessons, modules, missions, by_number, number_of, marks)
        got = [[x.get('module'), x.get('keep'), x.get('note')] for x in t.get('missions') or []]
        if got != want:
            problems.append('%s: missions do not match the Missions\' own needs (rerun tracks_select.py)' % w)
        kept = [x[0] for x in want if x[1]]
        for n in kept:       # the Mission stands after the last lesson of its module
            at = max(i for i, s in enumerate(lessons) if module_of[s]['number'] == n)
            late = [number_of[s] for s in mission_needs(missions[n], next(m for m in modules if m['number'] == n), by_number, marks)
                    if lessons.index(s) > at]
            if late:
                problems.append('%s: Mission %s needs Lessons %s, which come after it' % (w, n, ', '.join(late)))
        problems += check_page(t, w, pos, kept, by_number, capstones, abilities)
        empty = [m['number'] for m in modules if not any(l['slug'] in seen for l in m['lessons'])]
        notes = [x.get('module') for x in t.get('skipped') or []]
        if notes != empty:
            problems.append('%s: skipped-module notes %s != modules with no lesson in the track %s' % (w, notes, empty))
        for x in t.get('skipped') or []:
            n = x.get('note') or ''
            if len(n) < 40 or n.count('.') > 3:
                problems.append('%s: skipped note for module %s must be one or two sentences' % (w, x.get('module')))
        for k in ('summary',):
            if re.search(r'job[- ]ready|guarantee', t.get(k, ''), re.I):
                problems.append('%s: %s promises an outcome' % (w, k))
    return problems


def computed(t, fm, modules, abilities, needs):
    """What the build adds to a track: lesson count, minutes summed from the lessons' front matter, and the modules
    it touches with how many of each module's lessons it keeps. needs: slug -> the lessons it needs; an extra says which of them lie outside
    the track, because nothing else tells a learner who takes it."""
    inset = set(t['lessons'])
    order = [l['slug'] for m in modules for l in m['lessons']]

    def minutes(slugs):
        return sum(int((fm.get(s) or {}).get('minutes') or 0) for s in slugs)
    return {'count': len(t['lessons']), 'minutes': minutes(t['lessons']),
            'project': dict(t['project'], minutes=minutes(t['project'].get('lessons') or [])),
            'abilities': [{'can': abilities[a]['can'], 'mission': abilities[a]['proof']['id'], 'limits': abilities[a]['proof']['limits']} for a in t['abilities']],
            'extras': [dict(x, minutes=minutes(x['lessons']),
                            needs=[u for u in order if u not in inset and u not in x['lessons']
                                   and any(u in needs(s) for s in x['lessons'])]) for x in t['extras']],
            'modules': [[m['number'], sum(1 for l in m['lessons'] if l['slug'] in inset), len(m['lessons'])]
                        for m in modules]}


# ------------------------------------------------------------------ Phase 5 step 2: Security+ SY0-801 map
SECPLUS_COVERAGE = ('full', 'partial', 'none')
H2 = re.compile(r'^## (.+?)\s*$', re.M)


def check_secplus(data, modules, bodies):
    """Problems with secplus_sy0-801.json. bodies: slug -> lesson Markdown body of every written lesson."""
    problems = []
    known = {l['slug'] for m in modules for l in m['lessons']}
    heads = {s: set(H2.findall(b.replace('\r\n', '\n'))) for s, b in bodies.items()}
    if not isinstance(data, dict) or data.get('exam') != 'SY0-801':
        return ['secplus_sy0-801.json: exam must be "SY0-801"']
    for k in ('document', 'source', 'sourceSha256', 'read', 'notices', 'coverageRule', 'domains', 'objectives'):
        if k not in data:
            problems.append('secplus_sy0-801.json: missing %r' % k)
    if problems:
        return problems
    if not re.fullmatch(r'20[0-9]{2}-[01][0-9]-[0-3][0-9]', data['read']):
        problems.append('secplus_sy0-801.json: "read" must be a YYYY-MM-DD date')
    if not re.search(r'Document Version [0-9.]+', data['document']):
        problems.append('secplus_sy0-801.json: "document" must name the objectives document version')
    notices = ' '.join(data['notices'])
    for must in ('not CompTIA material', 'SY0-701'):
        if must not in notices:
            problems.append('secplus_sy0-801.json: notices must say %r' % must)
    doms = [d.get('number') for d in data['domains']]
    if doms != ['%d.0' % i for i in range(1, len(doms) + 1)] or sum(d.get('weight', 0) for d in data['domains']) != 100:
        problems.append('secplus_sy0-801.json: domains must be 1.0, 2.0, ... with weights summing to 100')
    seen, per = set(), {}
    for o in data['objectives']:
        n = o.get('number', '')
        if n in seen:
            problems.append('secplus_sy0-801.json: objective %s listed twice' % n)
        seen.add(n)
        mm = re.fullmatch(r'([1-9])\.([0-9]+)', n)
        if not mm or '%s.0' % mm.group(1) not in doms or not o.get('title'):
            problems.append('secplus_sy0-801.json: bad objective %r' % n)
            continue
        per.setdefault(mm.group(1), []).append(int(mm.group(2)))
        for i, it in enumerate(o.get('items') or []):
            w = 'secplus_sy0-801.json %s' % it.get('number')
            if it.get('number') != '%s.%s' % (n, chr(97 + i)):
                problems.append('%s: expected number %s.%s' % (w, n, chr(97 + i)))
            if it['number'] in seen:
                problems.append('%s: listed twice' % w)
            seen.add(it['number'])
            cov, secs = it.get('coverage'), it.get('sections') or []
            if cov not in SECPLUS_COVERAGE:
                problems.append('%s: coverage must be one of %s' % (w, SECPLUS_COVERAGE))
            if (cov == 'none') != (not secs):
                problems.append('%s: "none" has no sections and only "none" may have none' % w)
            if cov in ('partial', 'none') and len(it.get('note') or '') < 15:
                problems.append('%s: a %s item needs a note saying what is missing' % (w, cov))
            if not it.get('title'):
                problems.append('%s: no title' % w)
            pairs = set()
            for s in secs:
                slug, head = s.get('lesson'), s.get('section')
                if slug not in known:
                    problems.append('%s: unknown lesson id %r' % (w, slug))
                elif slug not in heads:
                    problems.append('%s: lesson %r is not written' % (w, slug))
                elif head not in heads[slug]:
                    problems.append('%s: lesson %r has no section "## %s"' % (w, slug, head))
                if (slug, head) in pairs:
                    problems.append('%s: section %s / %s listed twice' % (w, slug, head))
                pairs.add((slug, head))
        if not o.get('items'):
            problems.append('secplus_sy0-801.json: objective %s has no items' % n)
    for dnum, nums in per.items():
        if nums != list(range(1, len(nums) + 1)):
            problems.append('secplus_sy0-801.json: domain %s objectives are not 1, 2, 3, ... in order' % dnum)
    return problems


def secplus_summary(data):
    """Counts the build adds: items per coverage word, overall and per domain."""
    out = {'full': 0, 'partial': 0, 'none': 0, 'items': 0, 'objectives': len(data['objectives']), 'domains': {}}
    for o in data['objectives']:
        d = out['domains'].setdefault(o['number'].split('.')[0] + '.0', {'full': 0, 'partial': 0, 'none': 0})
        for it in o['items']:
            out[it['coverage']] += 1
            d[it['coverage']] += 1
            out['items'] += 1
    return out


# ------------------------------------------------------------------ Phase G: CySA+ CS0-004 and SC-200 maps
# Same item rules as the Security+ map (check_secplus is left as it is). Each spec names the file, the exam code, what
# the notices must say and how domain weights are written: CompTIA gives whole percentages summing to 100, Microsoft
# gives ranges such as "40-45".
EXAM_MAPS = {
    'cysa': {'file': 'exam_cysa_cs0-004.json', 'exam': 'CS0-004', 'weights': 'percent',
             'notices': ('not CompTIA material', 'CS0-003'), 'document': r'Document Version [0-9.]+',
             'keys': ('download', 'sourceSha256')},
    'sc200': {'file': 'exam_sc-200.json', 'exam': 'SC-200', 'weights': 'range',
              'notices': ('not Microsoft material', 'October 21, 2026', 'January 19, 2027', 'no Microsoft Defender or Microsoft Sentinel tenant'),
              'document': r'skills measured as of [A-Z][a-z]+ [0-9]{1,2}, 20[0-9]{2}', 'keys': ()},
}
WEIGHT_RANGE = re.compile(r'([0-9]{1,2})-([0-9]{1,3})')


def check_exam_map(key, data, modules, bodies):
    """Problems with one Phase G exam map (key 'cysa' or 'sc200'). bodies: slug -> body of every written lesson."""
    spec = EXAM_MAPS[key]
    f = spec['file']
    problems = []
    known = {l['slug'] for m in modules for l in m['lessons']}
    heads = {s: set(H2.findall(b.replace('\r\n', '\n'))) for s, b in bodies.items()}
    if not isinstance(data, dict) or data.get('exam') != spec['exam']:
        return ['%s: exam must be "%s"' % (f, spec['exam'])]
    for k in ('examName', 'title', 'headingLabel', 'sourceLabel', 'document', 'source', 'read', 'notices',
              'coverageRule', 'domains', 'objectives') + spec['keys']:
        if not data.get(k):
            problems.append('%s: missing %r' % (f, k))
    if problems:
        return problems
    if not re.fullmatch(r'20[0-9]{2}-[01][0-9]-[0-3][0-9]', data['read']):
        problems.append('%s: "read" must be a YYYY-MM-DD date' % f)
    if not re.search(spec['document'], data['document']):
        problems.append('%s: "document" must name the objectives document version or date' % f)
    if not data['source'].startswith('https://'):
        problems.append('%s: "source" must be an https link' % f)
    if 'sourceSha256' in spec['keys'] and not re.fullmatch(r'[0-9a-f]{64}', data['sourceSha256']):
        problems.append('%s: "sourceSha256" must be 64 hex digits' % f)
    notices = ' '.join(data['notices'])
    for must in spec['notices']:
        if must not in notices:
            problems.append('%s: notices must say %r' % (f, must))
    doms = [d.get('number') for d in data['domains']]
    if doms != ['%d.0' % i for i in range(1, len(doms) + 1)] or not all(d.get('title') for d in data['domains']):
        problems.append('%s: domains must be 1.0, 2.0, ... each with a title' % f)
    ws = [d.get('weight') for d in data['domains']]
    if spec['weights'] == 'percent':
        if not all(isinstance(w, int) and not isinstance(w, bool) for w in ws) or sum(ws) != 100:
            problems.append('%s: domain weights must be whole percentages summing to 100' % f)
    else:
        rs = [WEIGHT_RANGE.fullmatch(w) if isinstance(w, str) else None for w in ws]
        if not all(rs) or any(int(r.group(1)) >= int(r.group(2)) for r in rs) or \
                not sum(int(r.group(1)) for r in rs) <= 100 <= sum(int(r.group(2)) for r in rs):
            problems.append('%s: domain weights must be ranges like "40-45" whose lows and highs bracket 100' % f)
    seen, per = set(), {}
    for o in data['objectives']:
        n = o.get('number', '')
        if n in seen:
            problems.append('%s: objective %s listed twice' % (f, n))
        seen.add(n)
        mm = re.fullmatch(r'([1-9])\.([0-9]+)', n)
        if not mm or '%s.0' % mm.group(1) not in doms or not o.get('title'):
            problems.append('%s: bad objective %r' % (f, n))
            continue
        per.setdefault(mm.group(1), []).append(int(mm.group(2)))
        for i, it in enumerate(o.get('items') or []):
            w = '%s %s' % (f, it.get('number'))
            if it.get('number') != '%s.%s' % (n, chr(97 + i)):
                problems.append('%s: expected number %s.%s' % (w, n, chr(97 + i)))
            if it.get('number') in seen:
                problems.append('%s: listed twice' % w)
            seen.add(it.get('number'))
            cov, secs = it.get('coverage'), it.get('sections') or []
            if cov not in SECPLUS_COVERAGE:
                problems.append('%s: coverage must be one of %s' % (w, SECPLUS_COVERAGE))
            if (cov == 'none') != (not secs):
                problems.append('%s: "none" has no sections and only "none" may have none' % w)
            if cov in ('partial', 'none') and len(it.get('note') or '') < 15:
                problems.append('%s: a %s item needs a note saying what is missing' % (w, cov))
            if not it.get('title'):
                problems.append('%s: no title' % w)
            pairs = set()
            for s in secs:
                slug, head = s.get('lesson'), s.get('section')
                if slug not in known:
                    problems.append('%s: unknown lesson id %r' % (w, slug))
                elif slug not in heads:
                    problems.append('%s: lesson %r is not written' % (w, slug))
                elif head not in heads[slug]:
                    problems.append('%s: lesson %r has no section "## %s"' % (w, slug, head))
                if (slug, head) in pairs:
                    problems.append('%s: section %s / %s listed twice' % (w, slug, head))
                pairs.add((slug, head))
        if not o.get('items'):
            problems.append('%s: objective %s has no items' % (f, n))
    for dnum, nums in per.items():
        if nums != list(range(1, len(nums) + 1)):
            problems.append('%s: domain %s objectives are not 1, 2, 3, ... in order' % (f, dnum))
    return problems


exam_map_summary = secplus_summary   # the same counts: items per coverage word, overall and per domain

"""Phase 5 step 1: role tracks. Shared by tracks_select.py (writes _authoring/build/tracks.json) and build.py
(validates it and adds the computed fields to App/course-v3.js). No third-party packages."""
import re

TRACK_MIN, TRACK_MAX = 50, 70
BEFORE = re.compile(r'\n## Before you start\n(.*?)(?=\n## |\Z)', re.S)
LINK = re.compile(r'\]\(lesson:([a-z0-9-]+)(?:#[^)\s]*)?\)')
WHOLE = re.compile(r'whole module|all of Module|applies what Module [0-9A-B]+ taught', re.I)
RANGE = re.compile(r'Lessons ([0-9A-B]+)\.([0-9]+) to \1\.([0-9]+)')


def mission_needs(text, module, by_number):
    """The lessons a Mission says it needs, read from its own "## Before you start" section: every lesson: link
    there, every "Lessons N.a to N.b" range, and the whole module when the section says the Mission uses the whole
    module. module: the map's module dict; by_number: lesson number -> slug. Returns slugs, without repeats."""
    m = BEFORE.search(text.replace('\r\n', '\n'))
    sec = m.group(1) if m else ''
    out = list(LINK.findall(sec))
    if WHOLE.search(sec):
        out += [l['slug'] for l in module['lessons']]
    for r in RANGE.finditer(sec):
        out += [by_number[n] for n in ('%s.%d' % (r.group(1), i) for i in range(int(r.group(2)), int(r.group(3)) + 1))
                if n in by_number]
    if not m:
        out += [l['slug'] for l in module['lessons']]   # no section: assume it needs its whole module
    return list(dict.fromkeys(out))


def mission_decisions(slugs, modules, missions, by_number, number_of):
    """For every module with at least one lesson in the track: [module number, keep, note]."""
    inset, out = set(slugs), []
    for m in modules:
        if not any(l['slug'] in inset for l in m['lessons']) or m['number'] not in missions:
            continue
        needs = mission_needs(missions[m['number']], m, by_number)
        missing = [s for s in needs if s not in inset]
        nums = ', '.join(number_of[s] for s in needs)
        if missing:
            note = 'Needs Lessons %s; this track leaves out %s, so the Mission is not part of it.' % (
                nums, ', '.join(number_of[s] for s in missing))
        else:
            note = 'Needs Lessons %s; all are in this track.' % nums
        out.append([m['number'], not missing, note])
    return out


def check(data, modules, fm, missions, role_text):
    """Problems with tracks.json (a list of strings; empty means valid). modules: the map's modules in order;
    fm: slug -> front matter of every written lesson; missions: module number -> mission.md text;
    role_text: the text of the lesson the work role ids must come from."""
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
        # S6-5 (November 28, 2026, Owner): Module 0 sits outside the 50 to 70 cap; the cap counts every other lesson.
        capped = [s for s in lessons if module_of[s]['number'] != '0']
        if not TRACK_MIN <= len(capped) <= TRACK_MAX:
            problems.append('%s: %d lessons outside Module 0, must be %d to %d' % (w, len(capped), TRACK_MIN, TRACK_MAX))
        if [pos[s] for s in lessons] != sorted(pos[s] for s in lessons):
            problems.append('%s: lessons are not in course order' % w)
        for i, s in enumerate(lessons):
            for u in fm[s].get('uses') or []:
                if u not in seen or lessons.index(u) > i:
                    problems.append('%s: %s uses %s, which is not earlier in the track' % (w, s, u))
        # S6-5: was "all of modules[0]" while Module 1 was first in the map. Now: all of Module 1, preceded by all of
        # Module 0 when the track takes any Module 0 lesson (Module 0 is whole or absent).
        m0 = [l['slug'] for m in modules if m['number'] == '0' for l in m['lessons']]
        m1 = [l['slug'] for m in modules if m['number'] == '1' for l in m['lessons']]
        first = (m0 if any(s in seen for s in m0) else []) + m1
        if not m1 or lessons[:len(first)] != first:
            problems.append('%s: must start with %sall of Module 1' % (w, 'all of Module 0, then ' if first != m1 else ''))
        for r in t.get('roles') or []:
            if not re.fullmatch(r'[A-Z]{2}-WRL-[0-9]{3}', r.get('id', '')) or r['id'] not in role_text \
                    or r.get('name', '\0') not in role_text:
                problems.append('%s: work role %r is not named in Lesson 1.2' % (w, r))
        if not t.get('roles'):
            problems.append('%s: no work roles' % w)
        want = mission_decisions(lessons, modules, missions, by_number, number_of)
        got = [[x.get('module'), x.get('keep'), x.get('note')] for x in t.get('missions') or []]
        if got != want:
            problems.append('%s: missions do not match the Missions\' own needs (rerun tracks_select.py)' % w)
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


def computed(t, fm, modules):
    """What the build adds to a track: lesson count, minutes summed from the lessons' front matter, and the modules
    it touches with how many of each module's lessons it keeps."""
    inset = set(t['lessons'])
    return {'count': len(t['lessons']), 'minutes': sum(int(fm[s].get('minutes') or 0) for s in t['lessons']),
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
              'notices': ('not Microsoft material', 'October 21, 2026', 'no Microsoft Defender or Microsoft Sentinel tenant'),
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

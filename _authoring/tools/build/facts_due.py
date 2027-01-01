"""What in the course goes out of date: python facts_due.py [options]   (November 20, 2026; facts.json January 1, 2027)

Two lists, each for its own job:

  _authoring/build/facts.json               FACTS about the world, one entry per fact, whatever number of pages state it:
                                            a newest version, an edition, an exam code, a release or end date. Each has the
                                            value, the source, the day it was read, the day a successor was looked for, and
                                            the pages. test_facts.py fails when a page, quiz or data file holds another value.
  _authoring/reviews/facts-register.json    SENTENCES that age, one entry per file and wording: "as of October 2026", a KB
                                            number, a draft standard, an end-of-support line. Nothing compares them; the entry
                                            only says "read this sentence again on that day".

A new version, edition or code goes into facts.json. A dated sentence goes into the register (--seed finds it).
To look at a fact again, ask two questions: is the value still right, and has something newer replaced it? For a tool a lab
installs, a new version also asks: does the lab still work? A newer number alone is no reason to change a pinned version.

  python facts_due.py              report: facts and sentences due today or earlier, those due in the next 30 days, known wrong
                                   copies that wait for their correction, sentences whose text is gone, and perishable text that
                                   is not in the register yet. Writes nothing. Exit code 0 always (a report, like review_status.py).
  python facts_due.py --all        the same with sources and notes, plus every entry of both lists.
  python facts_due.py --fact ID    every place where a fact stands, with file and line, quizzes, module tests, checkpoints and data
                                   files included. Run it BEFORE you correct a value. Without ID: the list of all ids.
  python facts_due.py --pages      write the "pages" lists of facts.json again from what the course says now.
  python facts_due.py --seed       add the perishable text found in the lessons that the register lacks, flag entries
                                   whose text is gone. Never changes an existing entry's dates. Skips printed output (SKIP).
  python facts_due.py --mark KEY [DATE]   after re-checking a register entry against its source: set checked to DATE (default
                                   today by the PC clock) and work out the next recheck day. Put the source in "source".

facts.json, one entry:
  id, name           short name for --fact; what the fact is, in plain words
  value              the right value; or {key: value} for a small table, such as release dates by version
  source, read       the page of the publisher and the day it was last opened for this fact
  successor_looked   the day somebody looked for a newer edition, a later decision or a closing date; "successor" is what
                     was found ("none" is an answer)
  unverified         the publisher's page could not be opened: the value is then what the course states, nobody has confirmed it
                     today, "read" is null or the last day somebody really opened the page, and "next_look" is near
  behind             where the course is older than the publisher, so that the next look starts there
  every_days         days between two looks: 31 or less for a tool a lab installs and for ATT&CK. Or "next_look", a fixed day,
                     for facts with an announced date (exams). With both, the earlier one counts.
  why                what to do or ask when it changes
  find               regular expressions, tried on each line. (?P<value>...) catches the value, (?P<key>...) the key of a table;
                     {"key": "...", "re": "..."} gives a fixed key. {DATE} stands for a date in any form, day first too.
                     {"newest": "Git", "value": "..."} stands for every sentence that calls a version of Git the newest (newest()).
                     "not": a value inside one of these matches is no claim (the day of a run, "formerly RFC 7489").
                     "line_has": the line must also match this. Write the pattern so that a wrong value is caught too.
  pages              files where the value stands now. Each must keep a match, so that a reworded sentence is not lost.
  no_pages           why an entry with "find" has no page (it then only guards against a wrong copy)
  records            places that rightly hold another value: a pinned version, a record of a run, the name of an old edition.
                     {"file", "text", "reason"}: the value must stand inside "text". A record that is gone fails the test.
  pending            known wrong copies in files that somebody else is changing: {"file", "text", "new", "reason"}. Reported here
                     as due. Delete the entry once the page is corrected.
  watch_only         why there is no "find": the course states no fixed value, or pins one on purpose
  mentions           a wider pattern, never enforced, for --fact: every place worth a look when the fact changes

Register: one entry per (file, kind, text); KEY is "file|kind|text".
  kind      what makes it perishable     next look
  kb        a KB number                  the day after the next Patch Tuesday if the lesson calls it newest, latest,
                                         most recent or current; otherwise 365 days (only the link can rot)
  exam      a certification exam code    90 days
  as-of     "As of <month> <year>"       180 days
  draft     a draft standard             60 days
  eol       a retirement or end-of-support statement   180 days
An entry with "pinned": true keeps its recheck_after through --mark (a date set by hand, with the reason in "note").
"source" is the page to open again, or the facts.json entry that holds the fact; "source_note" says when an address was taken
from the lesson and not opened. An entry without a source says so in the report.
The scan finds wording, not truth. Add a sentence it misses by hand ("manual": true, which --seed never flags as gone).
"""
import datetime
import glob
import html
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lessonlib as L  # noqa: E402

REGISTER = os.path.join(L.AUTHORING, 'reviews', 'facts-register.json')
FACTS = os.path.join(L.AUTHORING, 'build', 'facts.json')
REVIEWS_DIR = os.path.join(L.AUTHORING, 'reviews', 'phase4')
MONTHS = 'January|February|March|April|May|June|July|August|September|October|November|December'
PATTERNS = [
    ('kb', re.compile(r'\bKB[0-9]{7}\b')),
    ('exam', re.compile(r'\b(?:SY0|N10|CS0|PT0|CAS|XK0|CV0|SK0|DS0|DY0)-[0-9]{3}\b')),
    ('as-of', re.compile(r'\b[Aa]s of (?:%s) [0-9]{4}\b' % MONTHS)),
    ('draft', re.compile(r'Initial Public Draft|Initial Preliminary Draft|Second Public Draft|Final Public Draft|Internet-Draft|\bdraft-ietf-[a-z0-9-]+')),
    ('eol', re.compile(r'[^.|]{0,60}(?:\bretires? (?:on|in)\b|\bend of life in\b|\bEND OF LIFE since\b|\bsupport ends\b|\bend of support\b)[^.|]{0,40}')),
]
NEWEST = re.compile(r'\b(newest|latest|most recent|current)\b', re.I)
DAYS = {'exam': 90, 'as-of': 180, 'draft': 60, 'eol': 180}
# Printed output of a lesson script, not statements about the world: the scan never lists these (MF-278)
SKIP = {('18-vulnerability-management/18-05-remediation-closure.md', 'eol'),
        ('18-vulnerability-management/18-05-remediation-closure.quiz.json', 'eol')}
RECORD_DATE = re.compile(r'^DATE: (\d{4}-\d{2}-\d{2})', re.M)


def patch_tuesday(year, month):
    d = datetime.date(year, month, 1)
    return d + datetime.timedelta(days=(1 - d.weekday()) % 7 + 7)   # second Tuesday


def next_look(kind, checked, newest):
    if kind == 'kb':
        if not newest:
            return checked + datetime.timedelta(days=365)
        y, m = checked.year, checked.month
        while True:
            pt = patch_tuesday(y, m)
            if pt > checked:
                return pt + datetime.timedelta(days=1)
            y, m = (y + 1, 1) if m == 12 else (y, m + 1)
    return checked + datetime.timedelta(days=DAYS[kind])


# ---- facts.json -------------------------------------------------------------------------------------------------------

MON = MONTHS.replace('|May|', '|May\\b|') + r'|(?:Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sept?|Oct|Nov|Dec)\b\.?'
DATE = (r'(?:(?:%s) [0-9]{1,2}(?:st|nd|rd|th)?(?![0-9])(?:,? [0-9]{4})?|(?<![0-9.])[0-9]{1,2}(?:st|nd|rd|th)? (?:of )?(?:%s)(?:,? [0-9]{4})?'
        r'|[0-9]{4}-[0-9]{2}-[0-9]{2})') % (MON, MON)
NEW = r'(?:newest|latest|most recent|current)'
KIND = r'(?:stable |upstream |minor |major |official |public |own )*'
REL = r'(?:release|version|edition|build)'
IS = r'(?:is|has been|remains|:|=)(?: still| now| at)? (?:v|version |release )?\**'        # not "was": that tells the past
GENERATED = ('facts.json', 'tracks.json', 'lesson_paths.json')     # in _authoring/build, but not written by hand
REQUIRED = ('id', 'name', 'value', 'source', 'read', 'successor_looked', 'successor', 'why')


def load_facts(path=None):
    with open(path or FACTS, encoding='utf-8') as f:
        return json.load(f)


def fact_files(course=None):
    """Every hand-kept file a learner reads, in which a fact can stand: paths relative to the course folder."""
    course = course or L.COURSE
    out = []
    for pattern in ('_authoring/lessons/**/*.md', '_authoring/lessons/**/*.json', '_authoring/build/*.json',
                    '_authoring/build/checkpoints/*.json', 'Reference_Library/**/*.md', 'Capstones/**/*.md',
                    '_authoring/lessons/**/*.svg', 'App/app.js', 'README.md', 'Read_Me_First.txt'):
        out += glob.glob(os.path.join(course, *pattern.split('/')), recursive=True)
    rel = sorted({os.path.relpath(p, course).replace(os.sep, '/') for p in out})
    return [r for r in rel if not (r.startswith('_authoring/build/') and os.path.basename(r) in GENERATED)]


def read_lines(course=None):
    """{relative path: [lines]} of fact_files()."""
    course = course or L.COURSE
    texts = {}
    for rel in fact_files(course):
        with open(os.path.join(course, *rel.split('/')), encoding='utf-8-sig') as f:
            text = f.read().replace('\r\n', '\n')
        texts[rel] = (html.unescape(text) if rel.endswith('.svg') else text).split('\n')      # a picture writes ATT&amp;CK
    return texts


def as_date(text):
    """(year or None, month, day) of a date in any form of DATE, else None."""
    text = ' '.join(str(text).split()).strip(' .,;')
    m = re.fullmatch(r'([0-9]{4})-([0-9]{2})-([0-9]{2})', text)
    if m:
        return tuple(int(x) for x in m.groups())
    words = [w for w in re.split(r'[ ,.]+', text) if w and w != 'of']
    nums = [re.sub(r'(?:st|nd|rd|th)$', '', w) for w in words if w[0].isdigit()]
    names = [n for n, name in enumerate(MONTHS.split('|'), 1) for w in words if len(w) > 2 and name.startswith(w[:3])]
    if len(words) != len(nums) + 1 or len(names) != 1 or not 1 <= len(nums) <= 2 or len(nums[0]) > 2:
        return None
    return (int(nums[1]) if len(nums) == 2 else None, names[0], int(nums[0]))


def same(found, right):
    """Equal values. A date may be written in any form of DATE, with or without its year; "RFC9989" is RFC 9989; and the
    first numbers of a version are enough ("UPX 5.3" for 5.3.1)."""
    a, b = as_date(found), as_date(right)
    if a and b:
        return a[1:] == b[1:] and (a[0] is None or a[0] == b[0])
    a, b = (re.sub(r'^rfc[ -]?', 'rfc ', ' '.join(str(v).split()).strip(' .,;').replace(',', '').lower()) for v in (found, right))
    version = re.fullmatch(r'[0-9]+(?:\.[0-9]+)+', a) and re.fullmatch(r'[0-9]+(?:\.[0-9]+)+', b)
    return a == b or bool(version) and (b.startswith(a + '.') or a.startswith(b + '.'))


def newest(name, value):
    """The sentences that call a version the newest one, in both orders, from one place: "VirtualBox 7.2.10 is the newest version",
    "The latest Git is 2.97.0", "the newest release of UPX is 5.3.0", "2.97.0, the current Git release"."""
    v = r'(?<![0-9.])v?(?P<value>%s)(?![0-9])(?:\*\*)?' % value
    said = r'(?: \({DATE}\)|, {DATE},)?(?:,|,? (?:is|has been|remains)(?: still| now)?) (?:the |its )?'
    return [r'(?:%s)(?: version| release)? %s%s%s\b(?![^.;|]{0,40}(?:at th(?:e|at) time|when |that day|back then| is v?[0-9]))' % (name, v, said, NEW),
            r'%s %s(?:%s)(?:\'s)?(?: [0-9]+)? ?%s%s? ?(?:\([^)]*\) )?%s%s' % (NEW, KIND, name, KIND, REL, IS, v),
            r'%s %s%s (?:of|for) (?:the )?(?:%s) ?(?:\([^)]*\) )?%s%s' % (NEW, KIND, REL, name, IS, v),
            r'(?:%s)(?:\'s)? %s%s %s%s ?(?:\([^)]*\) )?%s%s' % (name, KIND, NEW, KIND, REL, IS, v),
            r'%s%s%s %s(?:%s)\b' % (v, said, NEW, KIND, name)]


def patterns(fact):
    """[(fixed key or None, compiled pattern)] of an entry."""
    out = []
    for p in fact.get('find', []):
        p = p if isinstance(p, dict) else {'re': p}
        for rx in newest(p['newest'], p['value']) if p.get('newest') else [p['re']]:
            out.append((p.get('key'), re.compile(rx.replace('{DATE}', DATE))))
    return out


WHOLE = {}


def find_fact(fact, texts):
    """Every place a find pattern of this fact matches:
    [{'file', 'line', 'found', 'right', 'key', 'state': 'ok'|'wrong'|'record'|'pending', 'note', 'text'}]"""
    rows, pats = [], patterns(fact)
    need = re.compile(fact['line_has']) if fact.get('line_has') else None
    passes = [re.compile(x.replace('{DATE}', DATE)) for x in fact.get('not', [])]
    for rel, lines in texts.items():
        whole = WHOLE.setdefault(id(lines), (lines, '\n'.join(lines)))[1]      # a quick look at the file before its lines
        if not (need.search(whole) if need else any(rx.search(whole) for _k, rx in pats)):
            continue
        excused = [('record', r) for r in fact.get('records', []) if r['file'] == rel]
        excused += [('pending', r) for r in fact.get('pending', []) if r['file'] == rel]
        for n, line in enumerate(lines, 1):
            if need and not need.search(line):
                continue
            seen, fine = set(), None
            for fixed, rx in pats:
                for m in rx.finditer(line):
                    span = m.span('value')
                    if span in seen:
                        continue
                    if fine is None:
                        fine = [x.span() for px in passes for x in px.finditer(line)]
                    if any(a <= span[0] and span[1] <= b for a, b in fine):
                        continue
                    seen.add(span)
                    key = fixed or m.groupdict().get('key')
                    right = fact['value']
                    if isinstance(right, dict):
                        right = right.get(key, 'no value for "%s" in facts.json' % key)
                    row = {'file': rel, 'line': n, 'found': m.group('value'), 'right': right, 'key': key, 'state': 'wrong',
                           'note': '', 'text': line[max(0, span[0] - 60):span[1] + 40].strip()}
                    for state, r in excused:
                        at = line.find(r['text'])
                        while at >= 0 and not (at <= span[0] and span[1] <= at + len(r['text'])):
                            at = line.find(r['text'], at + 1)
                        if at >= 0:
                            row['state'], row['note'], row['why'] = state, r['reason'], id(r)
                            break
                    if row['state'] == 'wrong' and same(row['found'], right):
                        row['state'] = 'ok'
                    rows.append(row)
    return rows


def fact_problems(doc, texts):
    """[problem text] for every entry: wrong copies (all of a fact in one text), lost pages, stale records, missing fields."""
    problems, ids = [], set()
    for fact in doc['facts']:
        fid = fact.get('id', '(no id)')
        bad = [k for k in REQUIRED if not fact.get(k) and not (k in ('read', 'successor_looked', 'successor') and fact.get('unverified'))]
        if fid in ids:
            bad.append('an id of its own')
        ids.add(fid)
        for k in ('read', 'successor_looked', 'next_look'):
            if fact.get(k) and not re.fullmatch(r'20[0-9]{2}-[0-9]{2}-[0-9]{2}', fact[k]):
                bad.append('%s as YYYY-MM-DD' % k)
        if fact.get('source') and not re.match(r'https?://', fact['source']):
            bad.append('a source that is an address')
        if fact.get('unverified') and not fact.get('next_look'):
            bad.append('a next_look, because the value is UNVERIFIED')
        if not fact.get('every_days') and not fact.get('next_look'):
            bad.append('every_days or next_look')
        if bool(fact.get('find')) == bool(fact.get('watch_only')):
            bad.append('either "find" or the reason "watch_only", not both')
        if fact.get('find') and bool(fact.get('pages')) == bool(fact.get('no_pages')):
            bad.append('either "pages" or the reason "no_pages", not both')
        if any(not r.get(k) for r in fact.get('records', []) + fact.get('pending', []) for k in ('file', 'text', 'reason')):
            bad.append('file, text and reason in every record')
        if bad:
            problems.append('facts.json, %s: needs %s' % (fid, ', '.join(bad)))
            continue
        if fact.get('watch_only'):
            continue
        rows = find_fact(fact, texts)
        wrong = [r for r in rows if r['state'] == 'wrong']
        if wrong:
            problems.append('%s (%s): %d %s with another value. Source: %s, read %s\n%s\n'
                            '    Right value: correct the page. New value in the world: change facts.json and every line above. '
                            'Pinned version or record of a run: add it to "records" with a reason.' % (
                                fid, fact['name'], len(wrong), 'copy' if len(wrong) == 1 else 'copies', fact['source'], fact.get('read') or 'never',
                                '\n'.join('    %s line %d: has "%s", right is "%s"%s\n        ...%s...' % (
                                    r['file'], r['line'], r['found'], r['right'], ' (%s)' % r['key'] if r['key'] else '', r['text'])
                                    for r in wrong)))
        held = {r['file'] for r in rows if r['state'] in ('ok', 'wrong')}
        for page in fact.get('pages', []):
            if page not in held:
                problems.append('%s (%s): %s is listed in "pages" but no longer states it in a form that "find" knows. Reworded: widen '
                                '"find". Taken out: run facts_due.py --pages.' % (fid, fact['name'], page))
        used = {r.get('why') for r in rows}
        for r in fact.get('records', []):
            if id(r) not in used:
                problems.append('%s (%s): the record "%s" in %s is gone. Take it out of "records", or correct its text.'
                                % (fid, fact['name'], r['text'][:80], r['file']))
    return problems


def fact_next_look(fact):
    days = [fact['next_look']] if fact.get('next_look') else []
    if fact.get('every_days') and fact.get('read') and fact.get('successor_looked'):
        last = min(fact['read'], fact['successor_looked'])
        days.append((datetime.date.fromisoformat(last) + datetime.timedelta(days=fact['every_days'])).isoformat())
    return min(days)


def value_text(fact):
    v = fact['value']
    return ', '.join('%s: %s' % kv for kv in v.items()) if isinstance(v, dict) else str(v)


def show_fact(fact, details=True):
    marks = ''.join(' [%s]' % w for k, w in (('unverified', 'UNVERIFIED'), ('behind', 'course is behind')) if fact.get(k))
    text = '%s = %s' % (fact['name'], value_text(fact))
    print('  %s  %-22s %s%s' % (fact_next_look(fact), fact['id'], text if details or len(text) < 90 else text[:87] + '...', marks))
    if not details:
        return
    print('              read %s, successor looked for %s: %s' % (fact.get('read') or 'NEVER', fact.get('successor_looked') or 'NEVER',
                                                                      (fact.get('successor') or 'nothing noted')[:160]))
    for k in ('unverified', 'behind'):
        if fact.get(k):
            print('              %s: %s' % (k.upper(), fact[k]))
    print('              %s' % fact['source'])


def report_facts(today, everything):
    facts, texts = load_facts()['facts'], read_lines()
    day, end = today.isoformat(), (today + datetime.timedelta(days=30)).isoformat()
    order = sorted(facts, key=lambda f: (fact_next_look(f), f['id']))
    due = [f for f in order if fact_next_look(f) <= day]
    soon = [f for f in order if day < fact_next_look(f) <= end]
    waiting, unlisted = [], []
    for f in facts:
        rows = find_fact(f, texts) if f.get('find') else []
        waiting += [(f, r) for r in rows if r['state'] == 'pending']
        unlisted += [(f, p) for p in sorted({r['file'] for r in rows if r['state'] == 'ok'} - set(f.get('pages', [])))]
    print('Facts about the world (facts.json), %s: %d entries, %d due, %d due within 30 days, %d wrong copies waiting for a correction.'
          % (day, len(facts), len(due), len(soon), len(waiting)))
    for title, rows in (('FACTS DUE (is it still right, and did something replace it?)', due), ('FACTS DUE WITHIN 30 DAYS', soon)):
        print(title + ': ' + ('none' if not rows else ''))
        for f in rows:
            show_fact(f, everything)
    if waiting:
        print('KNOWN WRONG COPIES, correct these:')
        for f, r in waiting:
            print('  %s  %s line %d: has "%s", right is "%s"' % (f['id'], r['file'], r['line'], r['found'], r['right']))
    if unlisted:
        print('ON PAGES NOT LISTED YET (run --pages):')
        for f, p in unlisted:
            print('  %s  %s' % (f['id'], p))
    if everything:
        print('EVERY FACT:')
        for f in order:
            show_fact(f)
    print('')


def show_places(fid):
    facts = {f['id']: f for f in load_facts()['facts']}
    if fid not in facts:
        print('%s Ids:' % ('No fact "%s".' % fid if fid else 'Name a fact.'))
        for f in facts.values():
            print('  %-24s %s' % (f['id'], f['name']))
        return 1 if fid else 0
    f, texts = facts[fid], read_lines()
    print('%s = %s' % (f['name'], value_text(f)))
    print('source %s, read %s; next look %s' % (f['source'], f.get('read') or 'never', fact_next_look(f)))
    for k in ('unverified', 'behind'):
        if f.get(k):
            print('%s: %s' % (k.upper(), f[k]))
    print('if it changes: ' + f['why'])
    if f.get('watch_only'):
        print('watch only: ' + f['watch_only'])
    rows = find_fact(f, texts) if f.get('find') else []
    names = {'ok': 'STATES THE VALUE', 'wrong': 'ANOTHER VALUE', 'pending': 'KNOWN WRONG COPY', 'record': 'RECORD, stays as it is'}
    for state in ('wrong', 'pending', 'ok', 'record'):
        part = [r for r in rows if r['state'] == state]
        if part:
            print('%s (%d):' % (names[state], len(part)))
        for r in part:
            print('  %s line %d: "%s"%s' % (r['file'], r['line'], r['found'], '  ' + r['note'] if r['note'] else ''))
    if f.get('mentions'):
        rx, had = re.compile(f['mentions']), {(r['file'], r['line']) for r in rows}
        more = [(rel, n, rx.search(ln)) for rel, lines in texts.items() for n, ln in enumerate(lines, 1) if rx.search(ln) and (rel, n) not in had]
        print('OTHER MENTIONS, not compared (%d):' % len(more))
        for rel, n, m in more:
            print('  %s line %d: %s' % (rel, n, m.string[max(0, m.start() - 30):m.end() + 50].strip()))
    return 0


def write_pages():
    doc, texts = load_facts(), read_lines()
    for f in doc['facts']:
        if f.get('find'):
            f['pages'] = sorted({r['file'] for r in find_fact(f, texts) if r['state'] == 'ok'})
            if not f['pages']:
                del f['pages']
    save_facts(doc)
    print('"pages" written for %d facts.' % sum(1 for f in doc['facts'] if f.get('find')))


def save_facts(doc):
    with open(FACTS, 'w', encoding='utf-8', newline='\n') as f:
        f.write(json.dumps(doc, indent=1, ensure_ascii=True) + '\n')


# ---- facts-register.json ----------------------------------------------------------------------------------------------


def course_files():
    """[(relative path under lessons/, module number, [lesson ids whose record date applies])] in course order."""
    cur, lessons = L.load_map()
    out, by_mod = [], {}
    for l in lessons:
        rel = L.source_rel(l)
        fm = L.read_lesson(os.path.join(L.LESSONS_DIR, rel))[0]
        by_mod.setdefault(l['module']['number'], (os.path.dirname(rel), []))[1].append(fm['id'])
        out.append((rel, l['module']['number'], [fm['id']]))
        if os.path.isfile(os.path.join(L.LESSONS_DIR, rel[:-3] + '.quiz.json')):
            out.append((rel[:-3] + '.quiz.json', l['module']['number'], [fm['id']]))
    for num, (folder, ids) in by_mod.items():
        for name in ('mission.md', 'module-test.json'):
            if os.path.isfile(os.path.join(L.LESSONS_DIR, folder, name)):
                out.append((folder + '/' + name, num, ids))
    return out


def body(path):
    with open(path, encoding='utf-8') as f:
        text = f.read().replace('\r\n', '\n')
    if path.endswith('.md') and text.startswith('---\n'):
        text = text.split('\n---\n', 1)[-1]          # front matter (status: draft, verified:) is not lesson text
    return text


def scan():
    """{key: {'file','module','kind','text','newest','line','ids'}} for every perishable text in the course files."""
    found = {}
    for rel, num, ids in course_files():
        rel = rel.replace(os.sep, '/')
        lines = body(os.path.join(L.LESSONS_DIR, rel)).split('\n')
        for ln in lines:
            for kind, rx in PATTERNS:
                if (rel, kind) in SKIP:
                    continue
                for m in rx.finditer(ln):
                    text = ' '.join(m.group(0).split()).strip(' ,;:*`')
                    key = '%s|%s|%s' % (rel, kind, text)
                    e = found.setdefault(key, {'file': rel, 'module': str(num), 'kind': kind, 'text': text, 'newest': False,
                                               'line': ln.strip()[:200], 'ids': ids})
                    if kind == 'kb' and NEWEST.search(ln):
                        e['newest'] = True
    return found


def record_date(ids):
    best = None
    for i in ids:
        p = os.path.join(REVIEWS_DIR, i + '.txt')
        if os.path.isfile(p):
            with open(p, encoding='utf-8') as f:
                m = RECORD_DATE.search(f.read())
            if m and (best is None or m.group(1) > best):
                best = m.group(1)
    return best


def load():
    if not os.path.isfile(REGISTER):
        return {}
    with open(REGISTER, encoding='utf-8') as f:
        return json.load(f)['entries']


def save(entries):
    doc = {'about': 'Sentences that age, one entry per file and wording: read the sentence again on its day. Versions, editions, '
                    'exam codes and release dates have one entry per fact in _authoring/build/facts.json, which test_facts.py '
                    'compares with every page. Tool and format of both: _authoring/tools/build/facts_due.py (read its top).',
           'entries': dict(sorted(entries.items()))}
    with open(REGISTER, 'w', encoding='utf-8', newline='\n') as f:
        f.write(json.dumps(doc, indent=1, ensure_ascii=True) + '\n')


def seed(today):
    entries, found, added = load(), scan(), 0
    for key, e in found.items():
        if key in entries:
            entries[key].pop('gone', None)
            continue
        checked = record_date(e['ids'])
        c = datetime.date.fromisoformat(checked) if checked else today
        entries[key] = {'file': e['file'], 'module': e['module'], 'kind': e['kind'], 'text': e['text'],
                        'newest': e['newest'], 'checked': c.isoformat(),
                        'checked_by': ('review record %s.txt' % e['ids'][-1]) if checked else 'NOT CHECKED: no review record',
                        'recheck_after': next_look(e['kind'], c, e['newest']).isoformat(), 'source': '', 'note': ''}
        added += 1
    gone = 0
    for key, e in entries.items():
        if key not in found and not e.get('manual'):
            e['gone'] = True
            gone += 1
    save(entries)
    print('Seeded: %d added, %d entries in all, %d whose text is gone from its file.' % (added, len(entries), gone))


def mark(key, day):
    entries = load()
    if key not in entries:
        print('No such entry: ' + key)
        return 1
    e = entries[key]
    e['checked'] = day.isoformat()
    e['checked_by'] = 'facts_due.py --mark'
    if not e.get('pinned') and e['kind'] in ('kb',) + tuple(DAYS):
        e['recheck_after'] = next_look(e['kind'], day, e.get('newest', False)).isoformat()
    save(entries)
    print('%s: checked %s, next look %s' % (key, e['checked'], e['recheck_after']))
    return 0


def show(key, e, details=True):
    print('  %s  %-5s %s: %s' % (e['recheck_after'], e['kind'], e['file'].split('/')[-1], key.split('|', 2)[2][:110]))
    if not details:
        return
    print('              %s (checked %s)%s' % (e['file'], e['checked'], ('  ' + e['note']) if e.get('note') else ''))
    print('              source: %s' % (e.get('source') or 'NONE NOTED: see the sources of the lesson, and write it here') + (' (%s)' % e['source_note'] if e.get('source_note') else ''))


def report(today, everything):
    entries, found = load(), scan()
    live = {k: e for k, e in entries.items() if not e.get('gone')}
    due = sorted((e['recheck_after'], k) for k, e in live.items() if e['recheck_after'] <= today.isoformat())
    soon_end = (today + datetime.timedelta(days=30)).isoformat()
    soon = sorted((e['recheck_after'], k) for k, e in live.items() if today.isoformat() < e['recheck_after'] <= soon_end)
    untracked = sorted(k for k in found if k not in entries)
    gone = sorted(k for k, e in entries.items() if e.get('gone') or (k not in found and not e.get('manual')))
    print('Sentences that age (facts-register.json), %s: %d entries, %d due, %d due within 30 days, %d not in the register, %d gone from their file.'
          % (today.isoformat(), len(live), len(due), len(soon), len(untracked), len(gone)))
    for title, rows in (('DUE (look at these now)', due), ('DUE WITHIN 30 DAYS', soon)):
        print(title + ': ' + ('none' if not rows else ''))
        for _d, k in rows:
            show(k, entries[k], everything)
    print('NOT IN THE REGISTER (run --seed): ' + ('none' if not untracked else ''))
    for k in untracked:
        print('  ' + k[:150])
    print('GONE FROM THEIR FILE (the sentence changed; delete the entry or re-seed): ' + ('none' if not gone else ''))
    for k in gone:
        print('  ' + k[:150])
    if everything:
        print('EVERY ENTRY:')
        for k in sorted(live, key=lambda k: (live[k]['recheck_after'], k)):
            show(k, live[k])
    return 0


def main(argv):
    today = datetime.date.today()
    if '--seed' in argv:
        seed(today)
        return 0
    if '--mark' in argv:
        i = argv.index('--mark')
        day = datetime.date.fromisoformat(argv[i + 2]) if len(argv) > i + 2 else today
        return mark(argv[i + 1], day)
    if '--fact' in argv:
        i = argv.index('--fact')
        return show_places(argv[i + 1] if len(argv) > i + 1 else None)
    if '--pages' in argv:
        write_pages()
        return 0
    report_facts(today, '--all' in argv)
    return report(today, '--all' in argv)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

"""Perishable facts register (November 20, 2026): python facts_due.py [--seed] [--mark KEY [YYYY-MM-DD]] [--all]

Some sentences in the lessons go out of date on their own: the newest Windows update, an exam code and its retirement
date, a standard that is still a draft, an "as of October 2026" line, an end-of-support date. The review checked each
one on the day of its review record. This tool keeps the list of them with the day each was last checked and the day
it should be looked at again, so a stale fact shows up here before a learner finds it.

  python facts_due.py              report: entries due today or earlier, entries due in the next 30 days, entries whose
                                   text is gone from the lesson, and perishable text in the lessons that is not in
                                   the register yet. Writes nothing. Exit code 0 always (a report, like review_status.py).
  python facts_due.py --all        the same, plus every entry.
  python facts_due.py --seed       add the perishable text found in the lessons that the register lacks, flag entries
                                   whose text is gone. Never changes an existing entry's dates.
  python facts_due.py --mark KEY [DATE]   after re-checking a fact against its source: set checked to DATE (default
                                   today by the PC clock) and work out the next recheck day. Put the source in "note".

Register: _authoring/reviews/facts-register.json. One entry per (file, kind, text); KEY is "file|kind|text".
  kind      what makes it perishable     next look
  kb        a KB number                  the day after the next Patch Tuesday if the lesson calls it newest, latest,
                                         most recent or current; otherwise 365 days (only the link can rot)
  exam      a certification exam code    90 days
  as-of     "As of <month> <year>"       180 days
  draft     a draft standard             60 days
  eol       a retirement or end-of-support statement   180 days
An entry with "pinned": true keeps its recheck_after through --mark (a date set by hand, with the reason in "note").
The scan finds wording, not truth: an entry here means "look at this sentence again", nothing more. It does not find
version numbers, prices or statistics written without one of the patterns above; add those by hand ("manual": true,
which --seed never flags as gone).
"""
import datetime
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lessonlib as L  # noqa: E402

REGISTER = os.path.join(L.AUTHORING, 'reviews', 'facts-register.json')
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
    doc = {'about': 'Perishable facts register. Tool and format: _authoring/tools/build/facts_due.py (read its top).',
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
                        'recheck_after': next_look(e['kind'], c, e['newest']).isoformat(), 'note': ''}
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


def show(key, e):
    print('  %s  Module %-2s %-5s %s' % (e['recheck_after'], e['module'], e['kind'], key.split('|', 2)[2][:110]))
    print('              %s (checked %s)%s' % (e['file'], e['checked'], ('  ' + e['note']) if e.get('note') else ''))


def report(today, everything):
    entries, found = load(), scan()
    live = {k: e for k, e in entries.items() if not e.get('gone')}
    due = sorted((e['recheck_after'], k) for k, e in live.items() if e['recheck_after'] <= today.isoformat())
    soon_end = (today + datetime.timedelta(days=30)).isoformat()
    soon = sorted((e['recheck_after'], k) for k, e in live.items() if today.isoformat() < e['recheck_after'] <= soon_end)
    untracked = sorted(k for k in found if k not in entries)
    gone = sorted(k for k, e in entries.items() if e.get('gone') or (k not in found and not e.get('manual')))
    print('Perishable facts, %s: %d entries, %d due, %d due within 30 days, %d not in the register, %d gone from their file.'
          % (today.isoformat(), len(live), len(due), len(soon), len(untracked), len(gone)))
    for title, rows in (('DUE (look at these now)', due), ('DUE WITHIN 30 DAYS', soon)):
        print(title + ': ' + ('none' if not rows else ''))
        for _d, k in rows:
            show(k, entries[k])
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
    return report(today, '--all' in argv)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

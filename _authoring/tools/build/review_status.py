"""Phase 4 review state, derived (never stored): python review_status.py

Every module is in exactly one state, computed from the lessons' front-matter status and the review records in
_authoring/reviews/phase4/ (format: handoff/REVIEW-CHECKLIST.txt). Nothing here is written anywhere; run it instead of
copying module states into handoff prompts by hand.

  NOT STARTED   no review record for any of the module's lessons
  IN REVIEW     some lessons have a record, some do not
  OPEN          every lesson has a record, but a CHECK line is OPEN or VERIFY LATER is not "none"
  FOR OWNER     nothing OPEN, but a record lists a required FOR OWNER step (Owner's run or read decides it)
  READY         nothing OPEN and no required FOR OWNER step: Owner can read the module in the app and say yes
  SIGNED OFF    every lesson is status reviewed or published (test_lessons.py then demands the "OWNER: yes" line)

Since November 20, 2026 a module can be signed off in any order. A release still ships modules in course order
(build.held_back), so a READY or SIGNED OFF module after an unsigned one shows "(ships after Module N)".
Exit code 0 always: this is a report, the rules are enforced by test_lessons.py (ReviewRecords). FOR OWNER lines are
sorted by their wording ("none", "DONE", "CLOSED", "optional"); the record itself is authoritative.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lessonlib as L  # noqa: E402

REVIEWS_DIR = os.path.join(L.AUTHORING, 'reviews', 'phase4')
CHECK = re.compile(r'^CHECK ([1-6]): (PASS|FIXED|OPEN)\s*(.*)$')
HEADER = re.compile(r'^(FOR OWNER|VERIFY LATER|FIXES|SOURCES|HOW|OWNER|DATE)\b[^:]*:')


def sections(text):
    """{'FOR OWNER': [lines], 'VERIFY LATER': [lines], ...}: the text after each header line, header text included."""
    out, cur = {}, None
    for ln in text.replace('\r\n', '\n').split('\n'):
        m = HEADER.match(ln)
        if m:
            cur = m.group(1)
            out.setdefault(cur, []).append(ln[len(m.group(0)):].strip())
        elif cur is not None and ln.strip():
            out[cur].append(ln.strip())
    return out


DONE = re.compile(r'^-?\s*(DONE|CLOSED)\b')


def items(lines):
    """The open items of a section: blank lines, "none ..." and "- DONE/CLOSED ..." bullets dropped."""
    return [x for x in lines if x and not re.match(r'^none\b', x, re.I) and not DONE.match(x)]


def is_none(lines):
    return not items(lines)


def record_state(text):
    """(open reasons, required FOR OWNER steps, optional FOR OWNER steps) of one record."""
    opens = ['CHECK %s OPEN %s' % (m.group(1), m.group(3)[:90]) for m in map(CHECK.match, text.splitlines()) if m and m.group(2) == 'OPEN']
    sec = sections(text)
    if not is_none(sec.get('VERIFY LATER', [])):
        opens.append('VERIFY LATER: ' + '; '.join(items(sec['VERIFY LATER']))[:90])
    fr = items(sec.get('FOR OWNER', []))
    req = [x for x in fr if 'optional' not in x.lower()]
    return opens, req, [x for x in fr if x not in req]


def modules():
    _cur, lessons = L.load_map()
    out = []
    for l in lessons:
        m = l['module']
        if not out or out[-1]['number'] != m['number']:
            out.append({'number': m['number'], 'title': m['title'], 'lessons': []})
        fm = L.read_lesson(os.path.join(L.LESSONS_DIR, L.source_rel(l)))[0]
        rec = os.path.join(REVIEWS_DIR, fm['id'] + '.txt')
        text = open(rec, encoding='utf-8').read() if os.path.isfile(rec) else None
        out[-1]['lessons'].append({'number': l['number'], 'id': fm['id'], 'status': fm['status'], 'record': text})
    return out


def module_state(m):
    ls = m['lessons']
    if all(x['status'] in ('reviewed', 'published') for x in ls):
        return 'SIGNED OFF', []
    have = [x for x in ls if x['record'] is not None]
    if not have:
        return 'NOT STARTED', []
    if len(have) < len(ls):
        return 'IN REVIEW', ['no record yet: ' + ', '.join(x['number'] for x in ls if x['record'] is None)]
    opens, req, opt = [], [], []
    for x in ls:
        o, r, p = record_state(x['record'])
        opens += ['%s %s' % (x['number'], s) for s in o]
        req += ['%s FOR OWNER %s' % (x['number'], s.lstrip('- ')[:90]) for s in r]
        opt += ['%s FOR OWNER (optional) %s' % (x['number'], s.lstrip('- ')[:80]) for s in p]
    if opens:
        return 'OPEN', opens + req + opt
    if req:
        return 'FOR OWNER', req + opt
    return 'READY', opt


def main():
    mods = modules()
    first_unsigned = None
    for m in mods:
        state, notes = module_state(m)
        line = 'Module %-3s %-11s %s' % (m['number'], state, m['title'])
        if state != 'SIGNED OFF' and first_unsigned is None:
            first_unsigned = m['number']
        elif state in ('READY', 'SIGNED OFF') and first_unsigned is not None:
            line += ' (ships after Module %s)' % first_unsigned
        print(line)
        for n in notes:
            print('      - ' + n)
    return 0


if __name__ == '__main__':
    sys.exit(main())

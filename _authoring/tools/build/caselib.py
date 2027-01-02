"""Unguided cases (audit R-23, January 2027): short made-up cases without steps, in the app under "Cases".

Files in _authoring/cases/:
  cases.json   {"cases": [{"id", "org", "module", "minutes": [low, high], "needs": [lesson ids], "tracks": {track id: lesson id}}]}
               module: where the case stands in the whole course. needs: every lesson a learner must have had.
               tracks: the lesson of that track after which the case comes.
  <id>.md      the page a learner sees. It names no lesson, no step and no number of findings.
  <id>.key     the answer key, sealed: encoded so that it does not stand in plain sight in this public repository, in a
               search or in the app's data. It is a lid, not a safe: this file opens it, and so does the app once the
               learner has handed in an answer. The plain text and its fact check are kept outside the repository.

Author commands:
  python caselib.py --seal ID key.json    check a plain key and write _authoring/cases/ID.key
  python caselib.py --open ID             print a key (spoils the case)
  python caselib.py                       check every case and show the longest stretch without a checked piece of work
"""
import base64
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FOLDER = os.path.normpath(os.path.join(HERE, '..', '..', 'cases'))
SECTIONS = ('found', 'affected', 'cleared', 'unknown', 'next')   # the written boxes, in the order of CASE_BOXES in App/app.js
VERDICTS = 4                                                     # CASE_VERDICTS in App/app.js
KEY_FIELDS = {'verdict', 'verdict_why', 'answers', 'hint', 'facts', 'also_right', 'levels'}
HEADS = ['The situation', 'The evidence', 'Notes from ', 'Your task']
MAX_EVIDENCE = 50
# Stated lesson hours between two checked pieces of work (kept Missions and cases) of a track. The aim of the audit is 25.
# These are the longest stretches of January 1, 2027, rounded up: no change may make one longer, and step 4 of R-23 brings them down.
STRETCH = {'soc': 27, 'sysadmin': 34, 'grc': 25}
EM_DASH = '\u2014'
NO_NAMES = re.compile(r'\b(?:Lesson|Module|Mission|Capstone|Checkpoint)s? [0-9A-C]')
SPOILERS = re.compile(r'\b(?:harmless|red herring|false positive|decoy|distractor|innocent)\b', re.I)
ADDRESS = re.compile(r'(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\d|\.\d)')


def _stream(case_id, n):
    x = 7
    for c in case_id.encode('ascii'):
        x = (x * 31 + c) % 65521
    out = bytearray()
    for _ in range(n):
        x = (x * 75 + 74) % 65537
        out.append(x & 255)
    return out


def seal(case_id, key):
    raw = json.dumps(key, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')
    return base64.b64encode(bytes(a ^ b for a, b in zip(raw, _stream(case_id, len(raw))))).decode('ascii')


def unseal(case_id, text):
    raw = base64.b64decode(''.join(text.split()), validate=True)
    return json.loads(bytes(a ^ b for a, b in zip(raw, _stream(case_id, len(raw)))).decode('utf-8'))


def address_ok(a):
    a = [int(x) for x in a]
    return max(a) > 255 or a[0] in (10, 127, 0) or a[:2] == [192, 168] or (a[0] == 172 and 16 <= a[1] <= 31) or a[:2] == [169, 254] or a[0] >= 224 \
        or a[:3] in ([192, 0, 2], [198, 51, 100], [203, 0, 113])


def evidence(text):
    """The lines inside the fenced blocks."""
    return [x for block in re.findall(r'^```[^\n]*\n(.*?)^```', text, re.M | re.S) for x in block.split('\n') if x.strip()]


def check_page(case_id, org, text):
    w, out = 'cases/%s.md' % case_id, []
    title = text.split('\n', 1)[0]
    if not title.startswith('# ') or not org or org not in title:
        out.append('%s: the first line must be "# " with the organization %r in the title' % (w, org))
    heads = re.findall(r'^## (.+?)\s*$', text, re.M)
    if len(heads) != len(HEADS) or any(not h.startswith(x) for h, x in zip(heads, HEADS)):
        out.append('%s: headings must be The situation, The evidence, Notes from ..., Your task (got %s)' % (w, heads))
    if EM_DASH in text:
        out.append('%s: contains an em dash' % w)
    for m in NO_NAMES.finditer(text):
        out.append('%s: a case page names no lesson ("%s")' % (w, m.group(0)))
    for m in SPOILERS.finditer(text):
        out.append('%s: the word "%s" gives something away' % (w, m.group(0)))
    bad = sorted({'.'.join(m.groups()) for m in ADDRESS.finditer(text) if not address_ok(m.groups())})
    if bad:
        out.append('%s: addresses outside the documentation and private ranges: %s' % (w, ', '.join(bad)))
    n = len(evidence(text))
    if not 10 <= n <= MAX_EVIDENCE:
        out.append('%s: %d lines of evidence, allowed are 10 to %d' % (w, n, MAX_EVIDENCE))
    return out


def check_key(case_id, key, page=''):
    """Problems with a key. Messages name the field and never its text, because a build prints them in public."""
    w, out = 'cases/%s.key' % case_id, []

    def text(v, where, low=1, high=10000):
        if not isinstance(v, str) or not low <= len(v.strip()) <= high:
            out.append('%s: %s must be text of %d to %d characters' % (w, where, low, high))
            return False
        if EM_DASH in v:
            out.append('%s: %s contains an em dash' % (w, where))
        return True
    if not isinstance(key, dict) or set(key) != KEY_FIELDS:
        return ['%s: the fields must be exactly %s' % (w, ', '.join(sorted(KEY_FIELDS)))]
    if type(key['verdict']) is not int or not 0 <= key['verdict'] < VERDICTS:
        out.append('%s: verdict must be 0 to %d' % (w, VERDICTS - 1))
    text(key['verdict_why'], 'verdict_why', 20, 600)
    text(key['hint'], 'hint', 20, 400)
    text(key['also_right'], 'also_right', 0, 1200)
    answers = key['answers']
    if not isinstance(answers, dict) or set(answers) != set(SECTIONS):
        return out + ['%s: answers must be exactly %s' % (w, ', '.join(SECTIONS))]
    for s in SECTIONS:
        a = answers[s]
        if not isinstance(a, dict) or set(a) != {'expected', 'explanation'}:
            return out + ['%s: %s needs expected and explanation' % (w, s)]
        text(a['expected'], s + '.expected', 20, 1800)
        text(a['explanation'], s + '.explanation', 20, 900)
    if not isinstance(key['levels'], list) or len(key['levels']) != 3:
        out.append('%s: three levels' % w)
    else:
        for i, x in enumerate(key['levels']):
            text(x, 'level %d' % (i + 1), 20, 500)
    model = ' '.join(answers[s]['expected'] for s in SECTIONS).lower()
    if not isinstance(key['facts'], list) or not 4 <= len(key['facts']) <= 8:
        return out + ['%s: 4 to 8 facts' % w]
    for i, f in enumerate(key['facts']):
        at = 'fact %d' % (i + 1)
        if not isinstance(f, dict) or set(f) != {'say', 'find'} or not isinstance(f['find'], list) or not f['find']:
            out.append('%s: %s needs say and a list find' % (w, at))
            continue
        text(f['say'], at, 10, 300)
        for x in f['find']:
            try:
                r = re.compile(x)
            except (re.error, TypeError):
                out.append('%s: %s has a pattern that does not compile' % (w, at))
                continue
            if re.search(r'[A-Z]', re.sub(r'\\[A-Z]', '', x)):
                out.append('%s: %s has a capital letter, but the learner\'s text is searched in lower case' % (w, at))
            if re.search(r'\(\?<|\(\?P|\(\?[aiLmsux]', x):
                out.append('%s: %s uses a pattern form that the app does not read' % (w, at))
            if r.search(''):
                out.append('%s: %s has a pattern that matches an empty answer' % (w, at))
            if not r.search(model):
                out.append('%s: %s is not in the key\'s own answer' % (w, at))
    return out


def load(folder=None):
    """(cases, problems). A case: its entry of cases.json with 'text' (page) and 'sealed' (key as stored)."""
    folder = folder or FOLDER
    try:
        with open(os.path.join(folder, 'cases.json'), encoding='utf-8') as f:
            data = json.load(f)
        cases = data['cases']
    except (OSError, ValueError, KeyError, TypeError) as e:
        return [], ['cases/cases.json: %s' % e]
    out, problems = [], []
    for c in cases:
        i = c.get('id', '')
        if not re.fullmatch(r'[a-z][a-z0-9-]{1,30}', i) or set(c) != {'id', 'org', 'module', 'minutes', 'needs', 'tracks'}:
            problems.append('cases.json: entry %r needs exactly id, org, module, minutes, needs and tracks' % i)
            continue
        try:
            with open(os.path.join(folder, i + '.md'), encoding='utf-8') as f:
                text = f.read().replace('\r\n', '\n')
            with open(os.path.join(folder, i + '.key'), encoding='ascii') as f:
                sealed = ''.join(f.read().split())
            key = unseal(i, sealed)
        except (OSError, ValueError) as e:
            problems.append('cases/%s: %s' % (i, type(e).__name__))
            continue
        problems += check_page(i, c['org'], text) + check_key(i, key)
        out.append(dict(c, text=text, sealed=sealed))
    names = {c['id'] + x for c in out for x in ('.md', '.key')} | {'cases.json', 'README.md'}
    extra = sorted(set(os.listdir(folder)) - names)
    if extra and not problems:
        problems.append('cases/: files that belong to no case (a plain key must never lie here): %s' % ', '.join(extra))
    if len({c['id'] for c in out}) != len(out):
        problems.append('cases.json: an id stands twice')
    return out, problems


def stretches(track, modules, fm, cases):
    """[(hours at the end, hours since the last checked work, what ends it)] for one track of tracks.json."""
    of = {l['slug']: m['number'] for m in modules for l in m['lessons']}
    kept = {x['module'] for x in track['missions'] if x['keep']}
    last = {of[s]: s for s in track['lessons']}
    after = {c['tracks'][track['id']]: c['id'] for c in cases if track['id'] in c['tracks']}
    out, total, since = [], 0, 0
    for s in track['lessons']:
        total += int(fm[s].get('minutes') or 0)
        ends = (['Mission ' + of[s]] if last[of[s]] == s and of[s] in kept else []) + (['case ' + after[s]] if s in after else [])
        if ends:
            out.append((total / 60, (total - since) / 60, ' and '.join(ends)))
            since = total
    out.append((total / 60, (total - since) / 60, 'end'))
    return out


def check_places(cases, tracks, modules, fm, needs_of, bodies):
    """Problems with where the cases stand. needs_of(slug): the lessons a lesson needs."""
    problems, order = [], [l['slug'] for m in modules for l in m['lessons']]
    of = {l['slug']: m['number'] for m in modules for l in m['lessons']}
    by_id = {t['id']: t for t in tracks}
    for c in cases:
        w = 'cases.json %s' % c['id']
        unknown = [s for s in c['needs'] if s not in of]
        if not c['needs'] or unknown:
            problems.append('%s: needs must name lessons (unknown: %s)' % (w, ', '.join(unknown) or 'none'))
            continue
        t = c['minutes']
        if not (isinstance(t, list) and len(t) == 2 and all(type(x) is int for x in t) and 20 <= t[0] <= t[1] <= 180):
            problems.append('%s: minutes must be [low, high]' % w)
        if c['module'] not in of.values() or max(order.index(s) for s in c['needs']) > max(i for i, s in enumerate(order) if of[s] == c['module']):
            problems.append('%s: stands after Module %s, but needs a later lesson' % (w, c['module']))
        for tid, at in c['tracks'].items():
            ls = by_id.get(tid, {}).get('lessons') or []
            if at not in ls:
                problems.append('%s: track %s has no lesson %s' % (w, tid, at))
                continue
            if of[at] != c['module']:
                problems.append('%s: track %s puts it in Module %s, the whole course in Module %s' % (w, tid, of[at], c['module']))
            late = [s for s in c['needs'] if s not in ls[:ls.index(at) + 1]]
            if late:
                problems.append('%s: track %s has not taught %s at that place' % (w, tid, ', '.join(late)))
        seen = [s for s, b in bodies.items() if c['org'] in b]
        if seen:
            problems.append('%s: the organization already plays in %s, so the case is not new' % (w, ', '.join(seen[:3])))
    for t in tracks:
        at = [c['tracks'][t['id']] for c in cases if t['id'] in c['tracks']]
        if len(at) != len(set(at)):
            problems.append('cases.json: two cases at one place of track %s' % t['id'])
        if problems:
            continue
        longest = max(stretches(t, modules, fm, cases), key=lambda x: x[1])
        if longest[1] > STRETCH.get(t['id'], 25):
            problems.append('track %s: %.1f hours of lessons without a checked piece of work before %s, the limit is %s (caselib.STRETCH)' % (
                t['id'], longest[1], longest[2], STRETCH.get(t['id'], 25)))
    return problems


def main(args):
    if args[:1] == ['--open'] and len(args) == 2:
        with open(os.path.join(FOLDER, args[1] + '.key'), encoding='ascii') as f:
            print(json.dumps(unseal(args[1], f.read()), ensure_ascii=False, indent=1))
        return 0
    if args[:1] == ['--seal'] and len(args) == 3:
        with open(args[2], encoding='utf-8') as f:
            key = json.load(f)
        p = check_key(args[1], key)
        if p:
            print('\n'.join(p))
            return 1
        text = seal(args[1], key)
        with open(os.path.join(FOLDER, args[1] + '.key'), 'w', encoding='ascii', newline='\n') as f:
            f.write('\n'.join(text[i:i + 120] for i in range(0, len(text), 120)) + '\n')
        print('sealed cases/%s.key' % args[1])
        return 0
    if args:
        print(__doc__)
        return 2
    sys.path.insert(0, HERE)
    import build
    b = build.Build()
    for c in b.cases:
        print('%-10s after Module %-2s %s minutes  %s' % (c['id'], c['module'], '%d to %d' % tuple(c['minutes']), c['tracks']))
    for t in b.tracks:
        print(t['id'])
        for total, since, what in stretches(t, b.cur['modules'], {s: v[0] for s, v in b.sources.items()}, b.cases):
            print('   %6.1f h  +%4.1f  %s' % (total, since, what))
    print('\n'.join(b.problems))
    return 1 if b.problems else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

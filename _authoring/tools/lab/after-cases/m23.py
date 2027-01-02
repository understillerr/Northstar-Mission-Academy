"""Cases for "After you close it" in Mission 23 (test_own_work.py). prepare() reads the package and live.json the way the page
tells the learner to, and never asks the checker for its answers."""
import json
import os
import shutil
import subprocess
import sys

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(LAB, 'setup-mission-23.py')
SEEDS = [5, 8, 1, 13, 17]
ORDER = ('secret-in-state', 'public-snapshot', 'public-storage', 'public-database-port', 'open-admin-port',
         'inherited-owner', 'wildcard-policy', 'notaction-allow')
DESIGN = ('baseline', 'decisions', 'network', 'iam', 'rbac', 'storage', 'logging', 'iac')


def read(path):
    with open(path, encoding='utf-8') as f:
        return json.load(f)


def answer(used, shown, exposed, replace, *asks):
    return {'used': {'answer': used, 'shown_by': [shown]}, 'exposed': exposed, 'replace': replace,
            'not_known': [{'question': q, 'ask': a} for q, a in asks]}


def solve(state, findings):
    live = read(os.path.join(state, 'live.json'))
    until = {(d['file'], d['path']): d['expires'] for d in read(os.path.join(state, 'decisions.json'))['decisions']}
    out = {}
    for f in sorted((f for f in findings if f['class'] in ORDER), key=lambda f: ORDER.index(f['class']))[:4]:
        cls, path = f['class'], f['path']
        if cls == 'public-snapshot':
            out[cls] = answer('not-known', 'event-history', ['research-data'],
                              ['save-logs', 'stop-exposure', 'fix-design', 'search-logs', 'tell-owner'],
                              ('Did another account copy or restore the snapshot?', 'provider'))
            continue
        rows = [r for r in live['exists'] if r['file'] == f['file'] and (path + '.').replace('[', '.').startswith(r['path'] + '.')]
        if not rows:
            out[cls] = answer('no', 'exists', [], ['fix-design'], ('Which access does this job really need?', 'jdoe'))
            continue
        name = {'s': 'state-access-log', 'b': 'exports-access-log'}.get(path[0]) if cls != 'open-admin-port' else 'jump-signin-log'
        log = [l for l in live['logs'] if l['name'] == name][0]
        end = until.get((f['file'], path), '')
        ours = {'state-access-log': ('jdoe', 'iac-runner')}.get(name, ('jdoe',))
        used = 'no'
        if log['from'] > max(end, rows[0]['since']) and log['older_lines'] != 'none':
            used = 'not-known'
        for e in live['entries']:
            if e['log'] == name and e['result'] == 'ok' and e['who'] not in ours and e['day'] > end:
                used = 'yes'
        asks = [('What do the older lines of this log show?', 'log-archive')] if used == 'not-known' else []
        if cls == 'secret-in-state':
            out[cls] = answer(used, name, ['db-password'],
                              ['save-logs', 'change-password', 'end-sessions', 'clean-state', 'search-logs', 'tell-owner'],
                              ('Did anybody sign in to the database with the password?', 'db-signin-log'), *asks)
        elif cls == 'public-storage':
            out[cls] = answer(used, name, ['export-files'],
                              ['save-logs', 'stop-exposure', 'fix-design', 'tell-owner', 'search-logs'],
                              ('Whose data stands in the export files?', 'dana'), *asks)
        else:
            out[cls] = answer(used, name, ['jump-login'],
                              ['save-logs', 'disable-account', 'end-sessions', 'stop-exposure', 'fix-design', 'search-logs'],
                              ('Who at the vendor still has the sign-in?', 'outside-firm'), *asks)
    return out


def prepare(work, seed, script=SCRIPT):
    state, sub = os.path.join(work, 'state%s' % seed), os.path.join(work, 'submission%s' % seed)
    subprocess.run([sys.executable, script, 'make', '--seed', str(seed), '--out', state], check=True, stdout=subprocess.DEVNULL)
    os.makedirs(sub)
    shutil.copy(os.path.join(LAB, 'mission23-reference', 'probe.py'), sub)
    files = {n + '.json': read(os.path.join(state, n + '.json')) for n in DESIGN}
    public = os.path.join(work, 'public%s.json' % seed)
    with open(public, 'w', encoding='utf-8') as f:
        json.dump({'review_date': files['decisions.json']['review_date'], 'files': files}, f)
    out = subprocess.run([sys.executable, '-I', os.path.join(sub, 'probe.py'), public], check=True, capture_output=True, text=True).stdout
    after = os.path.join(sub, 'after.json')
    with open(after, 'w', encoding='utf-8') as f:
        json.dump(solve(state, json.loads(out)['findings']), f)
    return [sys.executable, script, 'check', state, sub], work, after


def each(change):
    """The change goes to every case of the hand-in."""
    def run(a):
        for cls in a:
            change(cls, a[cls])
    return run


def planned(c):
    return c['replace'] == ['fix-design']


def without(code):
    return each(lambda cls, c: code in c['replace'] and c['replace'].remove(code))


def swap(cls, c):
    if 'search-logs' in c['replace']:
        c['replace'] = [x for x in c['replace'] if x != 'search-logs']
        c['replace'].insert(1, 'search-logs')


def sessions_first(cls, c):
    if 'end-sessions' in c['replace']:
        c['replace'].remove('end-sessions')
        c['replace'].insert(1, 'end-sessions')


WRONG = {
    'the search comes before the hole is closed': each(swap),
    'sessions end before the password changes': each(sessions_first),
    'a log with a gap read as no': each(lambda cls, c: c['used'].update(answer='no') if c['used']['answer'] == 'not-known' else None),
    'a use that the log shows left out': each(lambda cls, c: c['used'].update(answer='no') if c['used']['answer'] == 'yes' else None),
    'a planned item called used': each(lambda cls, c: c['used'].update(answer='yes') if planned(c) else None),
    'an exposure invented for a planned item': each(lambda cls, c: c['exposed'].append('cloud-account') if planned(c) else None),
    'the password forgotten': without('change-password'),
    'the opening left open': without('stop-exposure'),
    'the data owner not told': without('tell-owner'),
    'the snapshot deleted': each(lambda cls, c: c['replace'].append('delete-snapshot') if cls == 'public-snapshot' else None),
    'the scanner asked about the past': each(lambda cls, c: c['not_known'].append({'question': 'Who read it in the past?', 'ask': 'scanner'})),
    'a case too many': lambda a: a.update({'logging-gap': next(iter(a.values()))}),
}

"""Cases for "After you close it" in Mission 24 (test_own_work.py). prepare() reads the package and live.json the way the page
tells the learner to, and never asks the checker for its answers."""
import json
import os
import shutil
import subprocess
import sys

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(LAB, 'setup-mission-24.py')
SEEDS = [264, 3, 12, 16, 19, 36]
ORDER = ('secret-in-layer', 'plaintext-secret', 'group-binding', 'broad-rbac-rule', 'token-automount', 'open-ingress',
         'host-access', 'runs-as-root', 'writable-rootfs')


def read(path):
    with open(path, encoding='utf-8') as f:
        return json.load(f)


def answer(used, shown, exposed, replace, *asks):
    return {'used': {'answer': used, 'shown_by': [shown]}, 'exposed': exposed, 'replace': replace,
            'not_known': [{'question': q, 'ask': a} for q, a in asks]}


def solve(state, findings):
    live = read(os.path.join(state, 'live.json'))
    until = {(e['file'], e['path']): e['expires'] for e in read(os.path.join(state, 'exceptions.json'))['exceptions']}
    out = {}
    for f in sorted((f for f in findings if f['class'] in ORDER), key=lambda f: ORDER.index(f['class']))[:4]:
        cls, path = f['class'], f['path']
        rows = [r for r in live['exists'] if r['file'] == f['file'] and (path + '.').replace('[', '.').startswith(r['path'] + '.')]
        if not rows:
            out[cls] = answer('no', 'exists', [], ['fix-files'], ('Does the export need this at all?', 'jdoe'))
            continue
        name = {'image': 'registry-pull-log', 'secrets.yaml': 'repo-read-log', 'rbac.yaml': 'audit-log'}[f['file']]
        log = [l for l in live['logs'] if l['name'] == name][0]
        end = until.get((f['file'], path), '')
        used = 'not-known' if log['from'] > max(end, rows[0]['since']) else 'no'
        for e in live['entries']:
            if e['log'] != name or e['result'] != 'ok' or e['day'] <= end:
                continue
            if name == 'registry-pull-log' and e['who'] not in ('jdoe', 'build-runner') and e['item'].endswith(':1.4.0'):
                used = 'yes'
            if name == 'repo-read-log' and e['who'] not in ('jdoe', 'jlee', 'review-runner'):
                used = 'yes'
            if name == 'audit-log' and e['allowed_by'] == path.split('.')[1]:
                used = 'yes'
        asks = [('What do the older lines of this log show?', 'log-archive')] if used == 'not-known' else []
        if cls == 'group-binding':
            pods = ['replace-pods'] if used == 'yes' else []
            out[cls] = answer(used, name, ['pod-list'], ['save-logs', 'remove-binding'] + pods + ['fix-files', 'search-logs'],
                              ('Who still needed the binding, and for what?', 'jdoe'), *asks)
        else:
            what, clean = (('image-secret', 'rebuild-image') if f['file'] == 'image' else ('manifest-secret', 'clean-manifest'))
            out[cls] = answer(used, name, [what], ['save-logs', 'new-secret', 'end-sessions', clean, 'search-logs'],
                              ('Did anybody sign in with the value?', 'target-log'), *asks)
    return out


def prepare(work, seed, script=SCRIPT):
    import yaml
    state, sub = os.path.join(work, 'state%s' % seed), os.path.join(work, 'submission%s' % seed)
    subprocess.run([sys.executable, script, 'make', '--seed', str(seed), '--out', state], check=True, stdout=subprocess.DEVNULL)
    os.makedirs(sub)
    shutil.copy(os.path.join(LAB, 'mission24-reference', 'review.py'), sub)
    files = {n: read(os.path.join(state, n)) for n in ('baseline.json', 'exceptions.json')}
    for n in ('workloads.yaml', 'rbac.yaml', 'network.yaml', 'secrets.yaml'):
        with open(os.path.join(state, n), encoding='utf-8') as f:
            files[n] = yaml.safe_load(f)
    public = os.path.join(work, 'public%s.json' % seed)
    with open(public, 'w', encoding='utf-8') as f:
        json.dump({'review_date': files['exceptions.json']['review_date'], 'image_dir': os.path.join(state, 'image'), 'files': files}, f)
    out = subprocess.run([sys.executable, '-I', os.path.join(sub, 'review.py'), public], check=True, capture_output=True, text=True).stdout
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
    return c['replace'] == ['fix-files']


def without(code):
    return each(lambda cls, c: code in c['replace'] and c['replace'].remove(code))


def to_second(code):
    def change(cls, c):
        if code in c['replace']:
            c['replace'].remove(code)
            c['replace'].insert(1, code)
    return each(change)


WRONG = {
    'sessions end before the secret is replaced': to_second('end-sessions'),
    'Pods replaced while the binding stands': to_second('replace-pods'),
    'the search comes before the hole is closed': to_second('search-logs'),
    'a log with a gap read as no': each(lambda cls, c: c['used'].update(answer='no') if c['used']['answer'] == 'not-known' else None),
    'a use that the log shows left out': each(lambda cls, c: c['used'].update(answer='no') if c['used']['answer'] == 'yes' else None),
    'a planned item called used': each(lambda cls, c: c['used'].update(answer='yes') if planned(c) else None),
    'an exposure invented': each(lambda cls, c: c['exposed'].append('all-secrets')),
    'the secret kept': without('new-secret'),
    'the binding kept': without('remove-binding'),
    'the image left as it is': without('rebuild-image'),
    'another layer on top': each(lambda cls, c: c['replace'].append('add-whiteout') if cls == 'secret-in-layer' else None),
    'the log of the target not named': each(lambda cls, c: c.update(not_known=[x for x in c['not_known'] if x['ask'] != 'target-log']
                                                                   or [{'question': 'Why does the value stand there?', 'ask': 'jdoe'}])),
    'a case too many': lambda a: a.update({'seccomp-unconfined': next(iter(a.values()))}),
}

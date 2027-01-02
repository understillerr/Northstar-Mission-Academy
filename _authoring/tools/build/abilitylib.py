"""MF-269: what a finisher must be able to do, and the one task that proves it.

_authoring/build/abilities.json holds the abilities (edited by hand). Each lesson names one or two of them in
tools/curriculum/curriculum_map.py (ABILITY_OF), which restructure.py copies into curriculum_v3.json.
check_v3.py and build.py both run check(); build.py writes page() to Lessons/00_Abilities.md.
Standard library only; nothing here writes.
"""
import ast
import json
import os
import re

import lessonlib as L

PATH = os.path.join(L.AUTHORING, 'build', 'abilities.json')
PAGE_REL = L.OUTPUT_ROOT + '/00_Abilities.md'
CAPSTONES = 'Capstones'
MIN_ABILITIES, MAX_ABILITIES = 10, 13
KINDS = ('mission', 'capstone', 'none')
FIELDS = {'id', 'name', 'can', 'tracks', 'proof', 'practiced_in'}
PROOF_FIELDS = {'mission': {'kind', 'id', 'tasks', 'without_steps', 'limits'},
                'capstone': {'kind', 'id', 'tasks', 'without_steps', 'limits'}, 'none': {'kind', 'id', 'why'}}
PACKAGE = 'Portfolio package '     # how the title of a page starts that collects finished work (MF-8): it proves nothing new
CAN = re.compile(r'You can [a-z]+ \S.*[^\s.]\.')
TASKS_SECTION = re.compile(r'^## Your tasks[ \t]*\n(.*?)(?=^## |\Z)', re.M | re.S)
TASK = re.compile(r'^ ?(\d+)\. ', re.M)


def unique_keys(pairs):
    """json object_pairs_hook: json.load keeps the last of two equal keys without a word, so refuse them."""
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError('abilities.json has the key "%s" twice in one object' % k)
        out[k] = v
    return out


def load():
    with open(PATH, encoding='utf-8') as f:
        return json.load(f, object_pairs_hook=unique_keys)


def listed_twice(source, names=('ABILITY_OF', 'ABILITY_LOOSE')):
    """Errors for lessons written twice in curriculum_map.py (source: its text). Python keeps the last of two equal dict
    keys without a word, so this reads the source, not the loaded dict."""
    errors, found = [], set()
    for node in ast.parse(source).body:
        for t in node.targets if isinstance(node, ast.Assign) else []:
            if isinstance(t, ast.Name) and t.id in names:
                found.add(t.id)
                items = node.value.keys if isinstance(node.value, ast.Dict) else getattr(node.value, 'elts', [])
                slugs = [getattr(k, 'value', None) for k in items]
                errors += ['lesson %s is listed twice in %s (curriculum_map.py)' % (x, t.id) for x in repeated(slugs)]
    return errors + ['curriculum_map.py has no %s' % n for n in names if n not in found]


def repeated(items):
    return list(dict.fromkeys(x for i, x in enumerate(items) if x in items[:i]))


def filled(x):
    return isinstance(x, str) and bool(x.strip())


def shape(a):
    """What is wrong with the types and the blank fields of one ability (a list of texts). check() reads the values only
    when this is empty, so a wrong type is an error with the ability's name and never a crash."""
    wrong = ['%s must be text and not blank' % k for k in ('id', 'name', 'can') if not filled(a[k])]
    for k in ('tracks', 'practiced_in'):
        if not isinstance(a[k], list) or not all(filled(x) for x in a[k]):
            wrong.append('%s must be a list of texts' % k)
        elif repeated(a[k]):
            wrong.append('%s names %s twice' % (k, ', '.join(repeated(a[k]))))
    p = a['proof']
    if not isinstance(p.get('kind'), str) or p['kind'] not in KINDS or set(p) != PROOF_FIELDS[p['kind']]:
        return wrong + ['proof needs a kind (%s) and the fields of that kind' % ', '.join(KINDS)]
    if p['kind'] == 'none':
        return wrong + ([] if p['id'] is None and filled(p['why']) else ['a proof of kind none has id null and says why'])
    if not filled(p['id']):
        wrong.append('the id of the proof must be text and not blank')
    if not filled(p['without_steps']) or not filled(p['limits']):
        wrong.append('the proof must say what has no printed steps and what it does not show')
    if not isinstance(p['tasks'], list) or not all(type(n) is int for n in p['tasks']):
        wrong.append('tasks must be a list of whole numbers, without quotes')
    elif repeated(p['tasks']):
        wrong.append('tasks names %s twice' % tasks_text(repeated(p['tasks'])))
    elif p['kind'] == 'capstone' and p['tasks']:
        wrong.append('a capstone has no task numbers: tasks must be empty')
    return wrong


def read_missions(modules):
    """Module number -> text of its mission.md, for the Missions that exist."""
    out = {}
    for m in modules:
        path = os.path.join(L.LESSONS_DIR, L.mission_source_rel(m))
        if os.path.isfile(path):
            with open(path, encoding='utf-8') as f:
                out[m['number']] = f.read().replace('\r\n', '\n')
    return out


def capstone_pages(root=None):
    """Capstone number -> (path from the course root, page title). 00 is the playbook, not a capstone."""
    out, folder = {}, os.path.join(root or L.COURSE, CAPSTONES)
    for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
        m = re.fullmatch(r'(\d\d)_\w+\.md', name)
        if m and int(m.group(1)):
            with open(os.path.join(folder, name), encoding='utf-8') as f:
                out[str(int(m.group(1)))] = (CAPSTONES + '/' + name, f.readline().strip().lstrip('# '))
    return out


def task_numbers(mission):
    m = TASKS_SECTION.search(mission)
    return {int(n) for n in TASK.findall(m.group(1))} if m else set()


def check(data, modules, missions, capstones, tracks=None):
    """(errors, warnings). modules: the map's modules; missions: number -> mission.md text; capstones: capstone_pages();
    tracks: the track ids of tracks.json, or None to skip that check."""
    errors, warnings = [], []
    rows = data.get('abilities') if isinstance(data, dict) else None
    if not isinstance(rows, list) or not MIN_ABILITIES <= len(rows) <= MAX_ABILITIES:
        return ['abilities.json must list %d to %d abilities' % (MIN_ABILITIES, MAX_ABILITIES)], []
    ids, names = [], []
    for i, a in enumerate(rows, 1):
        if not isinstance(a, dict) or set(a) != FIELDS or not isinstance(a['proof'], dict):
            errors.append('abilities.json entry %d needs exactly the fields %s' % (i, ', '.join(sorted(FIELDS))))
            continue
        who = 'ability %s' % (a['id'] if filled(a['id']) else '(entry %d)' % i)
        if filled(a['id']):
            if not re.fullmatch(r'[a-z]+(-[a-z]+)*', a['id']) or a['id'] in ids:
                errors.append('%s: id malformed or used twice' % who)
            ids.append(a['id'])
        wrong = shape(a)
        errors += ['%s: %s' % (who, w) for w in wrong]
        if wrong:
            continue
        if a['name'].strip().lower() in names:
            errors.append('%s: the name "%s" is used twice' % (who, a['name']))
        names.append(a['name'].strip().lower())
        if not CAN.fullmatch(a['can']):
            errors.append('%s: "can" needs a sentence that starts "You can", says what, and ends with a full stop' % who)
        if not a['tracks'] or (tracks is not None and set(a['tracks']) - set(tracks)):
            errors.append('%s: tracks must name one or more tracks of tracks.json, not %s' % (who, a['tracks']))
        for n in a['practiced_in']:
            if n not in missions:
                errors.append('%s: practiced in Mission %s, which does not exist' % (who, n))
        p = a['proof']
        if p['kind'] == 'none':
            warnings.append('%s (%s) has no proof yet' % (who, a['name']))
        elif p['kind'] == 'capstone':
            if p['id'] not in capstones:
                errors.append('%s: its proof, Capstone %s, does not exist' % (who, p['id']))
            elif capstones[p['id']][1].startswith(PACKAGE):
                errors.append('%s: its proof, page %s in Capstones, is a portfolio package: it collects finished work and asks for little or no new work' % (who, p['id']))
        else:
            if p['id'] not in missions:
                errors.append('%s: its proof, Mission %s, does not exist' % (who, p['id']))
            else:
                gone = sorted(set(p['tasks']) - task_numbers(missions[p['id']]))
                if gone or not p['tasks']:
                    errors.append('%s: its proof names %s of Mission %s, which the Mission page does not have'
                                  % (who, tasks_text(gone) or 'no task', p['id']))
            if p['id'] in a['practiced_in']:
                errors.append('%s: Mission %s is both its proof and more practice' % (who, p['id']))
    served = set()
    for m in modules:
        for l in m['lessons']:
            named = l.get('abilities') or []
            if not 1 <= len(named) <= 2 or len(set(named)) != len(named):
                errors.append('lesson %s must name one ability, or two different ones (ABILITY_OF in curriculum_map.py)' % l['slug'])
            for x in named:
                if x not in ids:
                    errors.append('lesson %s names the ability %s, which abilities.json does not have' % (l['slug'], x))
            if named and not l.get('ability_loose'):
                served.add(named[0])
    for x in ids:
        if x not in served:
            errors.append('ability %s: no lesson has it as its main ability' % x)
    return errors, warnings


def tasks_text(numbers):
    """[3, 4, 5, 8] -> 'tasks 3 to 5 and 8'; [5] -> 'task 5'; [] -> ''."""
    runs = []
    for n in sorted(numbers):
        if runs and n == runs[-1][1] + 1:
            runs[-1][1] = n
        else:
            runs.append([n, n])
    parts = [str(a) if a == b else '%d and %d' % (a, b) if b == a + 1 and len(runs) == 1 else
             '%d, %d' % (a, b) if b == a + 1 else '%d to %d' % (a, b) for a, b in runs]
    if not parts:
        return ''
    text = parts[0] if len(parts) == 1 else ', '.join(parts[:-1]) + ' and ' + parts[-1]
    return ('task ' if len(numbers) == 1 else 'tasks ') + text


def not_kept(a, tracks):
    """The tracks that need ability a but leave out the Mission that proves it ('SOC analyst track or the GRC analyst
    track'), or ''. Read from the keep flags of tracks.json at build time; a Mission a track does not list is not kept."""
    if a['proof']['kind'] != 'mission':
        return ''
    out = [t['title'] + ' track' for t in tracks if t['id'] in a['tracks']
           and not any(m.get('module') == a['proof']['id'] and m.get('keep') for m in t.get('missions') or [])]
    return ' or the '.join(out)


def page(data, modules, missions, capstones, tracks, lesson_path, not_yet):
    """Lessons/00_Abilities.md as text. lesson_path(lesson with its module) -> the lesson's .md path from the course root,
    or None when this copy does not have it; not_yet(slug) -> 'not yet written' or 'not yet released'. missions and
    capstones hold only what this copy has, so a partial release never links to a page it lacks."""
    by_number = {m['number']: m for m in modules}
    track_titles = {t['id']: t['title'] for t in tracks}

    def from_page(rel):
        return os.path.relpath(rel, L.OUTPUT_ROOT).replace(os.sep, '/')

    def mission(n):
        label = 'Mission ' + n
        return '[%s](%s)' % (label, from_page(L.mission_output_rel(by_number[n]))) if n in missions else label + ' (not in this copy)'

    def proof(p):
        if p['kind'] == 'none':
            return 'none yet'
        if p['kind'] == 'mission':
            return '%s, %s' % (mission(p['id']), tasks_text(p['tasks']))
        label = 'Capstone ' + p['id']
        return '[%s](%s)' % (label, from_page(capstones[p['id']][0])) if p['id'] in capstones else label + ' (not in this copy)'

    def lessons(pick):
        rows = []
        for m in modules:
            out = []
            for l in m['lessons']:
                if pick(l):
                    rel = lesson_path(dict(l, module=m))
                    out.append('[%s](%s)' % (l['number'], from_page(rel)) if rel else '%s (%s)' % (l['number'], not_yet(l['slug'])))
            if out:
                rows.append('- %s, %s: %s' % (m['label'], m['title'], ', '.join(out)))
        return rows

    abilities = data['abilities']
    open_ones = [a for a in abilities if a['proof']['kind'] == 'none']
    n = len(abilities)
    lines = ['# What you can do at the end', '',
             'These are the %d abilities the course aims at. They come from the first jobs of its three role tracks: %s.'
             % (n, ', '.join(track_titles[t['id']] for t in tracks)), '',
             'Each ability names the one Mission or capstone that proves it, or says "none yet". Work counts as proof only if its page leaves '
             'the steps that matter to you. A page that prints every command is practice, not proof.', '',
             '%s Nobody but you checks most of this work, and some jobs ask for experience that no course can give. '
             'So this page promises no job. It tells you what you can honestly say you have done.'
             % ('%d of the %d have no proof yet, and the page says why.' % (len(open_ones), n) if len(open_ones) > 1 else
                'One of the %d has no proof yet, and the page says why.' % n if open_ones else 'All %d have a proof.' % n), '',
             'Some tracks leave out a Mission that proves an ability. Each ability says so, and then the Mission is extra work for you.', '',
             '## At a glance', '', '| Ability | Proof |', '|---|---|']
    lines += ['| %s | %s |' % (a['name'], proof(a['proof'])) for a in abilities]
    lines += ['', 'Portfolio packages are not named as proof, because each one collects finished lessons and Missions and asks for little or no new work.', '']
    for a in abilities:
        p = a['proof']
        lines += ['## ' + a['name'], '', a['can'], '', '**Needed for:** ' + ', '.join(track_titles[t] for t in a['tracks']), '']
        if p['kind'] == 'none':
            lines += ['**Proof:** none yet. ' + p['why'], '']
        else:
            lines += ['**Proof:** %s. %s' % (proof(p), p['without_steps']), '', '**What it does not show:** ' + p['limits'], '']
            extra = not_kept(a, tracks)
            if extra:
                lines += ['**Not in the %s:** do this Mission as an extra, with the lessons it asks for.' % extra, '']
        lines += ['**More practice:** ' + (', '.join(mission(x) for x in a['practiced_in']) if a['practiced_in']
                                                    else 'only in the lessons. No other Mission covers it') + '.', '',
                  '**Lessons that build it:**', '']
        lines += lessons(lambda l: l['abilities'][0] == a['id'] and not l.get('ability_loose')) + ['']
        also = lessons(lambda l: a['id'] in l['abilities'][1:])
        if also:
            lines += ['**Lessons that also help:**', ''] + also + ['']
    loose = lessons(lambda l: l.get('ability_loose'))
    if loose:
        lines += ['## Lessons about your own path', '',
                  'These lessons are about your study, your portfolio and your job search. They build none of the abilities above directly.', '']
        lines += loose + ['']
    lines += ['[Back to the course map](00_Course_map.md)', '']
    return '\n'.join(lines)

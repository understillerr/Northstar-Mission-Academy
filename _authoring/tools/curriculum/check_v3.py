"""Validate curriculum_v3.json against the current course inventory."""
import collections
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
inv = json.load(open(os.path.join(HERE, 'inventory.json')))
existing = {'%s:%s' % (x['code'], c) for x in inv for c in x['concepts']}
cur = json.load(open(os.path.join(HERE, 'curriculum_v3.json'), encoding='utf-8'))

lessons = [(m, l) for m in cur['modules'] for l in m['lessons']]
order = {l['slug']: i for i, (_m, l) in enumerate(lessons)}
problems = []

slugs = [l['slug'] for _m, l in lessons]
if len(slugs) != len(set(slugs)):
    problems.append('duplicate lesson slugs')
if any(not re.fullmatch(r'[a-z0-9]+(-[a-z0-9]+)*', s) for s in slugs):
    problems.append('malformed slug')
cards = collections.Counter(c for _m, l in lessons for c in l['cards'])
if set(cards) - existing:
    problems.append('unknown cards: %s' % sorted(set(cards) - existing))
if [c for c, n in cards.items() if n > 1]:
    problems.append('cards placed twice: %s' % [c for c, n in cards.items() if n > 1])
if existing - set(cards):
    problems.append('cards dropped: %s' % sorted(existing - set(cards)))
for _m, l in lessons:
    for u in l['uses']:
        if u not in order or order[u] >= order[l['slug']]:
            problems.append('%s uses %s, which is missing or later' % (l['slug'], u))
for card, s in cur['splits'].items():
    if s['stays_in'] not in order or card not in cards:
        problems.append('bad split ' + card)
for m in cur['modules']:
    for i, l in enumerate(m['lessons'], 1):
        if l['number'] != '%s.%d' % (m['number'], i):
            problems.append('numbering ' + l['slug'])
    if not m['mission']['assignment']:
        problems.append('module %s has no mission' % m['number'])
sizes = [len(m['lessons']) for m in cur['modules']]
print('modules %d | lessons %d | sizes %d to %d | existing cards placed %d of %d | new concepts %d'
      % (len(cur['modules']), len(lessons), min(sizes), max(sizes), len(cards), len(existing),
         sum(len(l['new']) for _m, l in lessons)))
print('\n'.join(problems) if problems else 'MAP VALID')
sys.exit(1 if problems else 0)

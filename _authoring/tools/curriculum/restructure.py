"""Turn the v2 map (missions with topics) into Parts > Modules > Lessons with stable slugs.

Each module = one v2 mission, or one topic of a large v2 mission. Each module ends with a Mission (its lab).
Lesson slugs are permanent IDs; display numbers (module.lesson) are derived from order.
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import curriculum_map as v2  # noqa: E402

# (part, module title, v2 mission id, v2 topic titles included (None = all), mission assignment)
PLAN = [
    # Phase 5 step 6 (Owner, November 27, 2026): Module 0, read first, fixed number 0 so nothing is renumbered. At the end
    # while draft; signed off and moved to the top of PLAN on November 28, 2026 (S6-5). A release ships modules in this order.
    ('Start here', 'IT support fundamentals', 'S0', None, 'Work a help desk queue: sort it, fix what level 1 can and hand the rest on with notes the next technician can use.'),
    ('Foundations', 'Security orientation', '01', None, 'Set up your safe lab and write your first evidence note.'),
    ('Foundations', 'How computers work', '02', None, 'Trace a program from a file on disk to a running process.'),
    ('Foundations', 'Linux fundamentals', '03', None, 'Find the overprivileged service on a Linux host without breaking it.'),
    ('Foundations', 'How data moves', '04', ['How data moves'], 'Restore the connection to Northstar Research’s internal portal.'),
    ('Foundations', 'Core network services', '04', ['Core services'], 'Trace a name lookup and a web request from end to end.'),
    ('Foundations', 'Network defenses', '04', ['Network defenses'], 'Segment the research network and prove the rules work.'),
    ('Foundations', 'Windows', '05', None, 'Audit a Windows host and capture the events that matter.'),
    ('Foundations', 'Scripting, automation and version control', '06', None, 'Turn repetitive log review into a tested tool.'),
    ('Foundations', 'Cryptography and PKI', '07', None, 'Detect a changed artifact and explain what the hash cannot prove.'),
    ('Core security', 'Identity and access', '08', ['Identity concepts'], 'Stop a departed contractor from keeping access.'),
    ('Core security', 'Enterprise directories', '08', ['Enterprise directories'], 'Build a small Active Directory lab and close its weakest attack path.'),
    ('Core security', 'Threats, attacks and threat modeling', '09', None, 'Threat-model Northstar’s research portal and choose its controls.'),
    ('Core security', 'Security architecture and resilience', '10', None, 'Make a secure design measurable and recoverable.'),
    ('Defensive operations', 'Logging, SIEM and security operations', '11', ['Collecting the evidence', 'Security operations'], 'Work a SOC shift: collect the logs and triage the alert queue.'),
    ('Defensive operations', 'Detection engineering', '11', ['Detection engineering', 'Detection as code'], 'Investigate a burst of failures followed by success, then write the detection.'),
    ('Defensive operations', 'Incident response', '12', ['Incident response'], 'Reconstruct the portal incident without overstating the evidence.'),
    ('Defensive operations', 'Digital forensics', '12', ['Digital forensics'], 'Acquire and analyze disk, memory and network evidence you can defend.'),
    ('Defensive operations', 'Vulnerability management', '13', None, 'Prioritize three findings and verify a fix safely.'),
    ('Defensive operations', 'Threat intelligence and hunting', '14', None, 'Turn an uncertain report into a hunt and a detection.'),
    ('Building and testing securely', 'Secure development and supply chain', '15', None, 'Protect Northstar’s release pipeline and make a small change reviewable.'),
    ('Building and testing securely', 'Web and API security', '16', None, 'Prevent one researcher from reading another researcher’s record.'),
    ('Building and testing securely', 'Authorized security testing', '17', None, 'Run an authorized test from scope to report.'),
    ('Building and testing securely', 'Cloud security', '18', None, 'Review a cloud design before it is deployed.'),
    ('Building and testing securely', 'Containers and Kubernetes', '19', None, 'Review a container deployment before it joins the shared cluster.'),
    ('Building and testing securely', 'Data, email and endpoint security', '20', None, 'Trace a research export and close an unintended sharing path.'),
    ('Specialist depth and professional practice', 'Malware analysis', '21', None, 'Triage a training sample without executing unknown code on your host.'),
    ('Specialist depth and professional practice', 'Governance, risk and compliance', '22', None, 'Explain a technical control in business terms.'),
    ('Specialist depth and professional practice', 'Professional practice and portfolio', '23', None, 'Turn your best work into a reproducible handoff and an honest portfolio.'),
    ('Electives', 'AI security', 'E1', None, 'Stop a document from granting an assistant new permissions.'),
    ('Electives', 'Specialist environments', 'E2', None, 'Adapt an office security plan to a fictional industrial service.'),
    ('Electives', 'Attack and defense pairs', 'E3', None, 'Run a technique in the lab, catch it in the logs, block it, and prove the block holds.'),
]
PART_LEVEL = {
    'Foundations': 'Beginner', 'Core security': 'Beginner to intermediate', 'Defensive operations': 'Intermediate',
    'Building and testing securely': 'Intermediate', 'Specialist depth and professional practice': 'Intermediate',
    'Electives': 'Intermediate', 'Start here': 'Beginner',
}


def slugify(title):
    s = title.lower().replace('&', 'and').replace('ati&ck', 'attack')
    s = re.sub(r"[’'`]", '', s)
    s = re.sub(r'[^a-z0-9]+', '-', s).strip('-')
    return s


SLUG_OVERRIDES = json.load(open(os.path.join(HERE, 'slugs.json'), encoding='utf-8'))

# v2 id -> lesson, in v2 order
v2_rows = list(v2.lessons())
v2_by_id = {lid: (mid, topic, l) for lid, mid, topic, l in v2_rows}
v2_topics = {(mid, topic) for _lid, mid, topic, _l in v2_rows}

# assign slugs (stable, unique)
slug_of = {}
seen = set()
for lid, _mid, _topic, l in v2_rows:
    s = SLUG_OVERRIDES.get(slugify(l['title']), slugify(l['title']))
    assert s not in seen, s
    seen.add(s)
    slug_of[lid] = s

used = set()
modules = []
electives = 0
core = 0
for part, mtitle, mid, topics, assignment in PLAN:
    if topics:
        for t in topics:
            assert (mid, t) in v2_topics, (mid, t)
    lessons = []
    for lid, m, topic, l in v2_rows:
        if m == mid and (topics is None or topic in topics):
            assert lid not in used, lid
            used.add(lid)
            lessons.append({'slug': slug_of[lid], 'title': l['title'], 'cards': l['cards'], 'new': l['new'],
                            'uses': [slug_of[u] for u in l['uses']]})
    if part == 'Start here':      # Phase 5 step 6: Module 0, outside both counters
        number = '0'
        label = 'Module 0'
    elif part == 'Electives':
        electives += 1
        number = chr(ord('A') + electives - 1)
        label = 'Elective %s' % number
    else:
        core += 1
        number = str(core)
        label = 'Module %s' % number
    modules.append({'number': number, 'label': label, 'slug': slugify(mtitle), 'title': mtitle, 'part': part,
                    'level': PART_LEVEL[part], 'mission': {'title': 'Mission %s' % number, 'assignment': assignment},
                    'lessons': lessons})
# MF-269: the abilities each lesson serves (curriculum_map.ABILITY_OF); check_v3.py checks them against abilities.json
unknown = sorted((set(v2.ABILITY_OF) | set(v2.ABILITY_LOOSE)) - seen)
assert not unknown, 'ABILITY_OF or ABILITY_LOOSE names lessons the map does not have: %s' % unknown
for mod in modules:
    for les in mod['lessons']:
        les['abilities'] = v2.ABILITY_OF.get(les['slug'], '').split()
        if les['slug'] in v2.ABILITY_LOOSE:
            les['ability_loose'] = True
missing = [lid for lid in v2_by_id if lid not in used]
assert not missing, missing

for mod in modules:
    for i, les in enumerate(mod['lessons'], 1):
        les['number'] = '%s.%d' % (mod['number'], i)
        les['file_id'] = '%s-%02d' % (mod['number'].zfill(2) if mod['number'].isdigit() else mod['number'], i)

splits = {card: {'stays_in': slug_of[lid], 'note': note} for card, (lid, note) in v2.SPLITS.items()}
out = {
    'name': 'Northstar Mission Academy curriculum',
    'version': 3,
    'rule': 'Every concept has exactly one home lesson; other lessons link back to it.',
    'principles': [
        'Every concept has exactly one home lesson; other lessons link back to it.',
        'Every required tool is free to use and never asks for a payment method. A free account (email only) is acceptable only when no account-free option exists, and the lesson says so.',
        'Every lab has a supplied-data route; labs that need a VM also name a no-VM route where a free browser option exists.',
    ],
    'numbering': {
        'structure': 'Part > Module > Lesson; each module ends with its Mission (the lab).',
        'display': 'Lesson 7.3 (module.lesson, no zero padding); electives use letters (Lesson A.2).',
        'files': 'Zero-padded for sorting only, e.g. 07-03.',
        'ids': 'Lesson slugs are permanent; numbers are derived from order and may change.',
    },
    'parts': [{'title': p, 'level': PART_LEVEL[p]} for p in dict.fromkeys(x[0] for x in PLAN)],
    'splits': splits,
    'modules': modules,
}
path = os.path.join(HERE, 'curriculum_v3.json')
text = json.dumps(out, indent=1, ensure_ascii=False)
if '--check' in sys.argv:   # compare only, write nothing (test_all runs this)
    with open(path, encoding='utf-8', newline='') as f:
        same = f.read() == text
    print('generator reproduces curriculum_v3.json' if same else
          'GENERATOR DRIFT: curriculum_v3.json differs from what curriculum_map.py + slugs.json generate. '
          'Change curriculum_map.py (and slugs.json), then run restructure.py; do not edit curriculum_v3.json by hand.')
    sys.exit(0 if same else 1)
with open(path, 'w', encoding='utf-8', newline='') as f:
    f.write(text)
print('modules:', len(modules), '| lessons:', sum(len(m['lessons']) for m in modules))
for m in modules:
    print('%-11s %-45s %2d lessons  %s' % (m['label'], m['title'], len(m['lessons']), m['part']))

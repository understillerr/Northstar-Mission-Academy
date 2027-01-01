"""Marks the build works out or checks for every page (January 1, 2027, audit R-16): which lessons are optional, who must
say that it uses Python, how long a Mission takes, and that the hours printed outside the app are the true sum."""
import os
import re

import tracklib as T

TIMES_FILE = os.path.join(os.path.dirname(T.MARKS_FILE), 'mission_times.json')
# The line about Python is asked after Module 8, which teaches it. Modules 4 to 7 come before that in course order; what their
# scripts need is explained on the page.
PYTHON_MODULE = '8'
PYTHON_LINES = 20
PYTHON_LESSONS = ('reading-python-and-bash-scripts', 'programming-basics', 'data-formats', 'reliable-tools', 'python-depth')
PYTHON_MISSIONS = ('14', '20', '21', '22', '23', '24', '25', '26', 'A')   # the learner writes a program of their own
FENCE = re.compile(r'^[ ]*```([a-z0-9]*)[^\n]*\n(.*?)^[ ]*```[ ]*$', re.M | re.S)
# a program between <<'EOF' and EOF, started by python3 or written into a .py file
HEREDOC = re.compile(r"^([^\n]*<<-?\s*['\"]?(\w+)['\"]?[^\n]*)\n(.*?)^\s*\2\s*$", re.M | re.S)
HOUR_PAGES = ('README.md', 'Read_Me_First.txt')
HOURS = re.compile(r'about (\d+)(?: to (\d+))?\s+hours\s+(?:of|for)\s+(?:the\s+)?(lessons|Missions)')


def python_lines(text):
    """How many lines of Python a page prints, in Python blocks and inside shell blocks."""
    n = 0
    for lang, block in FENCE.findall(text.replace('\r\n', '\n')):
        parts = [block] if lang in ('python', 'py') else \
            [body for head, _w, body in HEREDOC.findall(block) if re.search(r'python3?\b|\.py\b', head)]
        n += sum(1 for p in parts for x in p.split('\n') if x.strip())
    return n


def check_python(modules, bodies, missions):
    """A lesson after Module 8 that prints 20 or more lines of Python names a lesson that teaches it under "Before you
    start", and so does a Mission whose learner writes a program."""
    def named(text):
        return set(T.LINK.findall(T.before(text))) & set(PYTHON_LESSONS)
    order = [m['number'] for m in modules]
    late = modules[order.index(PYTHON_MODULE) + 1:] if PYTHON_MODULE in order else []
    out = ['%s: prints %d lines of Python, and "Before you start" names no lesson that teaches it' % (l['slug'], python_lines(bodies[l['slug']]))
           for m in late for l in m['lessons']
           if l['slug'] in bodies and python_lines(bodies[l['slug']]) >= PYTHON_LINES and not named(bodies[l['slug']])]
    return out + ['mission-%s: the learner writes Python, and "Before you start" names no lesson that teaches it' % n
                  for n in PYTHON_MISSIONS if n in missions and not named(missions[n])]


def optional_lessons(modules, tracks, missions, capstones, fm, bodies, marks):
    """Lessons of the numbered modules that nothing else in the course needs: no Mission, no capstone, no role track, and no
    lesson that one of those needs. Worked out from "Before you start" and never typed, so the mark can't go stale.
    Electives are chosen as a whole and carry no mark."""
    by_number = {l['number']: l['slug'] for m in modules for l in m['lessons']}
    core = {s for t in tracks for s in t['lessons']}
    for m in modules:
        if m['number'] in missions:
            core.update(T.mission_needs(missions[m['number']], m, by_number, marks))
    for text in capstones.values():
        core.update(T.capstone_needs(text, by_number)[0])
    todo = [s for s in core if s in bodies]
    while todo:
        for u in T.needs_of(todo.pop(), fm, bodies, by_number, marks):
            if u not in core and u in bodies:
                core.add(u)
                todo.append(u)
    return [l['slug'] for m in modules if m['number'].isdigit() for l in m['lessons'] if l['slug'] in bodies and l['slug'] not in core]


def check_start_at(bodies):
    """"You already run X at work?" under "Before you start" (MF-137): every section title it quotes is on the page."""
    out = []
    for slug, text in bodies.items():
        for line in re.findall(r'^\*\*You already [^\n]*$', T.before(text), re.M):
            heads = re.findall(r'^#{2,3} (.+?)\s*$', text.replace('\r\n', '\n'), re.M)
            titles = re.findall(r'"([^"]+)"', line)
            out += ['%s: "Before you start" names the section "%s", which is not on the page' % (slug, x) for x in titles if x not in heads]
            if not titles:
                out.append('%s: the line for experienced readers names no section' % slug)
    return out


def check_times(data, missions):
    """Every Mission has a time range in minutes, and a page that says "Plan for" is not missing one."""
    times = data.get('times') if isinstance(data, dict) else None
    if not isinstance(times, dict):
        return ['mission_times.json: no "times"']
    out = ['mission_times.json: no time for Mission %s' % n for n in missions if n not in times]
    out += ['mission_times.json: unknown Mission %s' % n for n in times if n not in missions]
    for n, x in times.items():
        if not (isinstance(x.get('low'), int) and isinstance(x.get('high'), int) and 0 < x['low'] <= x['high'] <= 1200):
            out.append('mission_times.json %s: low and high must be minutes, low first' % n)
    return out


def check_hours(texts, lesson_minutes, times):
    """README.md and Read_Me_First.txt state the hours of the lessons and of the Missions as the data add up to."""
    want = {'lessons': (round(lesson_minutes / 60), None),
            'Missions': (round(sum(x['low'] for x in times.values()) / 60), round(sum(x['high'] for x in times.values()) / 60))}
    out = []
    for name, text in texts.items():
        got = {k: (int(a), int(b) if b else None) for a, b, k in HOURS.findall(text)}
        for k, v in want.items():
            if got.get(k) != v:
                out.append('%s: must say "about %s hours of %s" (it says %s)' % (
                    name, '%d to %d' % v if v[1] else '%d' % v[0], k, got.get(k)))
    return out

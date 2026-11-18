"""What the lessons and Missions tell the learner to install (Phase 4 P3).

Reads the authoring lessons only. An install command counts when it sits in a code block or an inline code span,
outside the "Sources" section. Returns one record per (via, name): the first page in course order that installs it.
via: apt, pip, psgallery (Install-Module), wsl (wsl --install -d), script (curl URL | sh).
"""
import os
import re

SEP = re.compile(r'&&|\|\||;|\||\)|`|#|\n')
APT = re.compile(r'\bapt(?:-get)?\s+install\b')
PIP = re.compile(r'(?:\bpip3?|\bpython3?\s+-m\s+pip)\s+install\b')
PSG = re.compile(r'\bInstall-Module\b')
WSL = re.compile(r'\bwsl\s+--install\b')
SCRIPT = re.compile(r'curl\s+[^|`\n]*?(https://\S+)\s*\|\s*(?:sudo\s+)?(?:ba)?sh\b')
PIP_ARG_OPTS = {'-r', '--requirement', '-c', '--constraint', '-i', '--index-url', '--extra-index-url', '-e', '--editable', '-t', '--target'}


def _tail(cmd, m):
    return SEP.split(cmd[m.end():], 1)[0].split()


def commands(text):
    """Code-block lines and inline code spans of one page, Sources section left out."""
    out, fence = [], False
    for line in text.split('\n'):
        if not fence and re.match(r'#{2,3} Sources', line):
            break
        if line.lstrip().startswith('```'):
            fence = not fence
            continue
        if fence:
            out.append(line)
        else:
            out.extend(re.findall(r'`([^`\n]+)`', line))
    return out


def installs(cmd):
    """(via, name, pin) triples one command line installs."""
    got = []
    for m in APT.finditer(cmd):
        for t in _tail(cmd, m):
            if t.startswith('-'):
                continue
            n = re.match(r'[a-z0-9][a-z0-9.+-]*', t)
            if n:
                pin = t.split('=', 1)[1] if '=' in t else ''
                got.append(('apt', n.group(0), pin))
    for m in PIP.finditer(cmd):
        skip = False
        for t in _tail(cmd, m):
            if skip:
                skip = False
                continue
            if t in PIP_ARG_OPTS:
                skip = True
                continue
            if t.startswith('-'):
                continue
            t = t.strip('\'"')
            n = re.match(r'[A-Za-z0-9][A-Za-z0-9._-]*', t)
            if n:
                pin = t.split('==', 1)[1] if '==' in t else ''
                got.append(('pip', n.group(0).lower(), pin))
    for m in PSG.finditer(cmd):
        toks = _tail(cmd, m)
        if '-Name' in toks and toks.index('-Name') + 1 < len(toks):
            for n in toks[toks.index('-Name') + 1].split(','):
                got.append(('psgallery', n.lower(), ''))
    for m in WSL.finditer(cmd):
        toks = _tail(cmd, m)
        if '-d' in toks and toks.index('-d') + 1 < len(toks):
            got.append(('wsl', toks[toks.index('-d') + 1], ''))
    for m in SCRIPT.finditer(cmd):
        got.append(('script', m.group(1), ''))
    return got


def scan(lessons_dir, pages):
    """pages: [(page_id, module_number, relative .md path)] in course order. Returns {(via, name): record}."""
    found = {}
    for page, mod, rel in pages:
        with open(os.path.join(lessons_dir, rel), encoding='utf-8') as f:
            text = f.read()
        for cmd in commands(text):
            for via, name, pin in installs(cmd):
                r = found.setdefault((via, name), {'via': via, 'name': name, 'first': page, 'module': mod, 'pages': [], 'pins': []})
                if page not in r['pages']:
                    r['pages'].append(page)
                if pin and pin not in r['pins']:
                    r['pins'].append(pin)
    return found


def course_pages(lessons_mod):
    """Every lesson and Mission page in course order, from lessonlib's map."""
    cur, lessons = lessons_mod.load_map()
    pages = []
    for m in cur['modules']:
        for l in [x for x in lessons if x['module'] is m or x['module']['number'] == m['number']]:
            pages.append((l['slug'], m['number'], lessons_mod.source_rel(l)))
        pages.append(('mission-' + m['number'], m['number'], lessons_mod.module_source_folder(m) + '/mission.md'))
    return pages

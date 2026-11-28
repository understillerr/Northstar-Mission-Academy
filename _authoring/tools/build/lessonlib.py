"""Shared helpers for the lesson build and tests.

Everything here reads the authoring tree only; nothing writes to the course.
No third-party packages: runs on any Python 3.8+ (Windows or Linux).
"""
import datetime
import json
import os
import re

TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # _authoring/tools
AUTHORING = os.path.dirname(TOOLS)                                     # _authoring
COURSE = os.path.dirname(AUTHORING)                                    # course root
LESSONS_DIR = os.path.join(AUTHORING, 'lessons')
MAP_PATH = os.path.join(TOOLS, 'curriculum', 'curriculum_v3.json')

OUTPUT_ROOT = '08_Lessons'          # learner-facing folder the build writes
STATUSES = ('draft', 'reviewed', 'published')
REQUIRED_KEYS = ('id', 'title', 'module', 'uses', 'concepts', 'minutes', 'status', 'verified')

# Lesson anatomy: the ## headings every lesson has, in order. Concept sections
# (one per front-matter concept) sit between the first three and the rest.
HEAD_SECTIONS = ['Why this matters', 'Before you start', "What you'll be able to do"]
TAIL_SECTIONS = ['Common mistakes', 'Try it', 'Summary', 'Check your answers', 'Sources and further reading']

LESSON_LINK = re.compile(r'\[([^\]]+)\]\(lesson:([a-z0-9-]+)(#[^)\s]*)?\)')
EM_DASH = '—'


# ---------------------------------------------------------------- map
def load_map():
    with open(MAP_PATH, encoding='utf-8') as f:
        cur = json.load(f)
    lessons = []
    for m in cur['modules']:
        for l in m['lessons']:
            lessons.append(dict(l, module=m))
    for i, l in enumerate(lessons):
        l['order'] = i
    return cur, lessons


def module_source_folder(m):
    """Authoring folder for a module: 01-security-orientation, A-ai-security."""
    n = m['number']
    return ('%02d' % int(n) if n.isdigit() else n) + '-' + m['slug']


def module_output_folder(m):
    """Learner folder for a module: 08_Lessons/01_Security_orientation."""
    n = m['number']
    words = re.sub(r'[^A-Za-z0-9 ]+', ' ', m['title'].replace('&', ' and ')).split()
    return OUTPUT_ROOT + '/' + ('%02d' % int(n) if n.isdigit() else n) + '_' + '_'.join(words)


def source_rel(l):
    return module_source_folder(l['module']) + '/' + l['file_id'] + '-' + l['slug'] + '.md'


def output_rel(l):
    return module_output_folder(l['module']) + '/' + l['file_id'] + '_' + l['slug'] + '.md'


def overview_rel(m):
    return module_output_folder(m) + '/00_Module_overview.md'


INDEX_REL = OUTPUT_ROOT + '/00_Course_map.md'

# Missions: one per module, authored as <module folder>/mission.md, built after the last lesson.
MISSION_FILE = 'mission.md'
MISSION_SECTIONS = ['Briefing', 'Before you start', 'Your tasks', 'What to hand in', 'Check your work',
                    "If your computer can't run a VM"]


def mission_source_rel(m):
    return module_source_folder(m) + '/' + MISSION_FILE


def mission_output_rel(m):
    return module_output_folder(m) + '/99_Mission.md'


# ---------------------------------------------------------------- lesson files
def split_front_matter(text):
    text = text.replace('\r\n', '\n')
    if not text.startswith('---\n'):
        raise ValueError('no front matter')
    end = text.find('\n---\n', 4)
    if end < 0:
        raise ValueError('front matter not closed')
    return text[4:end], text[end + 5:]


def _scalar(v):
    v = v.strip()
    if v == '[]':
        return []
    if v.startswith('[') and v.endswith(']'):
        return [_scalar(x) for x in v[1:-1].split(',') if x.strip()]
    if len(v) >= 2 and v[0] == v[-1] and v[0] in '"\'':
        return v[1:-1]
    if re.fullmatch(r'-?\d+', v):
        return int(v)
    return v


def parse_front_matter(fm):
    """Parse the small YAML subset lessons use: key: scalar, key: [a, b], key: then '  - item' lines."""
    data, key = {}, None
    for raw in fm.split('\n'):
        line = re.sub(r'\s+#.*$', '', raw) if not raw.lstrip().startswith('- ') else raw
        if not line.strip():
            continue
        item = re.match(r'^\s+-\s+(.*)$', line)
        if item and key is not None:
            if not isinstance(data[key], list):
                data[key] = []
            data[key].append(_scalar(item.group(1)))
            continue
        kv = re.match(r'^([A-Za-z_][\w-]*):\s*(.*)$', line)
        if not kv:
            raise ValueError('cannot parse front matter line: %r' % raw)
        key = kv.group(1)
        data[key] = _scalar(kv.group(2)) if kv.group(2).strip() else []
    return data


def read_lesson(path):
    with open(path, encoding='utf-8') as f:
        text = f.read()
    fm, body = split_front_matter(text)
    return parse_front_matter(fm), body, text


def lesson_files():
    """All lesson Markdown files under _authoring/lessons, as paths relative to it (posix)."""
    out = []
    for dirpath, _dirs, files in os.walk(LESSONS_DIR):
        for name in files:
            if name.endswith('.md') and name != MISSION_FILE:
                out.append(os.path.relpath(os.path.join(dirpath, name), LESSONS_DIR).replace(os.sep, '/'))
    return sorted(out)


def sections(body, level=2):
    """[(heading, text)] for headings of exactly this level (code blocks ignored)."""
    out, cur, buf, fence = [], None, [], False
    mark = '#' * level + ' '
    for line in body.split('\n'):
        if line.startswith('```'):
            fence = not fence
        if not fence and line.startswith(mark):
            if cur is not None:
                out.append((cur, '\n'.join(buf)))
            cur, buf = line[len(mark):].strip(), []
        elif cur is not None:
            buf.append(line)
    if cur is not None:
        out.append((cur, '\n'.join(buf)))
    return out


def numbered_items(text):
    return [int(n) for n in re.findall(r'^(\d+)\.\s', text, re.M)]


def word_count(text):
    text = re.sub(r'```.*?```', ' ', text, flags=re.S)
    return len(re.findall(r"[A-Za-z0-9][A-Za-z0-9'.-]*", text))


def parse_date(v):
    return datetime.date.fromisoformat(str(v))


# ---------------------------------------------------------------- command comments (Phase 3 S5C)
# Modules whose lessons and Mission have a plain-English comment line above every command in every shell block.
# Append-only, like quizlib.REQUIRED_MODULES: each S5C session appends the modules it finished; never remove one
# (test_lessons.CommandComments asserts each entry). Checked by test_lessons.py and verify.py.
COMMENTED_MODULES = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '10', '11', '12', '13', '14', '15', '16', '17', '18', '19', '20', '21', '22', '23', '24', '25', '26', '27', '28', 'A', 'B', 'C', '0']

# Fence languages: the same set test_lessons.test_commands_are_labeled finds (bash, sh, shell, console, powershell,
# ps1, pwsh). Unlike that test, fences indented inside list items are covered too.
# A command line passes when a comment line (# ..., or <# for PowerShell) sits directly above it (blank lines between
# are fine), or it continues the previous command (that line ends with \ | && || in bash, ` | , in PowerShell, or an
# expression bracket ( [ @{ @( or a quote is still open), or it is inside a here-document / here-string body, or it is a
# bare closer or keyword (do done then else fi esac ;; } ) alone, optionally followed by ;, | ... or a redirect).
# A brace body ({ in bash or PowerShell) and a bash subshell group ( at command position are NOT continuations: the
# commands inside still need their own comment. One comment over several commands is not enough.
SHELL_FENCE = re.compile(r'^(\s*)```(bash|sh|shell|console|powershell|ps1|pwsh)\s*$')
PS_LANGS = ('powershell', 'ps1', 'pwsh')
CLOSER = re.compile(r'^(do|done|then|else|fi|esac|;;|\}|\))\s*(;|\|.*|\d*[<>].*)?$')
PS_CLOSER = re.compile(r'^[\}\)]+\s*(;|\|.*|\d*[<>].*)?$')
HEREDOC = re.compile(r'(?<!<)<<(-?)\s*([\'"]?)([A-Za-z_][A-Za-z0-9_]*)\2')
OPENERS = {')': ('(', '@(', 'G'), ']': ('[',), '}': ('{', '@{')}


def shell_blocks(text):
    out, lines, i = [], text.split('\n'), 0
    while i < len(lines):
        m = SHELL_FENCE.match(lines[i])
        if m or lines[i].lstrip().startswith('```'):
            j = i + 1
            while j < len(lines) and not lines[j].lstrip().startswith('```'):
                j += 1
            if m:
                ind = len(m.group(1))
                body = [l[ind:] if l[:ind].strip() == '' else l.lstrip() for l in lines[i + 1:j]]
                out.append((m.group(2), i + 2, body))
            i = j + 1
            continue
        i += 1
    return out


def _shell_scan(line, ps, st):
    q, i, n = st['quote'], 0, len(line)
    esc = '`' if ps else '\\'
    while i < n:
        c = line[i]
        if q:
            if c == esc and q == '"':
                i += 2
                continue
            if c == q:
                q = None
        else:
            if c == esc:
                i += 2
                continue
            if c == '#' and (i == 0 or line[i - 1] in ' \t;'):
                st['quote'] = None
                return line[:i].rstrip()
            if c in '"\'':
                q = c
            elif c in '([{':
                before = line[:i].rstrip()
                if c == '(' and not ps and (before == '' or before.endswith((';', '&&', '||', '|'))):
                    st['stack'].append('G')   # bash subshell group: a body, not an open expression
                else:
                    st['stack'].append('@' + c if c in '({' and i and line[i - 1] == '@' else c)
            elif c in ')]}':
                for k in range(len(st['stack']) - 1, -1, -1):
                    if st['stack'][k] in OPENERS[c]:
                        del st['stack'][k]
                        break
        i += 1
    st['quote'] = q
    return line.rstrip()


def _open_expr(st):
    return st['quote'] is not None or any(b not in ('{', 'G') for b in st['stack'])


def uncommented_commands(lines, lang):
    ps = lang in PS_LANGS
    bad, st = [], {'quote': None, 'stack': []}
    pending, body = [], None
    prev_comment, cont = False, False
    for idx, raw in enumerate(lines):
        s = raw.strip()
        if body is not None:
            if ps:
                if s.startswith(body):
                    body = None
                    t = _shell_scan(s[2:], ps, st)
                    cont, prev_comment = t.endswith(('`', '|')), False
            elif (raw.lstrip('\t') if body[1] else raw).rstrip() == body[0]:
                body = pending.pop(0) if pending else None
                cont, prev_comment = False, False
            continue
        if not s:
            continue
        inside = cont or _open_expr(st)
        if not inside and (s.startswith('#') or s.startswith('<#')):
            prev_comment = True
            continue
        code = _shell_scan(raw, ps, st).strip()
        if not inside and not (PS_CLOSER if ps else CLOSER).match(code) and not prev_comment:
            bad.append(idx)
        prev_comment = False
        if ps:
            if re.search(r'@["\']$', code):
                body, st['quote'], cont = ('"@' if code.endswith('"') else "'@"), None, False
                continue
            cont = code.endswith(('`', '|', ','))
        else:
            if st['quote'] is None:
                pending += [(m.group(3), m.group(1) == '-') for m in HEREDOC.finditer(code)]
            cont = code.endswith(('\\', '|', '&&', '||'))
            if pending and not cont and not _open_expr(st):
                body = pending.pop(0)
    return bad


def uncommented(text):
    out = []
    for lang, first, lines in shell_blocks(text):
        for k in uncommented_commands(lines, lang):
            out.append((first + k, lines[k]))
    return out

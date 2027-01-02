"""Content checks that compare a page with its partners (test_all step "content"):  python test_content.py

  MissionScripts   MF-260. Every script a Mission page prints for the learner to save is the same as its kept original
                   in _authoring/tools/lab, it parses, and the ones on the list RUN also run with a fixed seed in a
                   folder that is deleted afterwards. A page script without an original fails, and so does an original
                   that no page prints. Prints one line per script: what was run ("make only": its checker is parsed and
                   its names are checked, and it is not run) or "compared only", with the reason. confine.py stops the
                   script's own Python process at a write outside its folder, a connection beyond this computer or a
                   program that is not on its list. What an allowed program (git, openssl, a second Python) does, and
                   writes by C libraries without an audit event, it does not see.
  PrintedCode      MF-260. Every python and bash block on a lesson or Mission page parses, and so does every Python or
                   shell program inside a here-document or a python -c. Every import names something that exists. Nothing
                   is run. Every block has a known label, and code doesn't hide under "text". NOT_CODE lists the exceptions.
  KnownCases       MF-272. Three repairs that once reached only one of two places: the quiz of Lesson 1.3 against the
                   worked answer on its page, Refs.java of Lesson 26.11 against the calls it must find and the output
                   the page prints, and the course paths named in the range scripts.
  PartnersTool     MF-272. partners.py lists a changed answer with an unchanged quiz, and the other way round.
  ComputerNeeds    MF-178, MF-182. _authoring/build/computer_needs.json, the tables of setup page 00 and the pages that state
                   each figure agree; a page with a VM or container lab that the list leaves out fails. Also the links
                   to page 00, to the 90-day list on page 70 and to the page for learners who are stuck.

A missing tool (bash, javac, openssl, mkfs.ext4, debugfs, git, PyYAML) fails on the CI runner and is skipped with a message anywhere else.
"""
import ast
import builtins
import concurrent.futures
import glob
import importlib
import json
import os
import re
import shutil
import signal
import subprocess
import symtable
import sys
import tempfile
import time
import unittest
import warnings

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lessonlib as L  # noqa: E402
import build  # noqa: E402
import partners  # noqa: E402

LAB = os.path.join(L.TOOLS, 'lab')
WORKERS = max(4, os.cpu_count() or 1)
SEARCH = os.pathsep.join([os.environ.get('PATH', ''), '/usr/sbin', '/sbin'])   # mkfs.ext4 is not on every user's PATH


def read(path):
    with open(path, encoding='utf-8') as f:   # text mode: CRLF becomes LF
        return f.read()


def need(test, program):
    """Skip without the program, but never on CI, where a skipped check would look like a passed one."""
    if shutil.which(program) and os.name != 'nt':
        return
    if os.environ.get('CI'):
        test.fail('no %s on the CI runner: this check did not run' % program)
    test.skipTest('needs %s, and not Windows; CI runs it' % program)


# ---------------------------------------------------------------- code on a page
FENCE = re.compile(r'^(\s*)(`{3,}|~{3,})\s*(\S*)')
PY_TARGET = re.compile(r'\bpython3?\b|\.py\b')
SH_TARGET = re.compile(r'>\s*"?[^\s"|;]+\.sh\b|(?:^|[\s;&|(])(?:bash|sh)(?:\s+-\w+)*(?:\s+-)?\s*<<')
DASH_C = re.compile(r"\bpython3?(?:\s+-[A-Zbsu]+)*\s+-c\s+(?:'([^']*)'|\"((?:[^\"\\]|\\.)*)\")", re.S)


class Code:
    """One piece of code on a page: its language, its text, the page line of its first line, and the command before it."""

    def __init__(self, lang, text, line, command='', label=''):
        self.lang, self.text, self.line, self.command, self.label = lang, text, line, command, label


def blocks(text):
    """Every fenced block. An indented block (inside a list) loses its indent, as the app shows it."""
    out, opened, lines = [], None, text.split('\n')
    for i, s in enumerate(lines):
        if opened is None:
            m = FENCE.match(s)
            if m:
                k = i - 1
                while k >= 0 and not lines[k].strip():
                    k -= 1
                bold = re.match(r'\s*\*\*([^*]+)\*\*\s*$', lines[k]) if k >= 0 else None   # **Linux**, **Windows PowerShell**
                opened = i, len(m.group(1)), m.group(2), m.group(3), bold.group(1) if bold else ''
        elif s.strip() == opened[2]:
            at, ind, _, lang, label = opened
            body = [x[ind:] if not x[:ind].strip() else x.lstrip() for x in lines[at + 1:i]]
            out.append(Code(lang, ''.join(x + '\n' for x in body), at + 2, label=label))
            opened = None
    if opened:
        out.append(Code('(never closed)', '', opened[0] + 2))
    return out


# Every label in use after ```. A new one: add it here, and if it is code, decide how it is checked.
LABELS = {'bash', 'text', 'powershell', 'python', 'kusto', 'json', 'xml', 'spl', 'bat', ''}
PY_START = re.compile(r'\s*(?:import [\w.]+(?:, [\w.]+)*(?: as \w+)?\n|from [\w.]+ import |(?:def|class) \w+.*:\n|#!.*python|[rR]?(?:"""|\'\'\'))')
SH_START = re.compile(r'(?:#!.*sh\n|(?:# .*\n)+\s*(?:sudo|cd|mkdir|cat|python3|curl|grep|echo|for|if|cp|rm|export|set|unshare) )')


def relabel(block):
    """Gives an unlabelled block the language it plainly is in. Returns what is wrong with the label, or None."""
    if block.lang not in LABELS:
        return 'line %d: the label "%s" after ``` is not in LABELS, so nothing would check this block' % (block.line - 1, block.lang)
    if block.lang in ('', 'text'):
        linux = block.label == 'Linux'
        looks = 'python' if PY_START.match(block.text) else 'bash' if SH_START.match(block.text) or linux else None
        if block.lang == 'text' and (looks or 'PowerShell' in block.label):
            return 'line %d: a text block that looks like %s: give it that label' % (block.line - 1, looks or 'PowerShell')
        if looks and 'PowerShell' not in block.label:
            block.lang = looks
    return None


def embedded(block):
    """The here-document bodies and python -c programs in a shell block. lang: python, bash or '' (data, config, C...)."""
    out, lines, i = [], block.text.split('\n')[:-1], 0
    while i < len(lines):
        s = lines[i]
        i += 1
        for m in ([] if s.lstrip().startswith('#') else list(L.HEREDOC.finditer(s))):
            first = i
            while i < len(lines) and (lines[i].lstrip('\t') if m.group(1) else lines[i]) != m.group(3):
                i += 1
            body = ''.join((x.lstrip('\t') if m.group(1) else x) + '\n' for x in lines[first:i])
            i += 1
            lang = ''
            if m.group(2) or '$' not in body:   # an unquoted here-document with $ is not yet the program
                if body.startswith('#!'):
                    lang = 'python' if 'python' in body.split('\n')[0] else 'bash' if 'sh' in body.split('\n')[0] else ''
                else:
                    lang = 'python' if PY_TARGET.search(s) else 'bash' if SH_TARGET.search(s) else ''
            out.append(Code(lang, body, block.line + first, s.strip()))
    for m in DASH_C.finditer(block.text):
        code = m.group(1)
        if code is None:
            if re.search(r'(?<!\\)[$`]', m.group(2)):
                continue   # the shell fills something in first
            code = re.sub(r'\\([$`"\\\n])', lambda e: '' if e.group(1) == '\n' else e.group(1), m.group(2))
        out.append(Code('python', code, block.line + block.text[:m.start(1) if m.group(1) is not None else m.start(2)].count('\n'), 'python -c'))
    return out


def python_problem(code):
    """'page line N: what' for Python that doesn't compile, or None."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            compile(code.text, 'page', 'exec')
    except SyntaxError as e:
        n = (e.lineno or 1) - 1
        lines = code.text.split('\n')
        return 'line %d: Python: %s: %s' % (code.line + n, e.msg, lines[n].strip()[:90] if n < len(lines) else 'end of code')
    except ValueError as e:
        return 'line %d: Python: %s' % (code.line, e)
    return None


def bash_problem(code):
    """The same for shell code, with bash -n, which reads the code and runs none of it."""
    r = subprocess.run(['bash', '-n'], input=code.text.encode('utf-8'), capture_output=True, timeout=30)
    err = r.stderr.decode('utf-8', 'replace').strip()
    if r.returncode == 0 and not err:
        return None
    m = re.search(r'line (\d+)', err)
    return 'line %d: bash: %s' % (code.line + (int(m.group(1)) - 1 if m else 0), ' | '.join(err.split('\n'))[:200])


def page_files():
    return sorted(glob.glob(os.path.join(L.LESSONS_DIR, '*', '*.md')))


def page_name(path):
    return os.path.relpath(path, L.LESSONS_DIR).replace(os.sep, '/')


# Shell code that does not parse on purpose: (page, the command line) -> why
NOT_CODE = {
    ('10-identity-and-access/mission.md', "cat > mission10.py <<'PY'"):
        'the page tells the learner to paste the script next and to type PY, so the block stays open',
}


# Packages from outside the standard library that the lessons install. A new one: add its import name here.
PACKAGES = set("""PIL aiosmtpd boto3 botocore bs4 cryptography defusedxml django dkim dns docx elftools graphql gvm jinja2
jsonschema jwt lxml matplotlib mcp mitmproxy mongomock moto oletools openpyxl paho paramiko pefile pycdlib pymodbus pypdf
pytest referencing requests scapy selenium signxml spf stix2 stix2patterns unicorn volatility3 yaml yara""".split())


def own_modules(pages):
    """{module folder: names of the Python files and packages its pages make}. Never a name the standard library has: a
    mention of json.py must not excuse every import from json."""
    out = {}
    for page, text in pages:
        names = re.findall(r'\b(\w+)\.py\b', text) + re.findall(r'\b(\w+)/__init__\.py', text) + re.findall(r'\bmkdir\b.*?\b(\w+)$', text, re.M)
        out.setdefault(page.split('/')[0], set()).update(set(names) - sys.stdlib_module_names)
    return out


def import_problems(code, packages):
    """Imports at any depth that are neither in packages nor in the standard library, and names a library doesn't have."""
    out = []
    for node in ast.walk(ast.parse(code.text)):
        if isinstance(node, ast.Import):
            wanted = [(a.name, []) for a in node.names]
        elif isinstance(node, ast.ImportFrom) and not node.level:
            wanted = [(node.module, [a.name for a in node.names if a.name != '*'])]
        else:
            continue
        for name, parts in wanted:
            top = name.split('.')[0]
            if top in packages:
                continue
            at = 'line %d: ' % (code.line + node.lineno - 1)
            if top not in sys.stdlib_module_names:
                out.append(at + 'imports %s, which is not in the standard library, a known package or a file on the page' % name)
            elif (parts or '.' in name) and os.name != 'nt':   # a few Linux modules don't exist on Windows
                out += [at + '%s has no %s' % (name, x) for x in missing_names(name, parts)]
    return out


# In the standard library on Windows only, so this Linux check can't look them up: whole modules, and names in others
WINDOWS_MODULES = {'winreg', 'winsound', 'msvcrt', '_winapi'}
WINDOWS_NAMES = {'ctypes': {'windll', 'oledll', 'WinDLL', 'OleDLL', 'WinError', 'FormatError', 'GetLastError', 'get_last_error', 'set_last_error', 'WINFUNCTYPE'},
                 'subprocess': {'STARTUPINFO', 'STARTF_USESHOWWINDOW', 'STARTF_USESTDHANDLES', 'SW_HIDE', 'CREATE_NEW_CONSOLE', 'CREATE_NEW_PROCESS_GROUP',
                                'CREATE_NO_WINDOW', 'CREATE_BREAKAWAY_FROM_JOB', 'DETACHED_PROCESS'},
                 'os': {'startfile', 'O_BINARY', 'add_dll_directory'}, 'sys': {'getwindowsversion', 'winver'},
                 'signal': {'CTRL_C_EVENT', 'CTRL_BREAK_EVENT'}}


def missing_names(module, parts):
    if module in WINDOWS_MODULES:
        return []
    parts = [x for x in parts if x not in WINDOWS_NAMES.get(module, ())]
    try:
        m = importlib.import_module(module)
    except ImportError:
        return ['such module']
    out = []
    for x in parts:
        if not hasattr(m, x):
            try:
                importlib.import_module(module + '.' + x)
            except ImportError:
                out.append(x)
    return out


def name_problems(code):
    """Names a whole script uses and never defines, and names a standard module doesn't have (json.laods). Finds a slip in
    code that the test doesn't run, such as a Mission's check()."""
    top = symtable.symtable(code.text, 'page', 'exec')
    defined = {s.get_name() for s in top.get_symbols() if s.is_assigned() or s.is_imported()} | {'__file__', '__name__', '__doc__'}
    used, todo = set(), [top]
    while todo:
        t = todo.pop()
        todo += t.get_children()
        for s in t.get_symbols():
            if t is top or s.is_global():
                if t is not top and s.is_assigned():
                    defined.add(s.get_name())
                elif s.is_referenced():
                    used.add(s.get_name())
    unknown = {n for n in used - defined if not hasattr(builtins, n)}
    tree = ast.parse(code.text)
    imported = {a.asname or a.name: a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names
                if a.name in sys.stdlib_module_names}
    bound = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load)}
    bound |= {n.arg for n in ast.walk(tree) if isinstance(n, ast.arg)}
    out = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and n.id in unknown:
            out.append((n.lineno, '%s is not defined anywhere in the script' % n.id))
        elif (isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id in imported and n.value.id not in bound
              and os.name != 'nt' and missing_names(imported[n.value.id], [n.attr])):
            out.append((n.lineno, '%s has no %s' % (imported[n.value.id], n.attr)))
    return ['line %d: %s' % (code.line + n - 1, what) for n, what in sorted(set(out))]


def parse_problems(pages):
    """(problems, counts, exceptions met) for [(page name, text)]."""
    todo, met, problems = [], set(), []
    for page, text in pages:
        for b in blocks(text):
            bad = relabel(b)
            problems += ['%s %s' % (page, bad)] if bad else []
            todo += [(page, b)] + ([(page, c) for c in embedded(b)] if b.lang == 'bash' else [])
    have_bash = os.name != 'nt' and shutil.which('bash')
    counts = {'python': 0, 'bash': 0}

    def one(item):
        page, c = item
        bad = python_problem(c) if c.lang == 'python' else bash_problem(c) if have_bash else None
        return page, c, bad

    work = [x for x in todo if x[1].lang in counts]
    with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        done = list(pool.map(one, work))
    own = own_modules(pages)
    for page, c, bad in done:
        counts[c.lang] += 1
        if bad:
            known = [k for k in NOT_CODE if k[0] == page and k[1] in c.text.split('\n')]
            met.update(known)
            if not known:
                problems.append('%s %s' % (page, bad))
        elif c.lang == 'python':
            problems += ['%s %s' % (page, x) for x in import_problems(c, PACKAGES | own[page.split('/')[0]])]
    return problems, counts, met


class PrintedCode(unittest.TestCase):
    def test_every_python_and_bash_block_parses(self):
        have_bash = os.name != 'nt' and shutil.which('bash')
        if not have_bash and os.environ.get('CI'):
            need(self, 'bash')
        problems, counts, met = parse_problems([(page_name(p), read(p)) for p in page_files()])
        print('\nprinted code: %d Python pieces parsed, %d bash pieces %s, %d known exception(s)' % (
            counts['python'], counts['bash'], 'parsed' if have_bash else 'NOT CHECKED here (no bash, or Windows; CI checks them)', len(met)))
        self.assertEqual(problems, [], '\n'.join(problems))
        self.assertEqual(met, set(NOT_CODE) if have_bash else set(), 'an exception in NOT_CODE is no longer needed')
        self.assertGreater(counts['python'], 1200, 'the page reader finds far less Python than it did')
        self.assertGreater(counts['bash'], 3400, 'the page reader finds far less bash than it did')

    def test_planted_faults_are_found_at_their_line(self):
        need(self, 'bash')
        page = ('text\n```python\nimport os\nimprt json\n```\n```bash\n# one\nif true; then\n```\n'
                "1. step\n\n    ```bash\n    cat > a.py <<'PY'\n    import os\n    def f(:\n    PY\n    python3 -c \"import os; print('\\$x'\"\n    ```\n"
                "```bash\ncat > ok.txt <<'EOF'\nif this is ( prose\nEOF\npython3 - <<'PY'\nprint(1 << 3)\nPY\n```\n")
        found = parse_problems([('x/y.md', page)])[0]
        self.assertEqual([re.match(r'x/y\.md line (\d+)', p).group(1) for p in found], ['4', '9', '15', '17'], found)

    def test_planted_labels_and_imports_are_found(self):
        def found(text, more=''):
            return parse_problems([('x/y.md', text), ('x/z.md', more)])[0]
        for bad, says in (('```pyhton\nimport os\n```\n', 'the label "pyhton"'), ('```Bash\ntrue\n```\n', 'the label "Bash"'),
                          ('```text\nimport os, json\nprint(1)\n```\n', 'looks like python'), ('```text\n# List it\nsudo ls\n```\n', 'looks like bash'),
                          ('**Linux**\n\n```text\nls -l\n```\n', 'looks like bash'), ('**Windows PowerShell**\n\n```text\ndir\n```\n', 'looks like PowerShell'),
                          ('```\nimport os\nimprt json\n```\n', 'line 3: Python'), ('```bash\ntrue\n', 'never closed'),
                          ('```python\nimport jsno\n```\n', 'line 2: imports jsno'), ('```python\nimport re\nfrom json import dumpss\n```\n', 'line 3: json has no dumpss'),
                          ('```python\nimport os.paht\n```\n', 'os.paht has no such module'), ('```python\nimport fimchek\n```\n', 'imports fimchek')):
            if os.name != 'nt' or 'has no' not in says:
                got = found(bad, 'Save it as `fimcheck.py`.')
                self.assertEqual(len(got), 1, (bad, got))
                self.assertIn(says, got[0])
        self.assertEqual(found('```python\nimport fimcheck, yaml\nfrom os import path\n```\n```text\nfrom 10.0.0.1 port 22\n```\n', 'Save it as `fimcheck.py`.'), [])
        for good in ('**Linux** prints this:\n\n```text\nls: no such file\n```\n', '**Windows PowerShell** prints:\n\n```text\nTrue\n```\n',
                     '```python\nimport winreg, ctypes, subprocess\nfrom winreg import OpenKey\nfrom ctypes import windll\nfrom subprocess import CREATE_NEW_CONSOLE\n```\n'):
            self.assertEqual(found(good), [], good)
        self.assertIn('json has no dumpss', ' '.join(found('```python\nfrom json import dumpss\n```\n', 'Never name a file `json.py`.')))
        self.assertIn('looks like python', ' '.join(found('```text\n\"\"\"Count lines.\"\"\"\nimport sys\n```\n')))
        windows = Code('python', 'import ctypes, subprocess\nprint(ctypes.windll, subprocess.CREATE_NEW_CONSOLE)\n', 1)
        self.assertEqual(name_problems(windows), [])
        names = Code('python', 'import json\ndef f(x):\n    y = [z for z in x]\n    return laod(y)\ndef g():\n    return json.laods(len("1"))\n', 10)
        self.assertEqual(name_problems(names), ['line 13: laod is not defined anywhere in the script'] + (['line 15: json has no laods'] if os.name != 'nt' else []))


# ---------------------------------------------------------------- Mission scripts and their kept originals
# Originals that are not named setup-mission-*: file under tools/lab -> (module, what the page calls it)
OTHER_ORIGINALS = {
    'mission14-reference/live14.py': ('14', 'live14.py'),
    'mission16-reference/recovery16.py': ('16', 'recovery16.py'),
    'mission8-reference/tests/test_contract.py': ('8', 'test_contract.py'),
    'mission8-reference/known_api.py': ('8', 'known_api.py'),
}
# Run in an empty folder, with a fixed seed: file -> (arguments, what else it needs). No root, no network, no namespaces.
# Needs: a program, 'module:NAME' for a Python package, 'file:PATH' for a file (under tools/lab) to put beside it,
# or 'write:PREFIX' for a scratch folder the script makes elsewhere (Mission 28 names /tmp itself).
RUN = {'setup-mission-%s.py' % n: ('make --seed 8 --out state', ()) for n in
       ['0', '8', '10', '11', '12', '13', '14', '15', '16', '18', '19', '20', '21', '22', '23', '25', '26', 'A', 'B']}
RUN.update({
    'setup-mission-6.py': ('make --seed 0 --out state', ()),
    'setup-mission-9.py': ('make --seed 8 --out state', ('openssl',)),
    'setup-mission-17.py': ('make --seed 8 --out state', ('mkfs.ext4', 'debugfs')),
    'setup-mission-24.py': ('make --seed 8 --out state', ('module:yaml',)),
    'setup-mission-27.py': ('make --seed 8 --out state', ('file:data/m27/sp800-53-r5.2.0-subset.json',)),
    'setup-mission-28.py': ('make --seed 8 --out state', ('git', 'write:/tmp/northstar-m28-make-')),
    'setup-mission-C.py': ('pairs', ()),
    'mission14-reference/live14.py': ('make --seed 8 --out state', ()),
    'mission16-reference/recovery16.py': ('make --seed 8 --out recovery', ()),
})
COMPARED_ONLY = {
    'setup-mission-3.sh': 'it needs root and systemd: it writes to /opt and /etc',
    'setup-mission-4.sh': 'it needs network namespaces',
    'setup-mission-5.sh': 'it needs network namespaces',
    'setup-mission-6.sh': 'mission6.py writes it, and it needs network namespaces',
    'mission8-reference/tests/test_contract.py': "it tests the learner's own logtriage.py, which is not on the page",
    'mission8-reference/known_api.py': 'it is a server and runs until it is stopped',
}
NOT_PRINTED = {'setup-mission-6.sh': ('setup-mission-6.py', 'state/setup-mission-6.sh')}   # written by this one's run
RUN_SECONDS = 30
THIRD_PARTY = {'setup-mission-24.py': {'yaml'}}   # a generator may import nothing else from outside the standard library


def originals():
    """{file under tools/lab: (module, name on the page)}"""
    out = dict(OTHER_ORIGINALS)
    for p in glob.glob(os.path.join(LAB, 'setup-mission-*')):
        m = re.fullmatch(r'setup-mission-([0-9A-Z]+)\.(py|sh)', os.path.basename(p))
        if not m:
            raise ValueError('%s: name it setup-mission-<module>.py or .sh' % p)
        out[m.group(0)] = m.group(1), m.group(0) if m.group(2) == 'sh' else 'mission%s.py' % m.group(1)
    return out


def mission_pages():
    """{module: (page name, text)}"""
    out = {}
    for p in page_files():
        if os.path.basename(p) == L.MISSION_FILE:
            n = page_name(p).split('-')[0]
            out[n.lstrip('0') or '0'] = page_name(p), read(p)
    return out


def page_programs(text):
    """The whole scripts a page prints for the learner to save, in a block of their own or in a here-document."""
    found = []
    for b in blocks(text):
        shell = b.lang in ('', 'bash', 'sh') and not b.text.startswith('#!')   # what a saved script writes is part of it
        found += embedded(b) if shell else []
        found += [] if b.lang in ('bash', 'sh') and not b.text.startswith('#!') else [b]
    return [c for c in found if c.text.startswith('#!') or "add_parser('make'" in c.text
            or re.match(r'"""\w+\.py: ', c.text)]


def first_difference(a, b):
    x, y = a.split('\n'), b.split('\n')
    for i in range(max(len(x), len(y))):
        if x[i:i + 1] != y[i:i + 1]:
            return i, (x[i:i + 1] or ['(nothing)'])[0], (y[i:i + 1] or ['(nothing)'])[0]


def match_scripts(pages, kept):
    """Pairs each script on a Mission page with its original. pages: {module: (name, text)}; kept: {file: (module, name,
    text)}. Returns ({file: Code}, problems)."""
    pairs, problems = {}, []
    for module, (page, text) in sorted(pages.items()):
        mine = {f: k for f, k in kept.items() if k[0] == module and f not in NOT_PRINTED}
        left = page_programs(text)
        for f, (_, _, body) in sorted(mine.items()):
            same = [c for c in left if c.text == body]
            if same:
                pairs[f] = same[0]
                left.remove(same[0])
        for f, (_, name, body) in sorted(mine.items()):
            if f in pairs:
                continue
            def common(c):
                return len(set(c.text.split('\n')) & set(body.split('\n')))
            near = max(left, key=common, default=None)
            if near is None or common(near) < len(set(body.split('\n'))) / 2:
                problems.append('Mission %s: no block on %s is the kept original tools/lab/%s' % (module, page, f))
                continue
            left.remove(near)
            pairs[f] = near
            i, a, b = first_difference(near.text, body)
            problems.append('Mission %s: %s line %d differs from tools/lab/%s line %d:\n    page:     %s\n    original: %s'
                            % (module, page, near.line + i, f, i + 1, a[:150], b[:150]))
        for c in left:
            problems.append('Mission %s: %s line %d prints a script with no kept original in tools/lab: %s'
                            % (module, page, c.line, ' '.join(c.text.split('\n')[:2])[:120]))
        names = {k[1] for k in mine.values()}
        for name in sorted(set(re.findall(r'\bmission%s\.py\b|\bsetup-mission-%s\.sh\b' % (module, module), text))):
            if name not in names and name not in NOT_PRINTED:
                problems.append('Mission %s: %s names %s, and tools/lab keeps no original of it' % (module, page, name))
    for f, (module, _, _) in sorted(kept.items()):
        if module not in pages:
            problems.append('tools/lab/%s: there is no Mission %s' % (f, module))
    return pairs, problems


def missing_need(needs):
    """Why a script on the list RUN cannot run here, or None."""
    if os.name == 'nt':
        return 'Mission scripts run in Linux; CI runs it'
    for n in needs:
        if n.startswith('module:'):
            r = subprocess.run([sys.executable, '-I', '-c', 'import ' + n[7:]], capture_output=True)
            if r.returncode:
                return 'no Python package %s here' % n[7:]
        elif ':' not in n and not shutil.which(n, path=SEARCH):
            return 'no %s here' % n
    return None


def run_script(code, name, args, needs, seconds=RUN_SECONDS):
    """Runs page code in a new folder, watched by confine.py. Returns (problem or None, {path: bytes} written). The
    folder is deleted, and so is every process the script left behind."""
    top, p = tempfile.mkdtemp(prefix='northstar-content-', dir=os.path.expanduser('~')), None
    try:
        work = os.path.join(top, 'work')
        os.makedirs(work)
        with open(os.path.join(work, name), 'w', encoding='utf-8', newline='\n') as f:
            f.write(code.text)
        for n in needs:
            if n.startswith('file:'):
                shutil.copy(os.path.join(LAB, *n[5:].split('/')), work)
        before = set(os.listdir(work))
        env = {'PATH': SEARCH, 'HOME': top, 'TMPDIR': top, 'LC_ALL': 'C.UTF-8', 'TZ': 'UTC'}
        programs = ','.join(n for n in needs if ':' not in n)
        p = subprocess.Popen([sys.executable, '-I', '-B', os.path.join(HERE, 'confine.py'),
                              ':'.join([top] + [n[6:] for n in needs if n.startswith('write:')]), programs, name] + args.split(), cwd=work, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            out = p.communicate(timeout=seconds)[0].decode('utf-8', 'replace')
        except subprocess.TimeoutExpired:
            kill_group(p)
            try:
                p.communicate(timeout=5)
            except subprocess.TimeoutExpired:   # a process that left the group still holds the output open
                p.stdout.close()
            return 'line %d: %s %s was still running after %s seconds' % (code.line, name, args, seconds), {}
        if p.returncode:
            at = re.findall(r'File "[^"]*%s", line (\d+)' % re.escape(name), out)
            return 'line %d: %s %s ended with exit code %d: %s' % (
                code.line + int(at[-1]) - 1 if at else code.line, name, args, p.returncode,
                (out.strip().split('\n') or [''])[-1][:200]), {}
        files = {}
        for d, _, names in os.walk(work):
            for n in names:
                rel = os.path.relpath(os.path.join(d, n), work).replace(os.sep, '/')
                if rel.split('/')[0] not in before:
                    with open(os.path.join(d, n), 'rb') as f:
                        files[rel] = f.read()
        if '--out' in args and not files:
            return 'line %d: %s %s wrote no file' % (code.line, name, args), {}
        return (None if out.strip() else 'line %d: %s %s printed nothing' % (code.line, name, args)), files
    finally:
        kill_group(p)   # also after a pass: a server it left running would outlive the test
        shutil.rmtree(top, ignore_errors=True)


def kill_group(p):
    try:
        if p:
            os.killpg(p.pid, signal.SIGKILL)   # the script and everything it started
    except (ProcessLookupError, PermissionError):
        pass


class MissionScripts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pages = mission_pages()
        cls.kept = {f: k + (read(os.path.join(LAB, *f.split('/'))),) for f, k in originals().items()}
        cls.pairs, cls.problems = match_scripts(cls.pages, cls.kept)

    def where(self, f, problem):
        return 'Mission %s: %s %s' % (self.kept[f][0], self.pages[self.kept[f][0]][0], problem)

    def test_1_pages_and_originals_are_the_same(self):
        self.assertEqual(self.problems, [], '\n' + '\n'.join(self.problems))

    def test_2_every_original_is_on_one_list(self):
        for f in self.kept:
            self.assertEqual((f in RUN) + (f in COMPARED_ONLY), 1, '%s: put it in RUN or in COMPARED_ONLY, with the reason' % f)
        self.assertEqual(sorted(set(RUN) | set(COMPARED_ONLY)), sorted(self.kept), 'a list names a script that is gone')

    def test_3_scripts_parse_and_name_what_exists(self):
        bad = []
        for f, code in sorted(self.pairs.items()):
            if f.endswith('.py'):
                p = python_problem(code)
                bad += [self.where(f, x) for x in ([p] if p else import_problems(code, THIRD_PARTY.get(f, set())) + name_problems(code))]
            elif os.name != 'nt' and shutil.which('bash'):
                p = bash_problem(code)
                bad += [self.where(f, p)] if p else []
        self.assertEqual(bad, [], '\n' + '\n'.join(bad))

    def test_4_scripts_on_the_list_run(self):
        wrote, bad, report = {}, [], []
        jobs = {f: RUN[f] for f in self.pairs if f in RUN}
        why = {f: missing_need(needs) for f, (_, needs) in jobs.items()}
        if os.environ.get('CI'):   # a skipped run there would look like a passed one
            self.assertEqual({f: w for f, w in why.items() if w}, {}, 'the CI runner lacks something a Mission script needs')
        with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
            runs = {f: pool.submit(run_script, self.pairs[f], self.kept[f][1], a, n) for f, (a, n) in jobs.items() if not why[f]}
            for f, r in runs.items():
                problem, wrote[f] = r.result()
                bad += [self.where(f, problem)] if problem else []
        for f in sorted(self.kept, key=lambda f: (not self.kept[f][0].isdigit(), self.kept[f][0].zfill(2), f)):
            done = ('run, make only (%s)' % RUN[f][0] if f in runs and RUN[f][0].startswith('make') else
                    'run (%s)' % RUN[f][0] if f in runs else
                    'compared only: ' + (why.get(f) or COMPARED_ONLY.get(f) or 'the page does not print it'))
            report.append('  Mission %-2s %-42s %s' % (self.kept[f][0], f, done))
        print('\nMission scripts:\n' + '\n'.join(report))
        self.assertEqual(bad, [], '\n' + '\n'.join(bad))
        for f, (maker, path) in NOT_PRINTED.items():
            if maker in runs and wrote[maker]:
                self.assertEqual(wrote[maker].get(path, b'').decode('utf-8'), self.kept[f][2],
                                 'tools/lab/%s is not what tools/lab/%s writes' % (f, maker))

    def test_5_the_checks_find_planted_faults(self):
        good = '#!/usr/bin/env python3\n"""Mission 90"""\nimport argparse, json\nprint(json.dumps([1, 2]))\n'
        def page(body, more=''):
            return {'90': ('90-x/mission.md', 'Save it as `mission90.py`.\n\n```python\n' + body + '```\n' + more)}
        kept = {'setup-mission-90.py': ('90', 'mission90.py', good)}
        pairs, problems = match_scripts(page(good), kept)
        self.assertEqual(problems, [])
        self.assertEqual(run_or_skip(pairs['setup-mission-90.py']), None)
        # a misspelled word and a changed comma: the page line is named
        for old, new in (('import argparse', 'imprt argparse'), ('[1, 2]', '[1; 2]')):
            pairs, problems = match_scripts(page(good.replace(old, new)), kept)
            line = 6 if old.startswith('import') else 7
            self.assertEqual(len(problems), 1, problems)
            self.assertIn('Mission 90: 90-x/mission.md line %d differs' % line, problems[0])
            self.assertIn('line %d: Python:' % line, python_problem(pairs['setup-mission-90.py']))
        # the same fault on the page and in the original
        for bad, line in (('import argparse, jsno', 6), ('import argparse, json\njson.nothing()', 7)):
            body = good.replace('import argparse, json', bad)
            pairs, problems = match_scripts(page(body), {'setup-mission-90.py': ('90', 'mission90.py', body)})
            self.assertEqual(problems, [])
            code = pairs['setup-mission-90.py']
            if 'jsno' in bad:
                self.assertEqual(import_problems(code, set()), ['line 6: imports jsno, which is not in the standard library, a known package or a file on the page'])
            if os.name != 'nt':
                self.assertIn('line %d: mission90.py  ended with exit code 1' % line, run_script(code, 'mission90.py', '', ())[0])
        # no original, no page block, a second script
        self.assertIn('prints a script with no kept original', match_scripts(page(good), {})[1][0])
        self.assertIn('no block on 90-x/mission.md is the kept original', match_scripts({'90': ('90-x/mission.md', 'text')}, kept)[1][0])
        self.assertIn('line 10 prints a script with no kept original',
                      match_scripts(page(good, '```bash\n#!/usr/bin/env bash\ntrue\n```\n'), kept)[1][0])
        # a script that hangs, with a child of its own, is stopped
        if os.name != 'nt':
            hang = Code('python', 'import subprocess, sys\nsubprocess.run([sys.executable, "-c", "import time; time.sleep(60)"])\n', 5)
            self.assertIn('still running after 1 seconds', run_script(hang, 'mission90.py', '', (), seconds=1)[0])

    def test_6_a_script_that_leaves_its_folder_is_stopped(self):
        if os.name == 'nt':
            self.skipTest('Mission scripts run in Linux; CI runs it')
        out = os.path.join(os.path.expanduser('~'), 'northstar-content-escape')
        for body, says in (('open(%r, "w")' % out, 'open outside its folder'), ('import os; os.mkdir(%r)' % out, 'os.mkdir outside'),
                           ('import os\ntry:\n    os.remove("/etc/northstar-none")\nexcept OSError:\n    pass', 'os.remove outside'),
                           ('import pathlib; pathlib.Path("../../x").write_text("x")', 'open outside'),
                           ('import socket; socket.create_connection(("192.0.2.1", 80), 1)', 'beyond this computer'),
                           ('import socket; socket.getaddrinfo("example.com", 80)', 'beyond this computer'),
                           ('import sqlite3; sqlite3.connect(%r)' % out, 'open outside'), ('import sqlite3; sqlite3.connect("file://%s?mode=rwc", uri=True)' % out, 'open outside'),
                           ('import subprocess; subprocess.run(["touch", "x"])', 'not on the list of programs')):
            problem = run_script(Code('python', '# one\n# two\n' + body + '\nprint("done")\n', 11), 'mission90.py', '', ())[0]
            self.assertIn('exit code 97', problem or 'passed', body)
            self.assertIn('line %d: ' % (15 if 'try:' in body else 13), problem)   # the page line of the call, not the first one
            self.assertIn(says, problem)
        self.assertFalse(os.path.exists(out))
        fine = ('import os, socket, subprocess, sys, tempfile, shutil\ns = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen()\n'
                'socket.create_connection(s.getsockname(), 1)\nd = tempfile.mkdtemp(); open(d + "/x", "w").close(); shutil.rmtree(d)\n'
                'open(os.devnull, "w").close()\nimport sqlite3; sqlite3.connect("a.db").close(); sqlite3.connect(":memory:").close()\nc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n'
                'open("pid", "w").write(str(c.pid))\nprint("done")\n')
        problem, files = run_script(Code('python', fine, 1), 'mission90.py', '', ())
        self.assertIsNone(problem)
        state = '/proc/%s/stat' % files['pid'].decode()   # the child it left behind is gone (or a zombie that waits for init)
        for _ in range(50):
            left = os.path.exists(state) and read(state).rsplit(')', 1)[1].split()[0] != 'Z'
            if not left:
                break
            time.sleep(0.05)
        self.assertFalse(left, 'a process the script started outlived its run')


def run_or_skip(code):
    return None if os.name == 'nt' else run_script(code, 'mission90.py', '', ())[0]


# ---------------------------------------------------------------- MF-272 (a): Lesson 1.3, page answers against quiz key
def lesson_path(slug):
    for rel in L.lesson_files():
        if re.search(r'/\d\d-\d\d-%s\.md$|/[A-C]-\d\d-%s\.md$' % (slug, slug), '/' + rel):
            return os.path.join(L.LESSONS_DIR, rel)
    raise AssertionError('no lesson ' + slug)


NOT_COUNTED = re.compile(r"\b(?:not|no|never|neither|nor|nothing|leave|ignore|except|excluding|excluded|irrelevant|unrelated)\b|n't\b", re.I)


def sentences(text):
    return re.split(r'(?<=[.!?])\s+', text.strip())


def left_out(sentence):
    """Says that its controls don't count. Only the part before a colon, or before ", not", decides."""
    return bool(NOT_COUNTED.search(re.split(r'[:;]|, not\b', sentence)[0]))


def counted_controls(text):
    """The controls (A to G) a piece of a worked answer counts: those it names, without those in a sentence with a word
    from NOT_COUNTED ("G doesn't count here", "Leave G out")."""
    return {x for s in sentences(text) if not left_out(s) for x in letters(s)}


def as_read(text):
    """How counted_controls understood each sentence that names a control, for the message."""
    return ''.join('\n      %s: "%s"' % ('does not count ' + ', '.join(sorted(letters(s))) if left_out(s) else
                                         'counts ' + ', '.join(sorted(letters(s))), s) for s in sentences(text) if letters(s))


UNDERSTOOD = '\n      (a sentence with not, n\'t, no, never, nothing, leave, ignore, except, excluded, irrelevant or unrelated takes its controls out)'


def letters(text):
    return set(re.findall(r'\b[B-G]\b|\bA\b(?! [a-z]+ (?:control|sign|stranger|scientist)\b)', text))


def controls_problems(answers, quiz):
    """Lesson 1.3's Try it answers (page text) against the quiz key: classification, layers, and the fact that breaks duties."""
    bad = []
    rows = re.findall(r'^\| ([A-G])(?:, "([^"]+)")? \| (\w+) \| (\w+) \|', answers, re.M)
    part = {k.split(':')[0]: v for k, v in quiz['tryit'].items()}
    for letter, said, category, kind in rows:
        q = [x for x in part['Part 1'] if x['prompt'].startswith('Control %s,' % letter) and said in x['prompt']]
        if len(q) != 1:
            bad.append('control %s %s: %d quiz questions' % (letter, said, len(q)))
        elif q[0]['options'][q[0]['answer']].lower() != ('%s, %s' % (category, kind)).lower():
            bad.append('control %s %s: the page says %s, %s; the quiz key says %s' % (letter, said, category, kind, q[0]['options'][q[0]['answer']]))
    if {r[0] for r in rows} != set('ABCDEFG'):
        bad.append('the answer table on the page has rows for %s only' % sorted({r[0] for r in rows}))
    two = re.search(r'^Part 2\. (.*)$', answers, re.M)
    pieces = dict(re.findall(r'\(([a-d])\) (.*?)(?= \([b-d]\) |$)', two.group(1))) if two else {}
    for k in 'ab':
        q = [x for x in part['Part 2'] if x['prompt'].startswith('(%s)' % k)]
        if k not in pieces or len(q) != 1:
            bad.append('Part 2 (%s): not found on the page or in the quiz' % k)
            continue
        page, key = counted_controls(pieces[k]), letters(q[0]['options'][q[0]['answer']])
        if not page or page != key:
            bad.append('Part 2 (%s): the page counts %s; the quiz key says %s. The page, as read here:%s%s' % (
                k, ', '.join(sorted(page)) or 'none', q[0]['options'][q[0]['answer']], as_read(pieces[k]), UNDERSTOOD))
        if counted_controls(q[0]['explanation']) != page:
            bad.append('Part 2 (%s): the page counts %s; the quiz explanation counts %s. The explanation, as read here:%s%s' % (
                k, ', '.join(sorted(page)) or 'none', ', '.join(sorted(counted_controls(q[0]['explanation']))) or 'none', as_read(q[0]['explanation']), UNDERSTOOD))
    for k in 'cd':
        q = [x for x in part['Part 2'] if x['prompt'].startswith('(%s)' % k)]
        if k not in pieces or len(q) != 1:
            bad.append('Part 2 (%s): not found on the page or in the quiz' % k)
            continue
        key = q[0]['options'][q[0]['answer']]
        if k == 'c':   # which control would notice: the first sentence names it, or says that none does
            first = sentences(pieces[k])[0]
            page = 'none' if re.match(r'(?:Nothing|None|No (?:control|one|layer))\b', first) else ', '.join(sorted(letters(first)))
            said = 'none' if re.match(r'(?:None|Nothing)\b', key) else ', '.join(sorted(letters(key)))
        else:          # the type of the missing control: the word in bold
            first = ' '.join(re.findall(r'[^.]*\*\*[^.]*\.', pieces[k])) or pieces[k]
            page, said = ', '.join(re.findall(r'\*\*(\w+)\*\*', first)).lower(), key.lower()
        if not page or page != said:
            bad.append('Part 2 (%s): the page says "%s", read as: %s; the quiz key says "%s", read as: %s' % (k, first, page or 'nothing understood', key, said))
    fact = re.search(r'^Part 3\. \*\*(Fact \d)\.\*\*', answers, re.M)
    key = part['Part 3'][0]['options'][part['Part 3'][0]['answer']]
    if not fact or fact.group(1) != key:
        bad.append('Part 3: the page says %s; the quiz key says %s' % (fact and fact.group(1), key))
    return bad


# ---------------------------------------------------------------- MF-272 (b): Lesson 26.11, Refs.java
# What Ghidra knows about parts of the lesson's two programs, in the form fixtures/ghidra-stub.txt reads. The addresses
# are the ones on the page (objdump listing and expected output).
BLOCKS = ('block Headers 140000000 400 -;block .text 140001000 7000 x;block .data 140008000 1000 -;'
          'block .pdata 14000a000 1000 -;block .idata 14000d000 1000 -').split(';')


def an_import(name, library, slot, thunk):
    return ['import %s %s' % (name, library), 'func %s %s %x thunk' % (name, thunk, int(thunk, 16) + 5),
            'ref %s EXTERNAL:%s DATA' % (slot, name), 'ins %s JMP qword ptr [0x%s]' % (thunk, slot),
            'ref %s EXTERNAL:%s COMPUTED_JUMP' % (thunk, name)]


CALLS_TRAIN = (BLOCKS + an_import('Sleep', 'KERNEL32.DLL', '14000d238', '140007b30')
               + an_import('GetTickCount64', 'KERNEL32.DLL', '14000d208', '140007b60')
               + an_import('GetACP', 'KERNEL32.DLL', '14000d1f0', '140007b78')
               + an_import('GetCurrentProcessId', 'KERNEL32.DLL', '14000d1f8', '140007b70')
               + '''func __tmainCRTStartup 140001180 1400014a0 -
func main 1400014d0 140001540 -
func dtoa_lock 140006640 1400066f0 -
ins 1400011a8 MOV R12,qword ptr [0x14000d238]
ref 1400011a8 14000d238 READ
ins 1400011ce CALL R12
ref 1400011ce EXTERNAL:Sleep COMPUTED_CALL
ins 1400014db CALL qword ptr [0x14000d208]
ref 1400014db EXTERNAL:GetTickCount64 COMPUTED_CALL
ins 1400014e9 MOV RSI,qword ptr [0x14000d238]
ref 1400014e9 14000d238 READ
ins 1400014f0 CALL RSI
ref 1400014f0 EXTERNAL:Sleep COMPUTED_CALL
ins 1400014f2 CALL 0x140007b78
ref 1400014f2 140007b78 UNCONDITIONAL_CALL
ins 14000150a CALL RSI
ref 14000150a EXTERNAL:Sleep COMPUTED_CALL
ins 14000150c MOV RCX,qword ptr [0x14000d1f8]
ref 14000150c 14000d1f8 READ
ins 140006667 MOV RBX,qword ptr [0x14000d238]
ref 140006667 14000d238 READ
ins 140006675 CALL RBX
ref 140006675 EXTERNAL:Sleep COMPUTED_CALL'''.split('\n'))
INJECT_TRAIN = (BLOCKS + an_import('WriteProcessMemory', 'KERNEL32.DLL', '14000d2f0', '140007b40')
                + an_import('SetWindowsHookExA', 'USER32.DLL', '14000d418', '140001568')
                + '''func main 1400014c8 140001560 -
func printf 140001480 1400014c0 -
ptr 140008058 140007b40
ref 140008058 140007b40 DATA
ptr 1400080d0 140001568
ref 1400080d0 140001568 DATA
ref 14000a06c 140001480 DATA
ins 140001520 CALL 0x140001480
ref 140001520 140001480 UNCONDITIONAL_CALL
ins 14000153c CALL 0x140001480
ref 14000153c 140001480 UNCONDITIONAL_CALL'''.split('\n'))
# Made-up places for the parts of Refs.java that the lesson's two programs don't reach; what each must print is beside it
OTHER_PLACES = (BLOCKS + an_import('Beep', 'KERNEL32.DLL', '14000d300', '140007b00') + '''func helper 140002000 1400020ff -
func caller 140003000 1400030ff -
ptr 140008200 140002000
ref EXTERNAL:Entry 140002000 EXTERNAL
ins 140003010 JMP 0x140002000
ref 140003010 140002000 UNCONDITIONAL_JUMP
ins 140002080 JMP 0x140002000
ref 140002080 140002000 UNCONDITIONAL_JUMP
ins 140005000 JMP 0x140002000
ref 140005000 140002000 UNCONDITIONAL_JUMP
bytes 140006000 ff15fa720000
bytes 140006100 ff25fa710000'''.split('\n'))
OTHER_LINES = [
    ('helper', r'140008200 .*bytes match its address', 'search(): an address stored as plain bytes that Ghidra did not mark'),
    ('helper', r'EXTERNAL:Entry .*export or entry point', 'the export line: code outside the file can call it'),
    ('helper', r'140003010 in caller .*CALL \(a jump that works as one\)', 'the tail call line: a jump from another function'),
    ('helper', r'140002080 in helper .*not a call', 'a jump back to its own start'),
    ('helper', r'140005000 \(no function\) .*jump outside any function', 'a jump outside any function'),
    ('helper', r'calls listed: 1\.', 'the count of calls'),
    ('Beep', r"140006000 \(no function\) \| call through the slot in code that Ghidra didn't read", 'searchCode(): a call in code that Ghidra did not read'),
    ('Beep', r"140006100 \(no function\) \| jump through the slot in code that Ghidra didn't read", 'searchCode(): a jump in code that Ghidra did not read'),
]
STUB = os.path.join(HERE, 'fixtures', 'ghidra-stub.txt')


def facts_text(facts):
    """Tabs between the fields; only an instruction's text may hold spaces."""
    return ''.join('\t'.join(f.split(' ', 2 if f.startswith('ins ') else -1)) + '\n' for f in facts)


class RefsPage:
    """Refs.java and the outputs on the page of Lesson 26.11."""

    def __init__(self):
        text = read(lesson_path('anti-analysis-shellcode-and-the-kernel'))
        bs = blocks(text)
        self.script, self.outputs, self.calls_train = None, '', None
        for i, b in enumerate(bs):
            for c in embedded(b) if b.lang == 'bash' else []:
                if re.search(r'>\s*\S*\bRefs\.java\b', c.command):
                    self.script = c.text
                if re.search(r'>\s*\S*\bcalls-train\.c\b', c.command):
                    self.calls_train = c.text
            if b.lang == 'bash' and 'Refs.java' in b.text and i + 1 < len(bs):
                self.outputs += bs[i + 1].text

    def expected(self, name):
        """The part of the printed output that is about one function."""
        m = re.search(r'^%s: .*\n(?:  .*\n)*' % re.escape(name), self.outputs, re.M)
        return m.group(0) if m else None


def run_refs(script, runs):
    """Compiles the page's Refs.java with the stand-ins and runs it on each (facts, names). Returns the outputs."""
    top = tempfile.mkdtemp(prefix='northstar-refs-', dir=os.path.expanduser('~'))
    try:
        files = []
        for m in re.finditer(r'^=== (\S+)\n(.*?)(?=^=== |\Z)', read(STUB), re.M | re.S):
            files.append(os.path.join(top, *m.group(1).split('/')))
            os.makedirs(os.path.dirname(files[-1]), exist_ok=True)
            with open(files[-1], 'w', encoding='utf-8') as f:
                f.write(m.group(2))
        files.append(os.path.join(top, 'Refs.java'))
        with open(files[-1], 'w', encoding='utf-8') as f:
            f.write(script)
        r = subprocess.run(['javac', '-encoding', 'UTF-8', '-nowarn', '-d', os.path.join(top, 'out')] + files,
                           capture_output=True, text=True, timeout=120)
        if r.returncode:
            raise AssertionError('Refs.java of Lesson 26.11 does not compile with fixtures/ghidra-stub.txt (if it uses a '
                                 'new Ghidra class or method, add it there):\n' + r.stderr[-1500:])
        outs = []
        for k, (facts, names) in enumerate(runs):
            at, res = os.path.join(top, 'facts%d.txt' % k), os.path.join(top, 'result%d.txt' % k)
            with open(at, 'w', encoding='utf-8') as f:
                f.write(facts_text(facts))
            r = subprocess.run(['java', '-XX:TieredStopAtLevel=1', '-cp', os.path.join(top, 'out'), 'RunRefs', at, res] + names,
                               capture_output=True, text=True, timeout=60)
            if r.returncode:
                raise AssertionError('Refs.java of Lesson 26.11 stopped with an error:\n' + r.stderr[-1500:])
            outs.append(read(res))
        return outs
    finally:
        shutil.rmtree(top, ignore_errors=True)


# ---------------------------------------------------------------- MF-272 (c): course paths in the range scripts
RANGE_TEXT = ('.ps1', '.sh', '.py', '.txt', '.md')
# Names of things in the course folder, and the older form with a number in front (02_Capstones)
TOP = r'(?:\d\d_[A-Z]\w*|_authoring|Capstones|Lessons|Reference_Library|Lab_Toolkit|My_Work|App|assets)'
STEP = r'(?:[\\/][\w.-]+)'
NAMED = re.compile(r'(?<![\w.-])(%s%s+)' % (TOP, STEP))
MADE_BY_RELEASE = {'pack.nsk', 'report-template.md', 'README.txt'}   # build.py writes them beside the shipped scripts


LIT = r"""(?:'([^'\n]*)'|"([^"$`\n]*)")"""
# Uses of $Course, $Here and $C that build no path: how the script finds the course folder
NO_PATH = ('$Course = if ($UsePack) { Split-Path $Here -Parent } else { $c = $Here; while ($c',)
# The bare folder in a test or in a message: (what stands before it, what stands after it)
BARE = {'.ps1': [(r'(?i)(?:-not|!)\s*"?$|\bif\s*\(\s*"?$|\bTest-Path\s+(?:-(?:Literal)?Path\s+)?"?$', r'"?\s*(?:\)|;|\}|$|-(?:and|or|eq|ne|PathType)\b)'),
                 (r'(?i)(?:^|[;{(]|\s)(?:Log|Fail|throw|Write-\w+)\s+\(?"[^"]*$', r'[^\\/]|$')],
        '.sh': [(r'(?:\[\[?|\btest)\s+(?:!\s+)?(?:-\w\s+)?"?$', r'\}?"?\s*(?:\]|;|&|\||=|!=|$)'),
                (r'(?:^|[;&|{(]|\s)(?:echo|printf|die|sec|log)\s+"[^"]*$', r'[^/]|$')]}


def literals(text):
    return [a or b for a, b in re.findall(LIT, text)]


def values_of(name, text, at):
    """The texts a variable can hold at a place: from the nearest assignment or loop before it. None if it isn't plain text."""
    best = None
    for m in re.finditer(r"""(?i)(?:^|[\s;{(])\$?%s\s*=\s*([^\n]*)|foreach\s*\(\s*\$%s\s+in\s+([^\n]*)|\bfor\s+%s\s+in\s+([^\n;]*)""" % ((name,) * 3), text[:at], re.M):
        best = m
    if not best:
        return None
    if best.group(1) is not None:
        m = re.match(r"""%s(?=\s*(?:[;})#]|$))|([\w.\\/-]+)(?=\s*(?:[;#]|$))""" % LIT, best.group(1))
        return [m.group(1) or m.group(2) or m.group(3)] if m else None
    if best.group(2) is not None:
        m = re.match(r'%s(?:\s*,\s*%s)*(?=\s*\))' % (LIT, LIT), best.group(2))
        return literals(m.group(0)) if m else None
    words = [w.strip('"\'') for w in best.group(3).split()]
    return words if words and not [w for w in words if re.search(r'[$*`(]', w)] else None


def without_comments(text):
    """Blanks comments and keeps every position, so a path in a comment is read by NAMED only."""
    def line(s):
        for m in re.finditer(r'(?:^|(?<=\s))#', s):
            if s[:m.start()].count("'") % 2 == 0 and s[:m.start()].count('"') % 2 == 0:
                return s[:m.start()] + ' ' * (len(s) - m.start())
        return s
    return '\n'.join(line(s) for s in text.split('\n'))


def tail_of(rest, text, at):
    """What follows a root and a slash: ([paths], is it only the beginning of a path), or None when it can't be read."""
    m = re.match(r'[\w.\\/-]*', rest)
    path, more = m.group(0), rest[m.end():]
    if not path.strip('/\\') and not more.startswith('$'):
        return None
    if not more.startswith(('$', '`', '{', '*', '?')):
        return [path], False
    v = re.match(r'\$\{?(\w+)\}?([\w.\\/-]*)(?![$`{*?([])', more)
    values = values_of(v.group(1), text, at) if v else None
    return ([path + x + v.group(2) for x in values], False) if values else None


def ps_use(before, after, text, at):
    """What a PowerShell file builds from $Course or $Here at one place. The same answer as tail_of."""
    after = re.sub(r'^\s+-(?:ChildPath|AdditionalChildPath)(?=\s)', '', after)
    if re.search(r'(?i)\bJoin-Path\s+(?:-(?:Literal)?Path\s+)?"?$', before):
        m = re.match(r'"?((?:\s+%s)+)' % LIT, after)
        if m:
            return ['/'.join(literals(m.group(1)))], False
        m = re.match(r'"?\s+\(\s*%s\s*(\+|\))' % LIT, after)
        if m:
            return [m.group(1) or m.group(2)], m.group(3) == '+'
        m = re.match(r'"?\s+\$(\w+)(?![\w\\/.(\[])', after)
        values = values_of(m.group(1), text, at) if m else None
        return (values, False) if values else None
    if re.search(r'(?i)\bCombine\(\s*$', before):
        m = re.match(r'((?:\s*,\s*%s)+)\s*\)' % LIT, after)
        return (['/'.join(literals(m.group(1)))], False) if m else None
    m = re.match(r'"?\s*\+\s*%s\s*(\+?)' % LIT, after)
    if m:
        return [(m.group(1) or m.group(2))], bool(m.group(3))
    m = re.search(r'%s\s*-f\s*$' % LIT, before)
    if m:
        form = m.group(1) or m.group(2)
        return ([form.split('{0}', 1)[1]], False) if form.startswith('{0}') and '{' not in form[3:] else None
    return tail_of(after[1:], text, at) if after[:1] in ('\\', '/') else None


def tidy(text, kind):
    """The text with the variable names and the nested ways to build a path written in one form."""
    if kind == '.ps1':
        text = without_comments(text)
        text = re.sub(r'(?i)\$\(\s*\$(course|here|psscriptroot)\s*\)|\$\{(?:\w+:)?(course|here|psscriptroot)\}|\$(?:script:|global:|local:)?(course|here|psscriptroot)\b',
                      lambda m: '$' + {'course': 'Course'}.get((m.group(1) or m.group(2) or m.group(3)).lower(), 'Here'), text)
        text = text.replace('$Here = $Here', '')   # it said $Here = $PSScriptRoot
        again = True
        while again:   # Join-Path (Join-Path $Course 'a') 'b'
            text, again = re.subn(r"""(?i)\(\s*Join-Path\s+(?:-Path\s+)?\$(Course|Here)\s+(?:-ChildPath\s+)?%s\s*\)(?=\s+(?:-ChildPath\s+)?['"])(\s+-ChildPath)?""" % LIT,
                                  lambda m: "$%s '%s'" % (m.group(1), m.group(2) or m.group(3)), text)
        # $p = Join-Path $Course 'a' makes $p a root of its own
        for m in list(re.finditer(r"""(?im)\$(\w+)\s*=\s*Join-Path\s+(?:-Path\s+)?\$(Course|Here)\s+(?:-ChildPath\s+)?%s\s*(?=[;#}]|$)""" % LIT, text)):
            text = text[:m.end()] + re.sub(r"(?i)(Join-Path\s+(?:-Path\s+)?)\$%s(?=\s)" % m.group(1),
                                           lambda k: "%s$%s '%s'" % (k.group(1), m.group(2), m.group(3) or m.group(4)), text[m.end():])
    elif kind == '.sh':
        text = without_comments(text).replace('${C}', '$C').replace('"$C"/', '$C/')
        for name, path in re.findall(r'^\s*(\w+)=["\']?\$C/([\w./-]+)["\']?\s*$', text, re.M):   # L=$C/_authoring/lessons
            text = re.sub(r'"\$(?:%s|\{%s\})"(?=/)|\$(?:%s\b|\{%s\})' % ((name,) * 4), lambda m: '$C/' + path, text)
    return text


def rooted_paths(text, kind):
    """Everything a script puts behind the course folder ($Course, $C) or its own folder ($Here): [(line, root, path, is
    it only a beginning)], and [(line, text)] for each use that can't be read."""
    found, unread = [], []
    if kind not in ('.ps1', '.sh'):
        return found, unread
    original, text = text.split('\n'), tidy(text, kind)
    if kind == '.sh' and not re.search(r'^\s*C=', text, re.M):
        return found, unread   # no course folder in this script
    for m in re.finditer(r'\$(Course|Here)\b' if kind == '.ps1' else r'\$\{?(C)\b', text):
        line = text.count('\n', 0, m.start())
        begin, end = text.rfind('\n', 0, m.start()) + 1, (text + '\n').index('\n', m.end())
        before, after = text[begin:m.start()], text[m.end():end]
        if kind == '.ps1':
            got = ps_use(before, after, text, m.start())
        else:
            got = tail_of(after[1:], text, m.start()) if after.startswith('/') else None
        if got:
            found += [(line + 1, m.group(1), p.replace('\\', '/').strip('/'), got[1] or p.endswith(('/', '\\'))) for p in got[0]]
        elif not [x for x in NO_PATH if x in original[line]] and not [
                1 for b, a in BARE[kind] if re.search(b, before) and re.match(a, after)]:
            unread.append((line + 1, original[line].strip()[:140]))
    return found, unread


def named_paths(text, kind):
    """(line, path) for every course path a range file names, whatever the slash, comments included."""
    if kind == '.py':
        text = re.sub(r"""(['"])(%s)\1((?:\s*[,/]\s*(['"])[\w./-]+\4)+)""" % TOP,
                      lambda m: "'" + '/'.join([m.group(2)] + re.findall(r"""['"]([\w./-]+)['"]""", m.group(3))) + "'", text)
    return [(n, p) for n, s in enumerate(text.split('\n'), 1)
            for p in sorted({m.group(1).replace('\\', '/').rstrip('./') for m in NAMED.finditer(s)})]


def exists_exactly(rel):
    """Exists with exactly this spelling, also where the file system ignores capitals."""
    here = L.COURSE
    for part in rel.split('/'):
        if not os.path.isdir(here) or part not in os.listdir(here):
            return False
        here = os.path.join(here, part)
    return True


def range_path_problems(files):
    """files: {name: text}. Course paths that lead nowhere, range files that are not in the folder, and paths built in a
    way this test can't read."""
    packed = list(build.RANGE_PACKED)   # names inside the pack, not files of the course
    own = {os.path.basename(n) for n in files} | MADE_BY_RELEASE
    beside = set(files) | MADE_BY_RELEASE | {'course/' + r + '.txt' for r in build.RANGE_PAGES}   # range/course in a release
    bad = []
    for name, text in sorted(files.items()):
        kind = os.path.splitext(name)[1]
        rooted, unread = rooted_paths(text, kind)
        course = {(n, p) for n, root, p, _ in rooted if root != 'Here'} | set(named_paths(text, kind))
        for n, p in sorted(course):
            if not exists_exactly(p) and not any((m + '/').startswith(p + '/') for m in packed):
                bad.append('%s line %d names %s, which is not in the course' % (name, n, p))
        gone = {(n, p) for n, root, p, part in rooted if root == 'Here' and p not in beside
                and not (part and any(b.startswith(p + '/') for b in beside))}
        for n, s in enumerate(text.split('\n'), 1):
            gone |= {(n, m) for m in re.findall(r'(?<![\w\\/.-])(range-[a-z-]+\.(?:ps1|sh|py))\b', s) if m not in own}
        bad += ['%s line %d names %s, which is not beside it' % (name, n, p) for n, p in sorted(gone)]
        bad += ['%s line %d builds a path in a way test_content.py cannot read: write it as Join-Path $Course \'...\' or '
                '"$C/...", or add it to NO_PATH: %s' % (name, n, s) for n, s in unread]
    return bad


def range_files():
    root, out = os.path.join(L.COURSE, *build.RANGE_SRC.split('/')), {}
    for d, _, names in os.walk(root):
        for n in names:
            if n.endswith(RANGE_TEXT) and 'captures' not in d:
                out[os.path.relpath(os.path.join(d, n), root).replace(os.sep, '/')] = read(os.path.join(d, n))
    return out


class KnownCases(unittest.TestCase):
    def test_a_lesson_1_3_quiz_agrees_with_the_page(self):
        path = lesson_path('security-controls')
        answers = L.read_lesson(path)[1].split('**Try it answers.**')[-1]
        quiz = json.loads(read(path[:-3] + '.quiz.json'))
        bad = controls_problems(answers, quiz)
        self.assertEqual(bad, [], 'Lesson 1.3:\n' + '\n'.join(bad))
        # the check sees a change on either side
        for old, new in (("G doesn't count here", 'G counts here'), ('and F limits', 'and E limits'), ('| B | Technical |', '| B | Physical |'),
                         ('Nothing watches the website', 'D watches the website'), ('a **detective** control', 'a **deterrent** control')):
            self.assertIn(old, answers)
            self.assertEqual(len(controls_problems(answers.replace(old, new), quiz)) > 0, True, new)
        self.assertIn('counts G: "G counts here', controls_problems(answers.replace("G doesn't count here", 'G counts here'), quiz)[0])
        # other wordings of the same answer are no false alarm
        for new in ("Leave G out", 'G is irrelevant here', "G isn't one of them", 'G has nothing to do with it'):
            self.assertEqual(controls_problems(answers.replace("G doesn't count here", new), quiz), [], new)

    def test_b1_refs_output_shows_direct_calls_and_stored_pointers(self):
        page = RefsPage()
        self.assertIsNotNone(page.script, 'Lesson 26.11 no longer writes Refs.java')
        self.assertRegex(page.outputs, r'CALL qword ptr \[0x[0-9a-f]+\]', "the output printed in Lesson 26.11 shows no call through the import table")
        self.assertRegex(page.outputs, r'\b140008058\b.* DATA\b', 'the output printed in Lesson 26.11 shows no stored pointer')
        self.assertRegex(page.script, r'isExternal', 'Refs.java never looks at the imported function itself, only at code inside the file')
        self.assertRegex(page.script, r'getReferencesTo')
        # every function that main of calls-train.c calls directly has a call in main in the printed output
        self.assertIsNotNone(page.calls_train, 'Lesson 26.11 has no program with known calls')
        body = page.calls_train.split('int main(void)')[1]
        for name in ('Sleep', 'GetTickCount64'):
            self.assertEqual(len(re.findall(r' in main .*\| CALL$', page.expected(name) or '', re.M)),
                             len(re.findall(r'\b%s\(' % name, body)), name)

    def test_b2_refs_finds_them_when_it_runs(self):
        need(self, 'javac')
        page = RefsPage()
        train, inject = ['Sleep', 'GetTickCount64', 'GetACP', 'GetCurrentProcessId', 'Slep'], ['WriteProcessMemory', 'SetWindowsHookExA', 'printf']
        out1, out2, out3 = run_refs(page.script, [(CALLS_TRAIN, train), (INJECT_TRAIN, inject), (OTHER_PLACES, ['helper', 'Beep'])])
        for at, what in (('1400014db', 'the direct call of GetTickCount64 through the import table'),
                         ('1400014f0', 'a call of Sleep through a register'), ('1400014f2', 'the call of GetACP through its thunk')):
            self.assertRegex(out1, r'(?m)\b%s\b.*CALL' % at, 'Refs.java does not list ' + what)
        for at in ('140008058', '1400080d0'):
            self.assertRegex(out2, r'(?m)\b%s\b.*DATA' % at, 'Refs.java does not list a stored pointer')
        self.assertEqual(len(re.findall(r'UNCONDITIONAL_CALL', out2)), 2, 'printf is called twice in main')
        for name, line, what in OTHER_LINES:
            part = out3.split('Beep: ')[name == 'Beep']
            self.assertRegex(part, '(?m)^  .*' + line, 'Refs.java no longer prints ' + what)
        # and the page prints what the script prints
        for out, names in ((out1, train), (out2, inject)):
            self.assertEqual(out, ''.join(page.expected(n) or n + ': not in the printed output\n' for n in names),
                             'the output printed in Lesson 26.11 is not what its Refs.java prints')

    def test_c1_every_course_path_in_the_range_scripts_exists(self):
        files = range_files()
        bad = range_path_problems(files)
        self.assertEqual(bad, [], '\n' + '\n'.join(bad))
        self.assertGreater(len(files), 10, 'range files not found')
        self.assertGreater(sum(len(named_paths(t, os.path.splitext(n)[1])) for n, t in files.items()), 10, 'the reader finds almost no paths')
        self.assertGreater(sum(len(rooted_paths(t, os.path.splitext(n)[1])[0]) for n, t in files.items()), 20, 'the reader finds almost no $Course, $Here and $C')

    def test_c2_wrong_paths_are_found(self):
        good = {'a.ps1': "$p = Join-Path $Course 'Capstones\\07_Unscripted_Range.md'\n", 'b.sh': 'C="$1"\nL=$C/_authoring/lessons\ncat "$L/06-network-defenses/mission.md"\n',
                'c.py': "p = os.path.join(C, 'Capstones', '07_Unscripted_Range.md')\n"}
        self.assertEqual(range_path_problems(good), [])
        page = 'Capstones\\07_Unscripted_Range.md'
        for way in ("$Course + '\\%s'", "Join-Path -Path $Course -ChildPath '%s'", "[IO.Path]::Combine($Course, '%s')", "'{0}\\%s' -f $Course", '"$Course\\%s"',
                    '"${Course}\\%s"', "Join-Path (Join-Path $course 'Capstones') '{tail}'", "$n = '%s'; $q = Join-Path $Course $n",
                    "$d = Join-Path $Course 'Capstones'; $q = Join-Path $d '{tail}'"):
            # each way to write it is read: silent for a page that exists, one problem for one that doesn't
            write = lambda p: '$p = ' + (way % p if '%s' in way else way.replace('{tail}', p.split('\\')[1])) + '\n'
            self.assertEqual(range_path_problems({'a.ps1': write(page)}), [], way)
            self.assertEqual(len(range_path_problems({'a.ps1': write(page.replace('07_Un', '09_Un'))})), 1, way)
        for line in ('$p = Join-Path $Course (Get-Name)', '$p = Join-Path $Course $unknown', 'Push-Location $Course', '$root = $Course', '$p = "$Course\\Capstones\\$x"'):
            self.assertIn('cannot read', ' '.join(range_path_problems({'a.ps1': line + '\n'})), line)
        for line in ('if (-not $Course) { exit 1 }', 'if (Test-Path -LiteralPath $Course) { }', 'if (-not (Test-Path $Course -PathType Container)) { }',
                     'Log "the course is in $Course"', 'Write-Host "course: $Course."'):
            self.assertEqual(range_path_problems({'a.ps1': line + '\n'}), [], line)
        for line in ('[ -d "$C" ] || exit 1', 'if [ -z "$C" ]; then exit 1; fi', 'echo "course: $C"', '[ -d "${C}" ]'):
            self.assertEqual(range_path_problems({'b.sh': 'C="$1"\n' + line + '\n'}), [], line)
        self.assertEqual(len(range_path_problems({'a.ps1': 'Log "see $Course\\None\\x.md"\nif (Test-Path "$Course\\None") { }\n'})), 2)
        for line in ('cd "$C"', 'cat "$C/Lessons/$f"', 'ls "$C"/*'):
            self.assertIn('cannot read', ' '.join(range_path_problems({'b.sh': 'C="$1"\n' + line + '\n'})), line)
        for name, line in (('a.ps1', "$p = Join-Path $Course '02_Capstones\\07_Unscripted_Range.md'"), ('a.ps1', "Get-Content \"$Course\\Renamed\\x.md\""),
                           ('a.ps1', "$p = Join-Path (Join-Path $Course 'Capstones') '08_None.md'"), ('a.ps1', ". (Join-Path $Here 'range-none.ps1')"),
                           ('a.ps1', "foreach ($d in 'course\\_authoring\\lessons\\99-none') { }"), ('a.ps1', "$p = Join-Path $Course 'capstones\\07_Unscripted_Range.md'"),
                           ('b.sh', 'cat "$L/06-firewalls/mission.md"'), ('b.sh', 'cp "${C}/Lessons/none.md" /tmp/'), ('b.sh', 'bash range-none.sh'),
                           ('b.sh', 'cat "$C"/authoring/lessons'), ('b.sh', 'f=none.md\ncat "$C/Lessons/$f"'), ('a.ps1', "$p = Join-Path $Here ('lab-runnerx\\' + (Split-Path $f -Leaf))"),
                           ('a.ps1', "foreach ($f in 'a.ps1', 'range-gone.txt') { Get-Item (Join-Path $Here $f) }"),
                           ('c.py', "p = os.path.join(C, 'Capstones', 'None.md')"), ('c.py', 'p = COURSE / "Lessons" / "None.md"'), ('c.py', "# see Reference_Library/None.md")):
            self.assertEqual(len(range_path_problems({**good, name: good[name] + line + '\n'})), 1, line)

NEEDS = 'Reference_Library/Lab_Setup/00_Shared_Setup.md'
STUCK = 'Reference_Library/10_When_you_are_stuck.md'
SIZES = (8, 16, 24, 32)    # memory a computer is sold with, GB
# what a page says when the learner runs a virtual machine or a container there
HEAVY = re.compile(r'podman run|kind create cluster|VBoxManage|To run the lab|PC & lab setup page "(?:Windows 11 lab VM|Proxmox VE|Security Onion|OPNsense|GNS3|Metasploitable 2)'
                   r'|Windows lab VM|Wazuh (?:server )?VM|Win11-Eval|vrlab\.sh')
MARKS = {'published, not tried here': '', 'not tried here': ' (not tried here)'}    # what page 00 prints; it says the first one once, above the table


def gb(n):
    return 'not stated' if n is None else ('%g MB' % (n * 1000) if n < 1 else '%g GB' % n)


def size_for(mem, wsl=False):
    """The one rule for memory: (tight, fits). fits leaves the learner's own computer as much as the machines take and at
    least 8 GB, plus 4 GB for WSL2 beside them; 1 GB is let through. tight: the next smaller size, if half is still left."""
    fits = [s for s in SIZES if s >= mem + max(mem, 8) + (4 if wsl else 0) - 1][0]
    less = [s for s in SIZES if s < fits][-1:]
    return less[0] if less and not wsl and less[0] >= 2 * mem - 1 else None, fits


def short_rows(data):
    """First two cells of page 00's short table: the largest disk of the labs that a computer of that size can run."""
    out, labs = [['4 GB', gb([c for c in data['check'] if c['id'] == 'wsl'][0]['disk'])]], [l for l in data['labs'] if l['computer'] and l['disk']]
    for size, name in ((8, '8 GB'), (16, '16 GB'), (24, '24 GB or more')):
        here = sorted({(l['disk'], l['id']) for l in labs if l['kind'] == 'vm' and size == (l.get('tight') or l['computer']) or size == 24 and l['computer'] > 24})
        alone = [d for d, i in here if i in ('win11', 'onion')]    # the two the table names beside the others
        most = max(d for d, i in here if i not in ('win11', 'onion'))
        out.append([name, gb(most) + (' (%s for %s)' % (gb(alone[0]), {8: 'the Windows 11 lab machine', 16: 'Security Onion'}[size]) if alone else '')])
    return out


def need_rows(data):
    """The rows of page 00's two long tables, as computer_needs.json wants them. Labs with the same ARM answers share a row."""
    first, same = [], {}
    for l in data['labs']:
        mem = gb(l['memory']) + ('' if l['memory'] is None else ' free' if l['kind'] != 'vm' else ' and WSL2' if l.get('wsl') else '')
        comp = gb(l['computer']) + (' or more' if l['computer'] else '') + ('; %s is tight' % gb(l['tight']) if l.get('tight') else '')
        disk = gb(l['disk']) + (', plus ' + l['disk_plus'] if l.get('disk_plus') else '')
        first.append('| %s | %s | %s | %s | %s | %s |' % (l['name'], l['where'], mem, comp, disk, l['without']))
        cells = tuple('**%s:** %s%s.' % (l[k]['how'], l[k]['note'], MARKS.get(l[k]['mark'], ' (?)')) for k in ('mac_arm', 'windows_arm'))
        cells = (cells[0], 'The same.') if cells[0] == cells[1] else cells
        same.setdefault(cells, []).append(l)
    second = []
    for cells, labs in same.items():
        label = [data['arm_groups'][l['id']] for l in labs if l['id'] in data['arm_groups']]
        second.append('| %s | %s | %s |' % ((label[0] if label else '; '.join(l['name'] for l in labs),) + cells))
    return first, second


def disk_of(l, ms):
    """One rule for every lab with virtual machines: their disks plus each installer file once, up to the next 5 GB."""
    disks = [ms[m]['disk'] for m in l['machines']]
    files = {ms[m]['download'][0]: ms[m]['download'][1] for m in l['machines'] if ms[m].get('download')}
    return None if not disks or None in disks else int(-(-(sum(disks) + sum(files.values())) // 5) * 5)


def table(text, first_cell):
    """Rows of the table whose heading row starts with that cell."""
    lines = text.split('\n')
    at = [i for i, x in enumerate(lines) if x.startswith('| %s |' % first_cell)]
    if len(at) != 1:
        return None
    rows = []
    for x in lines[at[0] + 2:]:
        if not x.startswith('|'):
            break
        rows.append(x)
    return rows


def need_problems(data, get, heavy):
    """Everything wrong between the list, page 00 and the pages named. get(rel) -> text; heavy: pages with such a lab."""
    out, ms, page = [], data['machines'], get(NEEDS)
    for who, e in [('machine ' + k, v) for k, v in ms.items()] + [('lab ' + l['id'], l) for l in data['labs']]:
        for rel, words in e['says']:
            if words not in get(rel):
                out.append('%s: %s does not say "%s"' % (who, rel, words))
    for k, m in ms.items():
        said = ' '.join(w for _r, w in m['says'])
        for n in (m['memory'], m['disk'], (m.get('download') or [0, 0])[1]):
            if n and not re.search(r'(?<![\d.,])(?:%g GB|%g MB|%g MB)' % (n, n * 1024, n * 1000), said):
                out.append('machine %s: no sentence states %s' % (k, gb(n)))
    for l in data['labs']:
        who = 'lab ' + l['id']
        for k in ('mac_arm', 'windows_arm'):
            if l[k]['how'] not in ('As printed', 'Other route', 'Not possible') or l[k]['mark'] not in MARKS or not l[k]['note']:
                out.append('%s: %s needs one of the three answers and its mark' % (who, k))
        if not (l['without'] and l['tried'] and l['pages']):
            out.append(who + ': without, tried or pages is empty')
        if l['kind'] == 'vm' and l['machines']:
            mem = sum(ms[m]['memory'] for m in l['machines'])
            tight, want = size_for(mem, l.get('wsl'))
            if l.get('wsl'):    # by hand, and only the size below
                if l.get('tight') not in (None, SIZES[SIZES.index(want) - 1]):
                    out.append('%s: tight is %s, not the size below %s' % (who, l['tight'], want))
            elif l.get('tight') != tight:
                out.append('%s: tight is %s, its machines give %s' % (who, l.get('tight'), tight))
            if (l['memory'], l['computer']) != (mem, want):
                out.append('%s: memory and computer are %s and %s, its machines give %s and %s' % (who, l['memory'], l['computer'], mem, want))
            know = disk_of(l, ms)
            if l.get('disk_page'):
                rel, words = l['disk_page']
                if words not in get(rel) or not re.search(r'(?<![\d.])%g GB' % l['disk'], words) or (know or 0) > l['disk']:
                    out.append('%s: disk is %s; the page named does not state it or the machines need more' % (who, gb(l['disk'])))
            elif l.get('disk_plus'):
                if l['disk'] != max(ms[m]['disk'] or 0 for m in l['machines']):
                    out.append('%s: disk is %s' % (who, gb(l['disk'])))
            elif l['disk'] != know:
                out.append('%s: disk is %s, its machines and downloads give %s' % (who, gb(l['disk']), gb(know)))
    named = {p for l in data['labs'] for p in l['pages']}
    out += ['%s: has a lab with a virtual machine or a container and is not in computer_needs.json' % p for p in sorted(heavy - named)]
    c, by = {x['id']: x for x in data['check']}, {l['id']: l for l in data['labs']}
    if list(c) != ['wsl', 'guest', 'win11', 'onion', 'domain', 'siem', 'three']:
        return out + ['check: the rows are %s' % list(c)]
    for k, i in (('guest', 'ubuntu-guest'), ('win11', 'win11'), ('onion', 'onion'), ('domain', 'domain'), ('siem', 'wazuh')):
        for f, g in (('tight', 'tight'), ('fits', 'computer'), ('disk', 'disk')):
            if c[k][f] != by[i].get(g):
                out.append('check %s: %s is %s, lab %s says %s' % (k, f, c[k][f], i, by[i].get(g)))
    if c['wsl']['disk'] != max(l['disk'] or 0 for l in data['labs'] if l['kind'] != 'vm') or c['wsl']['fits'] != max(l['computer'] for l in data['labs'] if l['kind'] != 'vm'):
        out.append('check wsl: the container labs say otherwise')
    three = [l for l in data['labs'] if l['kind'] == 'vm' and len(l['machines']) > 2]
    if (c['three']['tight'], c['three']['fits'], c['three']['disk']) != (max((l.get('tight') or 0 for l in three)) or None, max(l['computer'] for l in three), max(l['disk'] for l in three)):
        out.append('check three: %s, the labs with three machines say otherwise' % c['three'])
    has = lambda l, ids: bool(ids & set(l.get('machines') or []))
    server = {l['id'] for l in data['labs'] if has(l, {'dc', 'member'})}
    groups = {'domain': server, 'win11': {l['id'] for l in data['labs'] if has(l, {'win11'})} - server}
    if set(data['arm_groups']) != set(groups):
        out.append('arm_groups: %s' % sorted(data['arm_groups']))
    for i, want in groups.items():
        group = {l['id'] for l in data['labs'] if all(l[k] == by[i][k] for k in ('mac_arm', 'windows_arm'))}
        if group != want:
            out.append('arm_groups: "%s" stands for %s' % (data['arm_groups'].get(i), sorted(group)))
    short = table(page, 'Memory in your computer') or []
    heads = [[x.strip() for x in r.split('|')[1:3]] for r in short]
    if heads != short_rows(data):
        out.append('page 00: the short table says %s' % heads)
    for n, names in ((16, 'C.5'), (24, 'C.6 and C.8')):    # the same labs with Kali (8 GB) in place of the 4 GB Linux machine
        ids = {16: ['c5'], 24: ['c6', 'c8']}[n]
        kali = {size_for(by[i]['memory'] + ms['kali']['memory'] - ms['ubuntu']['memory'])[1] for i in ids}
        if {by[i]['computer'] for i in ids} != {n} or len(kali) != 1 or '%s needs %s' % (names, gb(min(kali))) not in page.replace('need ', 'needs '):
            out.append('page 00: with Kali, %s: %s' % (names, sorted(kali)))
    for first, want in zip(('Lab', 'Lab on ARM'), need_rows(data)):
        rows = table(page, first)
        if rows is None:
            out.append('page 00: no single table "%s"' % first)
            continue
        if len(set(rows)) != len(rows):
            out.append('page 00, table "%s": a row stands there twice' % first)
        out += ['page 00, table "%s": missing or different: %s' % (first, r[:90]) for r in want if r not in rows]
        out += ['page 00, table "%s": not in computer_needs.json: %s' % (first, r[:90]) for r in rows if r not in want]
    return out


class ComputerNeeds(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads(read(os.path.join(L.AUTHORING, 'build', 'computer_needs.json')))
        cls.heavy = set()
        for p in glob.glob(os.path.join(L.LESSONS_DIR, '*', '*.md')) + glob.glob(os.path.join(build.ROOT, 'Capstones', '*.md')):
            if HEAVY.search(re.split(r'\n##+ Sources', read(p))[0]):
                cls.heavy.add(os.path.relpath(p, build.ROOT).replace(os.sep, '/'))

    @staticmethod
    def get(rel):
        return read(os.path.join(build.ROOT, *rel.split('/')))

    def test_1_list_page_00_and_pages_agree(self):
        self.assertGreater(len(self.heavy), 30)
        self.assertEqual(need_problems(self.data, self.get, self.heavy), [])

    def test_2_planted_faults_are_found(self):
        def faults(change=None, page=None):
            d = json.loads(json.dumps(self.data))
            if change:
                change(d)
            return ' / '.join(need_problems(d, lambda r: page(self.get(r)) if page and r == NEEDS else self.get(r), self.heavy))

        def lab(d, i):
            return [l for l in d['labs'] if l['id'] == i][0]
        self.assertIn('machine wazuh', faults(lambda d: d['machines']['wazuh'].update(memory=4)))
        self.assertIn('lab domain: memory', faults(lambda d: lab(d, 'domain').update(computer=8)))
        self.assertIn('does not say', faults(lambda d: lab(d, 'misp')['says'].append([NEEDS, 'about 99 GB of free disk space'])))
        self.assertIn('not in computer_needs.json', faults(lambda d: d['labs'].remove(lab(d, 'proxmox'))))
        self.assertIn('one of the three answers', faults(lambda d: lab(d, 'kind')['mac_arm'].update(mark='tried')))
        self.assertIn('check siem: disk', faults(lambda d: d['check'][5].update(disk=75)))
        self.assertIn('check siem: fits is 16', faults(lambda d: d['check'][5].update(fits=16)))
        self.assertIn('check guest: tight', faults(lambda d: d['check'][1].update(tight=None)))
        self.assertIn('check onion: disk', faults(lambda d: d['check'][3].update(disk=100)))
        self.assertIn('check domain: fits', faults(lambda d: d['check'][4].update(fits=24)))
        self.assertIn('check three', faults(lambda d: d['check'][6].update(tight=24, fits=32)))
        self.assertIn('check: the rows', faults(lambda d: d['check'].pop(2)))
        self.assertIn('lab ubuntu-guest: tight', faults(lambda d: lab(d, 'ubuntu-guest').pop('tight')))
        self.assertIn('the short table', faults(page=lambda t: t.replace('(150 GB for Security Onion)', '')))
        self.assertIn('with Kali', faults(page=lambda t: t.replace('C.5 needs 24 GB', 'C.5 needs 16 GB')))
        self.assertIn('lab wazuh: memory', faults(lambda d: lab(d, 'wazuh').update(computer=16)))
        self.assertIn('lab wazuh: tight', faults(lambda d: lab(d, 'wazuh').update(tight=8)))
        self.assertIn('lab domain: tight', faults(lambda d: lab(d, 'domain').update(tight=8)))
        self.assertIn('lab domain: disk', faults(lambda d: lab(d, 'domain').update(disk=75)))
        self.assertIn('lab onion: disk', faults(lambda d: lab(d, 'onion').update(disk=110)))
        self.assertIn('no sentence states 8 GB', faults(lambda d: d['machines']['dc']['says'].pop()))
        self.assertIn('arm_groups', faults(lambda d: lab(d, 'c8')['mac_arm'].update(note='x')))
        self.assertIn('04_SIEM_Detection_Lab.md: has a lab', faults(lambda d: [l['pages'].remove('Capstones/04_SIEM_Detection_Lab.md') for l in d['labs'] if 'Capstones/04_SIEM_Detection_Lab.md' in l['pages']]))
        self.assertIn('stands there twice', faults(page=lambda t: re.sub(r'(?m)^(\| Proxmox VE \| \*\*.*\n)', r'\1\1', t)))
        self.assertIn('missing or different', faults(page=lambda t: t.replace('| 12.5 GB |', '| 10 GB |')))
        self.assertIn('the short table', faults(page=lambda t: t.replace('| 24 GB or more |', '| 20 GB or more |')))

    def test_3_page_00_speaks_of_todays_app_and_one_network(self):
        text = self.get(NEEDS)
        heads = re.findall(r'(?m)^## (.+)$', text)
        self.assertEqual(heads[0], 'What computer you need')
        start = text[:text.index('\n## ' + heads[1])]
        for h in ('Every lab with a virtual machine or a container', 'Mac, or Windows on an ARM processor'):    # further down: the first section must lead there
            self.assertEqual(heads.count(h), 1, h)
            self.assertEqual(start.count('](00_Shared_Setup.md#%s)' % re.sub(r'[^a-z -]', '', h.lower()).replace(' ', '-')), 1, h)
        self.assertLess(len(start.split()), 450, 'the first section is what a beginner reads first')
        arm = text[text.index('## Mac, or Windows on an ARM processor'):]
        self.assertLess(arm.index('published, not tried here'), arm.index('| Lab on ARM |'))
        self.assertIn('at least 16 GB of RAM', self.get('Reference_Library/Lab_Setup/26_autopsy.md'))
        self.assertRegex(text, r'Autopsy[^|\n]*16 GB')
        self.assertRegex(start, r'worked out, not tried')
        self.assertRegex(text, r'`Sysmon64a\.exe`, not `Sysmon64\.exe`')
        vm = self.get('Reference_Library/Lab_Setup/70_windows11.md')
        self.assertIn('Get-FileHash', vm)
        self.assertNotRegex(vm, r'publishes no hash')
        old = [w for w in ('Guided lab', 'My workspace', 'Attach lab evidence', 'Plan your pace', 'Setup tab', 'Submit for grading',
                           'Reload check results', 'Northstar-Lab', '10.77.') if w.lower() in text.lower()]
        self.assertEqual(old, [], 'page 00 names parts of an app or a network that do not exist')
        self.assertIn('Nobody has run a lab of this course on a Mac or on an ARM processor', text)
        for rel in (NEEDS, 'Reference_Library/Lab_Setup/02_virtualbox.md', 'Reference_Library/Orientation/01_Safe_Lab_Setup.md'):
            self.assertRegex(self.get(rel), r'[Hh]ost-only', rel)
        app = self.get('App/app.js')
        for label in ('PC &amp; lab setup', 'Local prerequisite check', 'Save to course folder', 'Progress &amp; backup'):
            self.assertIn(label, app, 'page 00 names it and the app does not have it')
            self.assertIn(label.replace('&amp;', '&'), text)

    def test_4_the_pages_lead_there(self):
        """README, the start text, the Missions and the lessons link the computer table, the 90-day list and the help page."""
        def one(pattern):
            got = glob.glob(os.path.join(L.LESSONS_DIR, *pattern.split('/')))
            self.assertEqual(len(got), 1, pattern)
            return read(got[0])
        for rel in ('README.md', 'Read_Me_First.txt'):
            text = self.get(rel)
            for w in ('00_Shared_Setup', 'Start_Here.html', 'SHA-256', 'Get-FileHash', 'may ', 'Smart App Control', 'separate progress', 'Export'):
                self.assertIn(w, text, rel)
            self.assertLess(text.index('understillerr.github.io'), text.index('Northstar Mission Academy.exe'), rel + ': the program comes before the way without it')
            self.assertNotRegex(text, r'(?i)(?<!not )(?<!never )(?<!Don.t )\b(turn|switch) (off|it off)', rel)
        self.assertIn('10_When_you_are_stuck', self.get('Read_Me_First.txt'))
        stuck, setup = '](../../%s)' % STUCK, '](../../%s' % NEEDS
        for m in ('22-*', '27-*', '28-*', 'A-*', 'B-*', 'C-*'):
            self.assertIn(stuck, one(m + '/mission.md'), m)
        for p in ('01-*/01-02-*.md', '28-*/28-04-*.md'):
            self.assertIn(stuck, one(p), p)
        self.assertNotIn('course forum', one('28-*/28-04-*.md'))
        self.assertIn(setup, one('01-*/01-07-*.md'))
        self.assertIn('later labs need more', one('01-*/01-07-*.md'))
        vm = '](../../Reference_Library/Lab_Setup/70_windows11.md#when-the-90-days-are-over)'
        self.assertIn('## When the 90 days are over', self.get('Reference_Library/Lab_Setup/70_windows11.md'))
        for p in ('07-*/07-05-*.md', '11-*/mission.md', '14-*/14-09-*.md', '14-*/14-10-*.md', '15-*/15-05-*.md', '17-*/17-05-*.md', '26-*/26-08-*.md', 'C-*/C-01-*.md'):
            self.assertIn(vm, one(p), p)
            self.assertIn('90', one(p), p)


class PartnersTool(unittest.TestCase):
    PAGE = ('---\nid: x\ntitle: "X"\n---\n## One\n\ntext\n\n## Check your answers\n\n1. Yes.\n2. No.\n\n**Try it answers.**\n\n'
            'Part 1. A and B.\n\nPart 2. C.\n\n## Sources\n\n- s\n')

    def side(self, page=None, quiz='q', tests=('t',)):
        return {'x': partners.Lesson('m/01-01-x.md', page or self.PAGE, {'quiz': quiz, 'module test': list(tests), 'checkpoint': []})}

    def test_compare(self):
        old, new_page = self.side(), self.PAGE.replace('A and B', 'A')
        self.assertEqual(partners.compare(old, self.side()), ([], []))
        self.assertEqual(partners.compare(old, self.side(self.PAGE.replace('text', 'other').replace('- s', '- t').replace('\n', '\r\n'))), ([], []))
        self.assertEqual(partners.compare(old, self.side(new_page)), ([('m/01-01-x.md', ['Try it Part 1'], ['quiz', 'module test (1)'])], []))
        self.assertEqual(partners.compare(old, self.side(new_page, quiz='r')), ([('m/01-01-x.md', ['Try it Part 1'], ['module test (1)'])], []))
        self.assertEqual(partners.compare(old, self.side(new_page, quiz='r', tests=('u',))), ([], []))
        self.assertEqual(partners.compare(old, self.side(quiz='r')), ([], [('m/01-01-x.md', ['quiz'])]))
        self.assertEqual(partners.compare(old, self.side(self.PAGE.replace('2. No.', '2. Maybe.')))[0][0][1], ['Check answer 2'])

    def test_file_order_and_broken_json(self):
        lesson = {partners.LESSONS + '/m/01-01-x.md': self.PAGE}
        checks = {partners.CHECKPOINTS + '/checkpoint-%d.json' % n: '{"questions": [{"lesson": "x", "n": %d}]}' % n for n in (1, 2)}
        forward = partners.side({**lesson, **checks})
        self.assertEqual(partners.compare(forward, partners.side({**dict(reversed(list(checks.items()))), **lesson})), ([], []))
        self.assertEqual(len(forward['x'].questions['checkpoint']), 2)
        with self.assertRaisesRegex(RuntimeError, r'm/01-01-x\.quiz\.json is not valid JSON'):
            partners.side({**lesson, partners.LESSONS + '/m/01-01-x.quiz.json': '{"a": 1,}'})

    def test_every_lesson_has_answers_to_compare(self):
        for rel in L.lesson_files():
            with open(os.path.join(L.LESSONS_DIR, rel), encoding='utf-8') as f:
                parts = partners.answers(f.read())
            self.assertTrue([k for k in parts if k.startswith('Check answer')] and [k for k in parts if k.startswith('Try it')], rel)


if __name__ == '__main__':
    unittest.main()

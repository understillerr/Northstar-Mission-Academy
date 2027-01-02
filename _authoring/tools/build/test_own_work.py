"""Own work and closed cases (test_all step "content"):  python test_own_work.py

  AfterYouCloseIt  MF-10. The six graded Missions (10, 14, 16, 20, 23, 24) have the block "After you close it", their script
                   holds the shared grader word for word (tools/lab/after_you_close_it.py), and on several seeds the right
                   four answers pass, while a hand-in without after.json, without any one of the four answers, or with one
                   of the wrong answers the Mission's own test file lists fails.
                   Each Mission brings tools/lab/after-cases/mNN.py with SEEDS, prepare(work, seed) and WRONG.
  OwnParts         MF-9. Each of Modules 16 to 26 has at least one part titled "write it from blank". Its page blocks are run
                   in a new folder, the checker refuses an empty start and every wrong answer, and passes the kept solution.
                   The solution is not in the part: it is under "Check your answers", word for word.
                   Each part brings a folder tools/lab/own-parts/<module>-<lesson id>/ with part.json.

A missing tool fails on the CI runner and is skipped with a message anywhere else (see test_content.py).
"""
import concurrent.futures
import copy
import glob
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lessonlib as L  # noqa: E402
import test_content as T  # noqa: E402

LAB = os.path.join(L.TOOLS, 'lab')
GRADED = ('10', '14', '16', '20', '23', '24')
MODULES = [str(n) for n in range(16, 27)]
START, END = '# --- after you close it: start ---', '# --- after you close it: end ---'
WORKERS = max(2, os.cpu_count() or 1)


def between(text):
    return text.split(START, 1)[1].split(END, 1)[0] if text.count(START) == 1 and text.count(END) == 1 else None


def load(path):
    spec = importlib.util.spec_from_file_location('case_' + os.path.basename(path)[:-3], path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def run(cmd, cwd, home, seconds=60):
    env = {'PATH': T.SEARCH, 'HOME': home, 'TMPDIR': home, 'LC_ALL': 'C.UTF-8', 'TZ': 'UTC', 'PYTHONDONTWRITEBYTECODE': '1'}
    try:
        r = subprocess.run(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=seconds)
    except subprocess.TimeoutExpired:
        return 'timeout', ''
    return r.returncode, r.stdout.decode('utf-8', 'replace')


def after_problems(module, path):
    """Runs one Mission's cases. Returns a list of what is wrong."""
    m, bad = load(path), []
    if len(m.SEEDS) < 3 or len(m.WRONG) < 4:
        return ['m%s.py: give at least 3 seeds and 4 wrong answers' % module]
    used = dict.fromkeys(m.WRONG, 0)
    for seed in m.SEEDS:
        home = tempfile.mkdtemp(prefix='northstar-after-', dir=os.path.expanduser('~'))
        try:
            cmd, cwd, after = m.prepare(home, seed)   # a complete right hand-in; after = the path of its after.json
            right = json.loads(T.read(after))
            def graded(answers):
                if answers is None:
                    os.remove(after)
                else:
                    with open(after, 'w', encoding='utf-8') as f:
                        json.dump(answers, f)
                return run(cmd, cwd, home)
            code, out = graded(right)
            if code != 0 or 'After you close it: the four answers hold' not in out:
                bad.append('seed %s: the right hand-in does not pass:\n%s' % (seed, out[-1500:]))
                continue
            tries = [('no after.json', None)]
            for case in right:
                for key in ('used', 'exposed', 'replace', 'not_known'):
                    a = copy.deepcopy(right)
                    del a[case][key]
                    tries.append(('%s without %s' % (case, key), a))
            for name, change in m.WRONG.items():
                a = copy.deepcopy(right)
                change(a)                              # a change that does not fit this seed leaves the answers as they are
                if a != right:
                    used[name] += 1
                    tries.append((name, a))
            for name, a in tries:
                code, out = graded(a)
                if code in (0, 'timeout') or 'Traceback' in out or 'FAIL after' not in out:
                    bad.append('seed %s, %s: exit code %s, and it must fail with a line FAIL after:\n%s' % (seed, name, code, out[-600:]))
        finally:
            shutil.rmtree(home, ignore_errors=True)
    bad += ['the wrong answer "%s" changed nothing on any seed' % n for n, k in used.items() if not k]
    return bad


class AfterYouCloseIt(unittest.TestCase):
    def test_a_the_block_and_the_grader_are_in_the_six_missions(self):
        shared = between(T.read(os.path.join(LAB, 'after_you_close_it.py')))
        pages = T.mission_pages()
        for m in GRADED:
            name, text = pages[m]
            with self.subTest(mission=m):
                self.assertTrue('**After you close it**' in text, '%s has no block **After you close it**' % name)
                self.assertTrue('after.json' in text.split('## What to hand in')[-1].split('\n## ')[0], 'What to hand in does not name after.json')
                self.assertTrue(between(T.read(os.path.join(LAB, 'setup-mission-%s.py' % m))) == shared,
                                'setup-mission-%s.py does not hold the shared grader word for word' % m)

    def test_b_a_hand_in_without_the_four_answers_fails(self):
        if os.name == 'nt':
            self.skipTest('Mission checkers run in Linux; CI runs it')
        paths = {m: os.path.join(LAB, 'after-cases', 'm%s.py' % m) for m in GRADED}
        missing = [m for m, p in paths.items() if not os.path.isfile(p)]
        with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
            jobs = {m: pool.submit(after_problems, m, p) for m, p in paths.items() if m not in missing}
        bad = ['Mission %s: no tools/lab/after-cases/m%s.py' % (m, m) for m in missing]
        for m, j in jobs.items():
            bad += ['Mission %s, %s' % (m, x) for x in j.result()]
        self.assertEqual(bad, [], '\n' + '\n'.join(bad))


def parts():
    """{folder name: part.json} of every own part.
    part.json: {"module", "lesson": lesson id, "part": the bold heading without the stars, "workdir": "~/...",
    "answer": file the learner writes, "check": the command, "wrong": [files in the folder, each with one fault],
    "needs": [programs, or "module:yaml"]}. The solution is the file named like "answer", in the folder."""
    out = {}
    for p in sorted(glob.glob(os.path.join(LAB, 'own-parts', '*', 'part.json'))):
        out[os.path.basename(os.path.dirname(p))] = json.loads(T.read(p))
    return out


def part_text(body, heading):
    """(the part, the answers section) of a lesson page."""
    tryit = body.split('\n## Try it', 1)[1].split('\n## ', 1)[0]
    at = tryit.find('**%s**' % heading)
    if at < 0:
        return None, None
    rest = tryit[at + len(heading) + 4:]
    nxt = re.search(r'^\*\*Part ', rest, re.M)
    return rest[:nxt.start()] if nxt else rest, body.split('\n## Check your answers', 1)[1]


def flat(text):
    return [s.strip() for s in text.split('\n') if s.strip()]


def own_problems(name, d):
    folder, bad = os.path.join(LAB, 'own-parts', name), []
    body = L.read_lesson(T.lesson_path(d['lesson']))[1].replace('\r', '')
    part, answers = part_text(body, d['part'])
    if part is None:
        return ['the page has no part **%s**' % d['part']]
    if 'from blank' not in d['part'].lower():
        bad.append('the part is not titled "write it from blank"')
    solution = T.read(os.path.join(folder, d['answer']))
    if not any(flat(solution) == flat(b.text) for b in T.blocks(answers)):
        bad.append('the solution %s is not printed word for word under Check your answers' % d['answer'])
    code = [s for s in flat(solution) if len(s) > 12 and not s.startswith('#')]
    shown = [s for s in code if s in set(flat(part))]
    if len(shown) * 4 > len(code):
        bad.append('%d of %d lines of the solution stand in the part itself' % (len(shown), len(code)))
    if len(d['wrong']) < 2:
        bad.append('give at least two wrong answers')
    lacks = T.missing_need(d.get('needs', []))
    if lacks:
        return bad + ([lacks] if os.environ.get('CI') else [])
    home = tempfile.mkdtemp(prefix='northstar-own-', dir=os.path.expanduser('~'))
    try:
        work = d['workdir'].replace('~', home, 1)
        os.makedirs(work)
        out = ''
        for b in T.blocks(part):
            if b.lang in ('bash', 'sh') and not b.text.startswith('#!') and d['check'] not in [x.strip() for x in b.text.splitlines()]:
                code, out = run(['bash', '-c', b.text], home, home)
                if code:
                    bad.append('the block at line %d of the part ended with %s:\n%s' % (b.line, code, out[-600:]))
        def check(file):
            at = os.path.join(work, d['answer'])
            if os.path.exists(at):
                os.remove(at)
            if file:
                shutil.copy(os.path.join(folder, file), at)
            return run(['bash', '-c', d['check']], work, home)
        for file in [None] + d['wrong']:
            code, out = check(file)
            if code in (0, 'timeout') or 'Traceback' in out:
                bad.append('%s: the checker ended with %s, and it must refuse it cleanly:\n%s' % (file or 'no file yet', code, out[-600:]))
        code, out = check(d['answer'])
        if code != 0:
            bad.append('the solution does not pass:\n%s' % out[-900:])
    finally:
        shutil.rmtree(home, ignore_errors=True)
    return bad


class Recovery(unittest.TestCase):
    def test_a_reopen_or_not_yet_is_judged_on_every_seed(self):
        code, out = run([sys.executable, os.path.join(LAB, 'recovery-cases', 'check_recovery.py')], LAB, tempfile.gettempdir())
        self.assertEqual(code, 0, out[-1500:])


class OwnParts(unittest.TestCase):
    def test_a_every_module_from_16_to_26_has_one(self):
        have = {d['module'] for d in parts().values()}
        self.assertEqual([m for m in MODULES if m not in have], [], 'modules without an own part')

    def test_b_each_checker_passes_the_solution_and_refuses_the_rest(self):
        if os.name == 'nt':
            self.skipTest('the parts run in Linux; CI runs it')
        with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
            jobs = {n: pool.submit(own_problems, n, d) for n, d in parts().items()}
        bad = ['%s: %s' % (n, x) for n, j in jobs.items() for x in j.result()]
        self.assertEqual(bad, [], '\n' + '\n'.join(bad))


if __name__ == '__main__':
    unittest.main(verbosity=1)

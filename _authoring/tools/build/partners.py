"""Lessons whose answers and questions may have drifted apart (MF-272):  python partners.py [REV | OLD..NEW]

The same fact often stands in a lesson's answers, in its quiz and in the module test. A repair that reaches only one of
them leaves the others wrong, and every other check stays green. This report lists, as "to compare":

  1. every lesson whose answers changed (the numbered answers under "Check your answers", the Try it answers, and any
     section headed "Worked answer") while its quiz, or the module test or checkpoint questions tagged with it, did not
  2. the other way round: the quiz or the tagged questions changed, the answers on the page did not

A line here is no error. It means: read both sides once and see that they still agree.

  python partners.py               changes since origin/main, uncommitted ones included. On origin/main itself: the
                                   uncommitted changes, or those of the last commit if there are none
  python partners.py REV           changes since REV, uncommitted ones included
  python partners.py OLD..NEW      changes between two revisions, for example b9aef7a~1..b9aef7a

Writes nothing. Exit code 0 always (a report, like facts_due.py), except 2 when git or the revision is missing.
"""
import collections
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lessonlib as L  # noqa: E402

LESSONS = '_authoring/lessons'
CHECKPOINTS = '_authoring/build/checkpoints'
Lesson = collections.namedtuple('Lesson', 'rel page questions')   # questions: {'quiz': data, 'module test': [..], 'checkpoint': [..]}


def git(*args, data=None):
    r = subprocess.run(['git', '-C', L.COURSE] + list(args), input=data, capture_output=True)
    if r.returncode:
        raise RuntimeError(r.stderr.decode('utf-8', 'replace').strip().split('\n')[0])
    return r.stdout


def answers(page):
    """{label: text} of every answer on a lesson page, white space evened out."""
    out = {}
    body = L.split_front_matter(page)[1]
    for level in (2, 3):
        for heading, text in L.sections(body, level):
            if heading == 'Check your answers' and level == 2:
                check, _, tryit = re.sub(r'^\*\*Try it answers\.?\*\*\.?', '\0', text, count=1, flags=re.M).partition('\0')
                for piece in re.split(r'^(?=\d+\. )', check, flags=re.M):
                    n = re.match(r'(\d+)\. ', piece)
                    if n:
                        out['Check answer ' + n.group(1)] = piece
                for piece in re.split(r'^(?=(?:\*\*)?Part \d+)', tryit, flags=re.M):
                    n = re.match(r'(?:\*\*)?(Part \d+)', piece)
                    label = 'Try it ' + n.group(1) if n else 'Try it answers'
                    out[label] = out.get(label, '') + piece
            elif re.match(r'worked answer', heading, re.I):
                out['"%s"' % heading] = text
    return {k: ' '.join(v.split()) for k, v in out.items() if v.strip()}


def parsed(rel, text):
    try:
        return json.loads(text)
    except ValueError as e:
        raise RuntimeError('%s is not valid JSON: %s' % (rel, e))


def side(files):
    """{lesson id: Lesson} from {path in the repo: text}."""
    tagged = collections.defaultdict(lambda: {'module test': [], 'checkpoint': []})
    for rel, text in sorted(files.items()):   # git and the disk list files in different orders
        kind = 'module test' if rel.endswith('/module-test.json') else 'checkpoint' if rel.startswith(CHECKPOINTS + '/') else None
        if kind and rel.endswith('.json'):
            t = parsed(rel, text)
            for q in t['questions'] + t.get('review', []):
                tagged[q.get('lesson')][kind].append(q)
    out = {}
    for rel, text in sorted(files.items()):
        if rel.startswith(LESSONS + '/') and rel.endswith('.md') and rel.count('/') == 3 and not rel.endswith('/' + L.MISSION_FILE):
            slug = L.parse_front_matter(L.split_front_matter(text)[0]).get('id')
            quiz = files.get(rel[:-3] + '.quiz.json')
            out[slug] = Lesson(rel[len(LESSONS) + 1:], text, dict(tagged[slug], quiz=parsed(rel[:-3] + '.quiz.json', quiz) if quiz else None))
    return out


def compare(old, new):
    """(answers changed, questions not), (questions changed, answers not). Lessons on one side only are left out."""
    first, second = [], []
    for slug, n in sorted(new.items(), key=lambda x: x[1].rel):
        o = old.get(slug)
        if not o:
            continue
        a, b = answers(o.page), answers(n.page)
        changed = [k for k in list(a) + [k for k in b if k not in a] if a.get(k) != b.get(k)]
        here = [k for k in ('quiz', 'module test', 'checkpoint') if n.questions[k] or o.questions[k]]
        moved = [k for k in here if n.questions[k] != o.questions[k]]
        still = [k if k == 'quiz' else '%s (%d)' % (k, len(n.questions[k])) for k in here if k not in moved]
        if changed and still:
            first.append((n.rel, changed, still))
        elif moved and not changed:
            second.append((n.rel, moved))
    return first, second


def files_at(rev):
    """{path: text} of lessons, quizzes, module tests and checkpoints in a revision, or in the working folder (None)."""
    out = {}
    if rev is None:
        for top in (LESSONS, CHECKPOINTS):
            for d, _, names in os.walk(os.path.join(L.COURSE, *top.split('/'))):
                for n in names:
                    if n.endswith(('.md', '.json')):
                        p = os.path.join(d, n)
                        with open(p, encoding='utf-8') as f:
                            out[os.path.relpath(p, L.COURSE).replace(os.sep, '/')] = f.read()
        return out
    names = [n for n in git('ls-tree', '-r', '--name-only', '-z', rev, '--', LESSONS, CHECKPOINTS).decode('utf-8').split('\0')
             if n.endswith(('.md', '.json'))]
    raw, at = git('cat-file', '--batch', data=''.join('%s:%s\n' % (rev, n) for n in names).encode('utf-8')), 0
    for n in names:
        end = raw.index(b'\n', at)
        size = int(raw[at:end].split()[-1])
        out[n] = raw[end + 1:end + 1 + size].decode('utf-8').replace('\r\n', '\n')
        at = end + 1 + size + 1
    return out


def commit(rev):
    try:
        return git('rev-parse', '--verify', '--quiet', '--end-of-options', rev + '^{commit}').decode().strip()
    except RuntimeError:
        why = 'no such revision: ' + rev
        if git('rev-parse', '--is-shallow-repository').strip() == b'true':
            why += (' is not in this clone, which holds only the last %s commit(s). Get more with: git fetch --unshallow'
                    % git('rev-list', '--count', 'HEAD').decode().strip())
        raise RuntimeError(why)


def default_rev():
    head = commit('HEAD')
    try:
        base = git('merge-base', 'HEAD', 'origin/main').decode().strip()
    except RuntimeError:
        base = head
    if base != head:
        return base
    return head if git('status', '--porcelain', '--', LESSONS, CHECKPOINTS).strip() else commit('HEAD~1')


def main(argv):
    if len(argv) > 1 or (argv and argv[0].startswith('-')):
        print(__doc__)
        return 2
    try:
        arg = argv[0] if argv else default_rev()
        a, dots, b = arg.partition('..')
        old, new = commit(a), commit(b or 'HEAD') if dots else None
        before, after = side(files_at(old)), side(files_at(new))
    except (RuntimeError, OSError) as e:
        print('partners: %s' % e)
        return 2
    first, second = compare(before, after)
    print('partners: %s to %s, %d lessons' % (old[:8], new[:8] if new else 'the working folder', len(after)))
    print('\nTO COMPARE, answers changed and these questions did not: %d' % len(first))
    for rel, changed, still in first:
        print('  %s\n      changed: %s\n      not changed: %s' % (rel, ', '.join(changed), ', '.join(still)))
    print('\nTO COMPARE, questions changed and the answers on the page did not: %d' % len(second))
    for rel, moved in second:
        print('  %s\n      changed: %s' % (rel, ', '.join(moved)))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

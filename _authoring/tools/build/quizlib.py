"""Section checks, Try it boxes and module tests (Phase 3 S4): file format and validation.

One set of rules, used by build.py (build fails on a bad file), test_lessons.py and phase1/verify.py.
Grading lives only in 07_App/app.js (normalize, gradeItem); app_render_check.js runs it on every answer here.

Files (in _authoring/lessons/<module folder>/):
  <file id>-<lesson id>.quiz.json
    {"lesson": "<lesson id>",
     "sections": {"<## concept heading>": [question, ...]},        every concept section, at least 2 questions each
     "tryit": {"Try it" or "<Part label>": [box, ...]}}             at least 1 box; a part label is a bold
                                                                   "**Part N: ...**" lead-in inside ## Try it
       S5 M3: the app shows each Part's boxes right after that Part. Every "**Part ..." lead-in must use that form, and a
       lesson that has Part labels puts every box under its Part key ("Try it" only for lessons without Parts).
       Phase 4 P1 (Phase 3 M10 (8)): every "**Part ..." lead-in also has a blank line before it (unspaced_part_leads).
  module-test.json
    {"module": "<module number>", "questions": [question + "lesson": "<lesson id in this module>", ...]}
                                                                   every lesson of the module covered at least once
  question  {"type": "choice", "prompt", "options": [3 to 5], "answer": <index>, "explanation"}
            {"type": "fill", "prompt", "accepted": [2 or 3], "explanation"}
  Try it box: choice or fill (AUTO-GRADED), or
            {"type": "format", "prompt", "pattern": "^...$", "example", "explanation"}   FORMAT CHECK ONLY, not scored
            {"type": "self", "prompt", "expected", "explanation"}                      SELF-CHECK, not scored

Presence (Phase 3 S5): for every module listed in REQUIRED_MODULES, every lesson must have its .quiz.json and the
module its module-test.json; load_all reports each missing file as a problem (so build.py fails, and test_lessons.py
and verify.py fail). Other modules stay optional until their S5 session adds them to the list. Never remove a module.
"""
import collections
import json
import os
import re

import lessonlib as L

QUIZ_SUFFIX = '.quiz.json'
MODULE_TEST = 'module-test.json'
MIN_SECTION_QUESTIONS = 2
QUESTION_TYPES = ('choice', 'fill')
TRYIT_TYPES = ('choice', 'fill', 'format', 'self')
GRADED_TYPES = ('choice', 'fill')
# Modules whose quiz content is complete (S5). Each S5 session appends its modules; never remove one.
REQUIRED_MODULES = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '10', '11', '12', '13', '14', '15', '16', '17', '18', '19', '20', '21', '22', '23', '24', '25', '26', '27', '28', 'A', 'B', 'C', '0']
KEYS = {
    'choice': {'type', 'prompt', 'options', 'answer', 'explanation'},
    'fill': {'type', 'prompt', 'accepted', 'explanation'},
    'format': {'type', 'prompt', 'pattern', 'example', 'explanation'},
    'self': {'type', 'prompt', 'expected', 'explanation'},
}


def quiz_rel(l):
    """_authoring/lessons-relative path of a lesson's quiz file."""
    return L.source_rel(l)[:-3] + QUIZ_SUFFIX


def test_rel(m):
    return L.module_source_folder(m) + '/' + MODULE_TEST


def _text(v):
    return isinstance(v, str) and v.strip() != ''


def _squash(s):
    return re.sub(r'\s+', ' ', s.strip().lower())


def check_item(q, where, types, extra=()):
    """Problems with one question or Try it box."""
    if not isinstance(q, dict):
        return ['%s: not an object' % where]
    t = q.get('type')
    if t not in types:
        return ['%s: type %r not one of %s' % (where, t, '/'.join(types))]
    out = []
    keys = set(q)
    want = KEYS[t] | set(extra)
    if keys != want:
        out.append('%s: keys must be exactly %s (missing %s, unknown %s)'
                   % (where, sorted(want), sorted(want - keys), sorted(keys - want)))
    for k in ('prompt', 'explanation'):
        if not _text(q.get(k)):
            out.append('%s: %s is empty' % (where, k))
    if t == 'choice':
        opts, ans = q.get('options'), q.get('answer')
        if not (isinstance(opts, list) and 3 <= len(opts) <= 5 and all(_text(o) for o in opts)):
            out.append('%s: choice needs 3 to 5 non-empty options' % where)
        else:
            if len({_squash(o) for o in opts}) != len(opts):
                out.append('%s: duplicate options' % where)
            lens = [len(o) for o in opts]
            if max(lens) > 2 * min(lens) + 10:
                out.append('%s: option lengths are unbalanced: %s' % (where, opts))
            if isinstance(ans, bool) or not isinstance(ans, int) or not 0 <= ans < len(opts):
                out.append('%s: answer index %r out of range' % (where, ans))
    elif t == 'fill':
        acc = q.get('accepted')
        if not (isinstance(acc, list) and 2 <= len(acc) <= 3 and all(_text(a) for a in acc)):
            out.append('%s: fill-in needs 2 or 3 accepted answers' % where)
        elif len({_squash(a) for a in acc}) != len(acc):
            out.append('%s: accepted answers repeat' % where)
    elif t == 'format':
        pat, ex = q.get('pattern'), q.get('example')
        if not (_text(pat) and pat.startswith('^') and pat.endswith('$')):
            out.append('%s: pattern must be anchored ^...$' % where)
        else:
            try:
                if not (_text(ex) and re.fullmatch(pat, ex.strip())):
                    out.append('%s: example does not match the pattern' % where)
            except re.error as e:
                out.append('%s: pattern does not compile: %s' % (where, e))
    elif t == 'self':
        if not _text(q.get('expected')):
            out.append('%s: self-check needs "expected" (what a correct result looks like)' % where)
    return out


def _no_em_dash(obj, where):
    return ['%s: contains an em dash' % where] if L.EM_DASH in json.dumps(obj, ensure_ascii=False) else []


def tryit_labels(body):
    """Keys a Try it block may use: "Try it" and every bold "**Part N: label" lead-in inside ## Try it."""
    sec = dict(L.sections(body, 2)).get('Try it')
    if sec is None:
        return set()
    labels = {'Try it'}
    for m in re.finditer(r'^\*\*(Part [0-9A-Z]+: [^*(]+?)(?: \([^)]*\))?\.?\*\*', sec, re.M):
        labels.add(m.group(1).strip())
    return labels


def unplaceable_part_leads(body):
    """Bold "**Part ..." lead-ins inside ## Try it that are not in the "**Part N: label**" form (S5 M3: the app places each
    Part's boxes right after that Part, and finds the Part by this form only)."""
    sec = dict(L.sections(body, 2)).get('Try it') or ''
    return [m.group(0)[:70] for m in re.finditer(r'^\*\*Part\b[^\n]*', sec, re.M)
            if not re.match(r'^\*\*(Part [0-9A-Z]+: [^*(]+?)(?: \([^)]*\))?\.?\*\*', m.group(0))]


def unspaced_part_leads(body):
    """Phase 4 P1 (Phase 3 M10 (8)): bold "**Part ..." lead-ins inside ## Try it with no blank line before them. Markdown
    folds such a line into the paragraph or list above it, so the app shows no lead-in and cannot place that Part's boxes
    (10.8 Parts 5 and 6 in Phase 3 M10; only test_app test_14 caught it then). A lead-in on the line right after the
    ## Try it heading counts as having no blank line before it."""
    sec = dict(L.sections(body, 2)).get('Try it')
    if sec is None:
        return []
    lines = sec.split('\n')
    return [ln[:70] for i, ln in enumerate(lines) if re.match(r'^\*\*Part\b', ln) and (i == 0 or lines[i - 1].strip())]


def check_lesson_quiz(q, slug, concepts, body):
    """Problems with a lesson's quiz file. concepts = front-matter concepts; body = lesson Markdown (## headings)."""
    where = 'quiz %s' % slug
    if not isinstance(q, dict):
        return ['%s: not an object' % where]
    out = _no_em_dash(q, where)
    if set(q) != {'lesson', 'sections', 'tryit'}:
        out.append('%s: keys must be exactly lesson, sections, tryit (got %s)' % (where, sorted(q)))
    if q.get('lesson') != slug:
        out.append('%s: "lesson" is %r, expected %r' % (where, q.get('lesson'), slug))
    heads = [h for h, _ in L.sections(body, 2)]
    secs = q.get('sections')
    if not isinstance(secs, dict) or not secs:
        out.append('%s: sections must be a non-empty object' % where)
        secs = {}
    for c in concepts:
        if c not in secs:
            out.append('%s: no section check for concept %r' % (where, c))
    for head, items in secs.items():
        w = '%s section %r' % (where, head)
        if head not in concepts or head not in heads:
            out.append('%s: not a concept ## heading of the lesson' % w)
        if not isinstance(items, list) or len(items) < MIN_SECTION_QUESTIONS:
            out.append('%s: needs at least %d questions' % (w, MIN_SECTION_QUESTIONS))
            continue
        for i, item in enumerate(items):
            out += check_item(item, '%s #%d' % (w, i + 1), QUESTION_TYPES)
    tryit = q.get('tryit')
    labels = tryit_labels(body)
    if not isinstance(tryit, dict) or not tryit:
        out.append('%s: tryit must be a non-empty object' % where)
        tryit = {}
    for lead in unplaceable_part_leads(body):
        out.append('%s: Try it lead-in %r is not "**Part N: label**", so its boxes cannot sit under it' % (where, lead))
    for lead in unspaced_part_leads(body):
        out.append('%s: Try it lead-in %r has no blank line before it, so it folds into the line above' % (where, lead))
    if len(labels) > 1 and 'Try it' in tryit:
        out.append('%s: the lesson has Part labels, so every Try it box goes under its Part key, not "Try it"' % where)
    for key, items in tryit.items():
        w = '%s tryit %r' % (where, key)
        if key not in labels:
            out.append('%s: not "Try it" or a Part label inside ## Try it (have %s)' % (w, sorted(labels)))
        if not isinstance(items, list) or not items:
            out.append('%s: needs at least 1 box' % w)
            continue
        for i, item in enumerate(items):
            out += check_item(item, '%s #%d' % (w, i + 1), TRYIT_TYPES)
    return out


def check_module_test(t, number, lesson_slugs):
    where = 'module %s test' % number
    if not isinstance(t, dict):
        return ['%s: not an object' % where]
    out = _no_em_dash(t, where)
    if set(t) != {'module', 'questions'}:
        out.append('%s: keys must be exactly module, questions (got %s)' % (where, sorted(t)))
    if t.get('module') != number:
        out.append('%s: "module" is %r, expected %r' % (where, t.get('module'), number))
    qs = t.get('questions')
    if not isinstance(qs, list) or len(qs) < len(lesson_slugs):
        out.append('%s: needs at least %d questions (one per lesson)' % (where, len(lesson_slugs)))
        return out
    for i, item in enumerate(qs):
        w = '%s #%d' % (where, i + 1)
        out += check_item(item, w, QUESTION_TYPES, extra=('lesson',))
        if isinstance(item, dict) and item.get('lesson') not in lesson_slugs:
            out.append('%s: lesson %r is not in this module' % (w, item.get('lesson')))
    covered = {item.get('lesson') for item in qs if isinstance(item, dict)}
    for s in lesson_slugs:
        if s not in covered:
            out.append('%s: no question from lesson %s' % (where, s))
    return out


def missing_required(modules, quizzes, tests, required=None):
    """Presence problems for the required modules. modules = map or course-v3.js modules (number, lessons[slug]);
    quizzes = {slug: quiz}; tests = {module number: test}; required defaults to REQUIRED_MODULES."""
    req = REQUIRED_MODULES if required is None else required
    by_num = {m['number']: m for m in modules}
    out = []
    for n in req:
        m = by_num.get(n)
        if m is None:
            out.append('required module %r is not in the course map' % n)
            continue
        for l in m['lessons']:
            if l['slug'] not in quizzes:
                out.append('module %s is required complete: lesson %s has no valid quiz file' % (n, l['slug']))
        if n not in tests:
            out.append('module %s is required complete: it has no valid %s' % (n, MODULE_TEST))
    return out


def load_all(cur, lessons, sources):
    """Read every quiz and module-test file under _authoring/lessons.
    sources = {slug: (front matter, body)} of written lessons.
    Returns (quizzes {slug: obj}, tests {module number: obj}, problems). Problems include missing files of the
    REQUIRED_MODULES (S5 presence)."""
    by_quiz = {quiz_rel(l): l for l in lessons}
    by_test = {test_rel(m): m for m in cur['modules']}
    quizzes, tests, problems = {}, {}, []
    for dirpath, _d, files in os.walk(L.LESSONS_DIR):
        for name in sorted(files):
            if not (name.endswith(QUIZ_SUFFIX) or name == MODULE_TEST or (name.endswith('.json') and 'quiz' in name)):
                continue
            rel = os.path.relpath(os.path.join(dirpath, name), L.LESSONS_DIR).replace(os.sep, '/')
            try:
                with open(os.path.join(dirpath, name), encoding='utf-8') as f:
                    obj = json.load(f)
            except (OSError, ValueError) as e:
                problems.append('%s: not valid JSON: %s' % (rel, e))
                continue
            if rel in by_quiz:
                l = by_quiz[rel]
                if l['slug'] not in sources:
                    problems.append('%s: its lesson is not written' % rel)
                    continue
                fm, body = sources[l['slug']]
                p = check_lesson_quiz(obj, l['slug'], list(fm.get('concepts') or []), body)
                problems += ['%s: %s' % (rel, x) for x in p]
                if not p:
                    quizzes[l['slug']] = obj
            elif rel in by_test:
                m = by_test[rel]
                p = check_module_test(obj, m['number'], [l['slug'] for l in m['lessons']])
                problems += ['%s: %s' % (rel, x) for x in p]
                if not p:
                    tests[m['number']] = obj
            else:
                problems.append('%s: matches no lesson quiz path or module-test path' % rel)
    problems += missing_required(cur['modules'], quizzes, tests)
    return quizzes, tests, problems


# ------------------------------------------------------------------ Phase 5 step 3: cumulative checkpoints
# Files: _authoring/build/checkpoints/checkpoint-<N>.json (not under _authoring/lessons: load_all rejects any JSON
# there that is not a lesson quiz or a module test).
#   {"checkpoint": N, "after": "<module number>", "questions": [question + "lesson": "<lesson id>", ...]}
# Rules: exactly CHECKPOINT_QUESTIONS questions, module-test question rules (check_item), every lesson a written lesson
# in a module from the first module through "after" (map order); NEW questions only: no prompt equal, after
# prompt_key(), to a lesson quiz prompt (sections and Try it), a module-test prompt, another question in any checkpoint;
# weighted toward the newest block (the modules after the previous checkpoint): at least NEWEST_MIN questions from it
# and at least one from each of its modules; at least EARLIER_MIN from each earlier block.
# Presence: every checkpoint in REQUIRED_CHECKPOINTS must have its file. Append when a checkpoint is written; never remove.
CHECKPOINTS = ((1, '7'), (2, '13'), (3, '19'), (4, '28'))   # (number, the module it follows); PHASE5-PLAN step 3
CHECKPOINT_QUESTIONS = 25
NEWEST_MIN = 13
EARLIER_MIN = 2
REQUIRED_CHECKPOINTS = [1, 2, 3, 4]
CHECKPOINT_FILE = re.compile(r'^checkpoint-([1-9][0-9]*)\.json$')


def prompt_key(s):
    """Prompts compared for copying: lower case, every run of characters other than letters and digits one space."""
    return re.sub(r'[^a-z0-9]+', ' ', str(s).lower()).strip()


def existing_prompts(quizzes, tests):
    """prompt_key -> where, for every lesson quiz prompt (sections and Try it) and every module-test prompt."""
    out = {}
    for slug, q in quizzes.items():
        for part in ('sections', 'tryit'):
            for k, items in (q.get(part) or {}).items():
                for it in items:
                    out.setdefault(prompt_key(it.get('prompt', '')), 'lesson %s quiz' % slug)
    for n, t in tests.items():
        for it in t.get('questions') or []:
            out.setdefault(prompt_key(it.get('prompt', '')), 'module %s test' % n)
    return out


def checkpoint_blocks(module_numbers, number):
    """[(first index, last index)] of the module blocks a checkpoint covers, in map order; the last is the newest."""
    ends = [module_numbers.index(a) for n, a in CHECKPOINTS if n <= number]
    return [((ends[i - 1] + 1) if i else 0, e) for i, e in enumerate(ends)]


def check_checkpoint(cp, number, after, modules, written, known):
    """Problems with one checkpoint. modules = map modules in order (number, lessons[slug]); written = slugs of
    written lessons; known = prompt_key -> where (existing prompts and earlier checkpoints' prompts)."""
    where = 'checkpoint %s' % number
    if not isinstance(cp, dict):
        return ['%s: not an object' % where]
    out = _no_em_dash(cp, where)
    if set(cp) != {'checkpoint', 'after', 'questions'}:
        out.append('%s: keys must be exactly checkpoint, after, questions (got %s)' % (where, sorted(cp)))
    if cp.get('checkpoint') != number:
        out.append('%s: "checkpoint" is %r, expected %r' % (where, cp.get('checkpoint'), number))
    if cp.get('after') != after:
        out.append('%s: "after" is %r, expected %r' % (where, cp.get('after'), after))
    qs = cp.get('questions')
    if not isinstance(qs, list) or len(qs) != CHECKPOINT_QUESTIONS:
        out.append('%s: needs exactly %d questions (got %s)' % (where, CHECKPOINT_QUESTIONS, len(qs) if isinstance(qs, list) else qs))
        if not isinstance(qs, list):
            return out
    nums = [m['number'] for m in modules]
    if after not in nums:
        return out + ['%s: module %r is not in the course map' % (where, after)]
    blocks = checkpoint_blocks(nums, number)
    module_of = {l['slug']: i for i, m in enumerate(modules) for l in m['lessons']}
    last = blocks[-1][1]
    per_module = collections.Counter()
    seen = {}
    for i, item in enumerate(qs):
        w = '%s #%d' % (where, i + 1)
        out += check_item(item, w, QUESTION_TYPES, extra=('lesson',))
        if not isinstance(item, dict):
            continue
        s = item.get('lesson')
        if s not in module_of:
            out.append('%s: lesson %r is not in the course map' % (w, s))
        elif module_of[s] > last:
            out.append('%s: lesson %r is in module %s, outside this checkpoint (modules %s to %s)'
                       % (w, s, nums[module_of[s]], nums[0], after))
        elif s not in written:
            out.append('%s: lesson %r is not written' % (w, s))
        else:
            per_module[module_of[s]] += 1
        k = prompt_key(item.get('prompt', ''))
        if k in seen:
            out.append('%s: prompt repeats %s' % (w, seen[k]))
        elif k in known:
            out.append('%s: prompt copies a prompt in %s' % (w, known[k]))
        seen.setdefault(k, w)
    first, end = blocks[-1]
    newest = sum(per_module[j] for j in range(first, end + 1))
    if newest < NEWEST_MIN:
        out.append('%s: %d questions from the newest block (modules %s to %s), needs at least %d'
                   % (where, newest, nums[first], nums[end], NEWEST_MIN))
    for j in range(first, end + 1):
        if not per_module[j]:
            out.append('%s: no question from module %s (newest block)' % (where, nums[j]))
    for a, b in blocks[:-1]:
        n = sum(per_module[j] for j in range(a, b + 1))
        if n < EARLIER_MIN:
            out.append('%s: %d questions from modules %s to %s, needs at least %d' % (where, n, nums[a], nums[b], EARLIER_MIN))
    return out


def load_checkpoints(folder, modules, written, quizzes, tests, required=None):
    """Read and check every checkpoint file in folder. Returns (checkpoints [{number, after, covers, questions}] in
    order, problems). quizzes and tests are the whole course's (load_all, before a release drops any)."""
    req = REQUIRED_CHECKPOINTS if required is None else required
    expected = dict(CHECKPOINTS)
    nums = [m['number'] for m in modules]
    known = existing_prompts(quizzes, tests)
    found, problems = {}, []
    names = sorted(os.listdir(folder)) if os.path.isdir(folder) else []
    for name in names:
        rel = 'checkpoints/' + name
        mm = CHECKPOINT_FILE.match(name)
        if not mm or int(mm.group(1)) not in expected:
            problems.append('%s: not a checkpoint file (checkpoint-N.json, N one of %s)' % (rel, sorted(expected)))
            continue
        try:
            with open(os.path.join(folder, name), encoding='utf-8') as f:
                found[int(mm.group(1))] = json.load(f)
        except (OSError, ValueError) as e:
            problems.append('%s: not valid JSON: %s' % (rel, e))
    built = []
    for n in sorted(found):
        cp = found[n]
        p = check_checkpoint(cp, n, expected[n], modules, written, known)
        problems += ['checkpoints/checkpoint-%d.json: %s' % (n, x) for x in p]
        for i, item in enumerate(cp.get('questions') or [] if isinstance(cp, dict) else []):
            if isinstance(item, dict):
                known.setdefault(prompt_key(item.get('prompt', '')), 'checkpoint %d #%d' % (n, i + 1))
        if not p:
            built.append({'number': n, 'after': expected[n], 'covers': nums[:nums.index(expected[n]) + 1],
                          'questions': cp['questions']})
    for n in req:
        if n not in found:
            problems.append('checkpoint %d is required: checkpoints/checkpoint-%d.json is missing' % (n, n))
    return built, problems

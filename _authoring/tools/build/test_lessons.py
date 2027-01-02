"""Lesson test suite. Run everything with:  python test_all.py
(or just these tests:  python -m unittest test_lessons -v  from this folder)

Checks every lesson file against the map and the Lesson Standard. Each failing
lesson is reported by name so one bad file doesn't hide the others.
"""
import base64
import concurrent.futures
import datetime
import hashlib
import html
import importlib.util
import json
import os
import pathlib
import posixpath
import re
import shutil
import subprocess
import sys
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lessonlib as L  # noqa: E402
import quizlib as Q  # noqa: E402

CUR, LESSONS = L.load_map()
BY_SLUG = {l['slug']: l for l in LESSONS}
FILES = L.lesson_files()
MIN_WORDS, MAX_WORDS = 1500, 6000  # ceiling raised from 4000 on November 12, 2026 (pass 3, Owner: lessons may go over 4,000 words)


def load(rel):
    fm, body, raw = L.read_lesson(os.path.join(L.LESSONS_DIR, rel))
    return fm, body, raw


class EachLesson(unittest.TestCase):
    """One subTest per lesson file, so every problem in every lesson is listed."""

    def each(self):
        for rel in FILES:
            with self.subTest(lesson=rel):
                yield (rel,) + load(rel)

    # ---------------------------------------------------------- front matter vs map
    def test_front_matter_keys_and_types(self):
        for rel, fm, _b, _r in self.each():
            missing = [k for k in L.REQUIRED_KEYS if k not in fm]
            self.assertFalse(missing, 'missing front matter keys %s' % missing)
            self.assertIn(fm['status'], L.STATUSES)
            self.assertIsInstance(fm['minutes'], int)
            self.assertGreater(fm['minutes'], 0)
            self.assertIsInstance(fm['uses'], list)
            self.assertIsInstance(fm['concepts'], list)
            self.assertTrue(fm['concepts'], 'a lesson teaches at least one concept')
            verified = L.parse_date(fm['verified'])
            self.assertLessEqual(verified, datetime.date.today() + datetime.timedelta(days=1), 'verified date is in the future')

    def test_front_matter_matches_map(self):
        for rel, fm, _b, _r in self.each():
            l = BY_SLUG.get(fm.get('id'))
            self.assertIsNotNone(l, 'id %r is not in the map' % fm.get('id'))
            self.assertEqual(rel, L.source_rel(l), 'file is in the wrong place or misnamed')
            self.assertEqual(str(fm['module']), l['module']['number'], 'module disagrees with the map')
            self.assertEqual(fm['title'], l['title'], 'title disagrees with the map')
            self.assertEqual(sorted(fm['uses']), sorted(l['uses']), 'uses disagrees with the map')

    # ---------------------------------------------------------- anatomy
    def test_sections_present_and_in_order(self):
        for rel, fm, body, _r in self.each():
            heads = [h for h, _ in L.sections(body, 2)]
            expected = L.HEAD_SECTIONS + list(fm['concepts']) + L.TAIL_SECTIONS
            self.assertEqual(heads, expected, 'the ## headings must be the standard sections with one per concept, in order')
            self.assertTrue(re.match(r'^\s*# %s\s*$' % re.escape(fm['title']), body.split('\n## ')[0], re.M),
                            'body must start with "# <title>"')

    def test_concept_sections(self):
        for rel, fm, body, _r in self.each():
            concept = dict(L.sections(body, 2))
            for name in fm['concepts']:
                subs = [h for h, _ in L.sections(concept.get(name, ''), 3)]
                self.assertTrue(any(h.startswith('Worked example') for h in subs), '%s: no "### Worked example"' % name)
                self.assertEqual(subs[-1:], ['Check your understanding'], '%s: must end with "### Check your understanding"' % name)
                checks = L.numbered_items(dict(L.sections(concept[name], 3))['Check your understanding'])
                self.assertTrue(2 <= len(checks) <= 3, '%s: needs 2 or 3 check questions, has %d' % (name, len(checks)))

    def test_every_check_question_is_answered(self):
        for rel, fm, body, _r in self.each():
            sec = dict(L.sections(body, 2))
            asked = []
            for name in fm['concepts']:
                asked += L.numbered_items(dict(L.sections(sec.get(name, ''), 3)).get('Check your understanding', ''))
            self.assertEqual(asked, list(range(1, len(asked) + 1)), 'check questions should be numbered 1..n across the lesson')
            answers = sec.get('Check your answers', '')
            first_block = re.split(r'\n\*\*Try it answers', answers)[0]
            self.assertEqual(L.numbered_items(first_block), asked, 'Check your answers must answer every check question, in order')
            self.assertIn('Try it answers', answers, 'Check your answers must include the Try it answers')

    NEAR_COPY = 0.8   # Phase G (December 19, 2026)

    def test_check_questions_are_not_quiz_copies(self):
        """Phase G: an open "Check your understanding" question must not copy its section check. Its difflib ratio
        (lower case) against every quiz prompt of the same concept stays under NEAR_COPY; the app shows the two one
        after the other, so a near-copy asks the learner the same thing twice."""
        import difflib
        for rel, fm, body, _r in self.each():
            qpath = os.path.join(L.LESSONS_DIR, rel[:-3] + '.quiz.json')
            if not os.path.exists(qpath):
                continue
            with open(qpath, encoding='utf-8') as f:
                quiz = json.load(f)
            sec = dict(L.sections(body, 2))
            close = []
            for name, items in quiz.get('sections', {}).items():
                cyu = dict(L.sections(sec.get(name, ''), 3)).get('Check your understanding', '')
                for m in re.finditer(r'^(\d+)\.\s+(.*)$', cyu, re.M):
                    for it in items:
                        r = difflib.SequenceMatcher(None, m.group(2).lower(), it['prompt'].lower()).ratio()
                        if r >= self.NEAR_COPY:
                            close.append('question %s is %.2f like the quiz prompt %r' % (m.group(1), r, it['prompt'][:60]))
            self.assertEqual(close, [], 'rewrite these as explain-it prompts')

    def test_outcomes_and_mistakes_counts(self):
        for rel, fm, body, _r in self.each():
            sec = dict(L.sections(body, 2))
            outcomes = re.findall(r'^- ', sec["What you'll be able to do"], re.M)
            self.assertTrue(3 <= len(outcomes) <= 5, 'needs 3 to 5 outcomes, has %d' % len(outcomes))
            mistakes = re.findall(r'^\*\*[^*]+\*\*', sec['Common mistakes'], re.M)
            self.assertTrue(3 <= len(mistakes) <= 5, 'needs 3 to 5 common mistakes (each starting with a bold line), has %d' % len(mistakes))

    def test_summary_and_key_terms(self):
        for rel, fm, body, _r in self.each():
            summary = dict(L.sections(body, 2))['Summary']
            parts = summary.split('### Key terms')
            self.assertEqual(len(parts), 2, 'Summary needs a "### Key terms" list')
            bullets = re.findall(r'^- ', parts[0], re.M)
            self.assertTrue(5 <= len(bullets) <= 8, 'Summary needs 5 to 8 bullets, has %d' % len(bullets))
            self.assertLess(L.word_count(parts[0]), 300, 'Summary bullets should be under 300 words')
            terms = re.findall(r'^- \*\*([^*]+?):?\*\*', parts[1], re.M)
            self.assertTrue(terms, 'Key terms list is empty')
            teaching = body.split('\n## Summary')[0]
            for t in terms:
                self.assertIn('**%s**' % t.rstrip(':').lower(), teaching.lower(), 'key term %r is never bolded where it is taught' % t)

    def test_teaching_length(self):
        for rel, fm, body, _r in self.each():
            teaching = body.split('\n## Try it')[0]
            n = L.word_count(teaching)
            self.assertTrue(MIN_WORDS <= n <= MAX_WORDS, 'teaching text is %d words; the standard allows %d to %d' % (n, MIN_WORDS, MAX_WORDS))

    def test_sources_listed(self):
        for rel, fm, body, _r in self.each():
            src = dict(L.sections(body, 2))['Sources and further reading']
            self.assertRegex(src, r'\]\(https://', 'Sources needs at least one https link')
            self.assertNotRegex(src, r'\]\(http://', 'use https links in Sources')

    # ---------------------------------------------------------- style and links
    def test_no_em_dashes(self):
        for rel, _fm, _b, raw in self.each():
            lines = [i + 1 for i, line in enumerate(raw.split('\n')) if L.EM_DASH in line]
            self.assertFalse(lines, 'em dash on line(s) %s' % lines)

    def test_lesson_links_resolve_and_respect_order(self):
        for rel, fm, body, _r in self.each():
            here = BY_SLUG[fm['id']]['order'] if fm['id'] in BY_SLUG else None
            forward = 0
            for label, slug, _frag in L.LESSON_LINK.findall(body):
                self.assertIn(slug, BY_SLUG, 'link to unknown lesson id %r' % slug)
                if here is not None and slug in BY_SLUG and BY_SLUG[slug]['order'] > here:
                    forward += 1
            # the standard allows a single "you'll go deeper in" pointer per section; cap at one per concept
            self.assertLessEqual(forward, len(fm['concepts']), 'too many forward links (%d)' % forward)
            self.assertNotRegex(body, r'\]\(lesson:[^)]*[A-Z_ ]', 'lesson links use the lowercase slug')

    def test_uses_are_recapped_in_before_you_start(self):
        for rel, fm, body, _r in self.each():
            before = dict(L.sections(body, 2))['Before you start']
            linked = {s for _l, s, _f in L.LESSON_LINK.findall(before)}
            missing = [u for u in fm['uses'] if u not in linked]
            self.assertFalse(missing, 'Before you start must recap and link every lesson in uses: %s' % missing)

    def test_commands_are_labeled(self):
        """A shell block must say where it runs, on the line just before it."""
        for rel, _fm, body, _r in self.each():
            lines = body.split('\n')
            for i, line in enumerate(lines):
                if re.match(r'^```(bash|sh|shell|console|powershell|ps1|pwsh)\s*$', line):
                    prev = next((x for x in reversed(lines[:i]) if x.strip()), '')
                    self.assertRegex(prev, r'\*\*(Linux|Windows PowerShell|Browser)\*\*',
                                     'line %d: command block not labeled Linux, Windows PowerShell or Browser' % (i + 1))


class Missions(unittest.TestCase):
    """mission.md in a module folder: standard sections, links only to lessons in this module or earlier."""

    def test_missions(self):
        for m in CUR['modules']:
            path = os.path.join(L.LESSONS_DIR, L.mission_source_rel(m))
            if not os.path.exists(path):
                continue
            with self.subTest(mission=L.mission_source_rel(m)):
                text = open(path, encoding='utf-8').read().replace('\r\n', '\n')
                self.assertTrue(text.startswith('# '), 'must start with "# <title>"')
                self.assertEqual([h for h, _ in L.sections(text, 2)], L.MISSION_SECTIONS, 'mission sections must be the standard ones, in order')
                self.assertNotIn(L.EM_DASH, text, 'em dash')
                last = max(BY_SLUG[l['slug']]['order'] for l in m['lessons'])
                for _label, slug, _f in L.LESSON_LINK.findall(text):
                    self.assertIn(slug, BY_SLUG, 'unknown lesson %r' % slug)
                    self.assertLessEqual(BY_SLUG[slug]['order'], last, 'mission links forward to %s' % slug)
                tasks = L.numbered_items(dict(L.sections(text, 2))['Your tasks'])
                self.assertGreaterEqual(len(tasks), 3, 'needs at least 3 numbered tasks')


class Collection(unittest.TestCase):
    def test_no_stray_files(self):
        known = {L.source_rel(l) for l in LESSONS}
        stray = [f for f in FILES if f not in known]
        self.assertFalse(stray, 'lesson files that match no map lesson: %s' % stray)

    def test_skeleton_has_every_module_folder(self):
        for m in CUR['modules']:
            self.assertTrue(os.path.isdir(os.path.join(L.LESSONS_DIR, L.module_source_folder(m))), L.module_source_folder(m))

    def test_written_in_order_within_modules(self):
        """Lessons are written in order: a lesson exists only if the ones it uses exist."""
        written = {load(f)[0]['id'] for f in FILES}
        for slug in written:
            for u in BY_SLUG[slug]['uses'] if slug in BY_SLUG else []:
                self.assertIn(u, written, '%s uses %s, which is not written yet' % (slug, u))

    def test_quiz_files(self):
        """S4: every quiz / module-test file under _authoring/lessons is valid (quizlib rules; format in quizlib.py).
        Replaces the pre-S4 flat-format check line by line: type choice|fill, prompt and explanation non-empty,
        3 to 5 options, answer in range, balanced option lengths, 2 or 3 accepted answers, file name ends with its
        lesson id (now: exact path of a map lesson) all kept; plus the S4 rules. Presence: required for the modules in
        quizlib.REQUIRED_MODULES (S5; load_all reports each missing file, see QuizRules.test_required_modules_present)."""
        sources = {}
        for rel in FILES:
            fm, body, _ = load(rel)
            sources[fm['id']] = (fm, body)
        quizzes, tests, problems = Q.load_all(CUR, LESSONS, sources)
        self.assertEqual(problems, [])
        for dirpath, _d, files in os.walk(L.LESSONS_DIR):
            for name in set(files) - {'README.txt'}:
                if name.endswith(Q.QUIZ_SUFFIX):
                    self.assertIn(name[:-len(Q.QUIZ_SUFFIX)].split('-', 2)[-1], quizzes, name)


class QuizRules(unittest.TestCase):
    """Each quizlib rule rejects a bad file (mutation tests on a copy of a good one)."""
    BODY = ('# T\n\n## Why this matters\n\nx\n\n## Alpha\n\nx\n\n## Beta\n\nx\n\n## Try it\n\n'
            '**Part 1: do a thing (about 5 minutes).** x\n\n## Check your answers\n\nx\n')
    CONCEPTS = ['Alpha', 'Beta']

    def good(self):
        ch = {'type': 'choice', 'prompt': 'p', 'options': ['aa', 'bb', 'cc'], 'answer': 1, 'explanation': 'e'}
        fi = {'type': 'fill', 'prompt': 'p', 'accepted': ['x', 'the x'], 'explanation': 'e'}
        return {'lesson': 's', 'sections': {'Alpha': [dict(ch), dict(fi)], 'Beta': [dict(ch), dict(ch)]},
                'tryit': {'Part 1: do a thing': [dict(fi),
                    {'type': 'format', 'prompt': 'p', 'pattern': '^[0-9]+$', 'example': '42', 'explanation': 'e'},
                    {'type': 'self', 'prompt': 'p', 'expected': 'what it looks like', 'explanation': 'e'}]}}

    def bad(self, mutate):
        q = self.good()
        mutate(q)
        return Q.check_lesson_quiz(q, 's', self.CONCEPTS, self.BODY)

    def test_good_passes(self):
        self.assertEqual(Q.check_lesson_quiz(self.good(), 's', self.CONCEPTS, self.BODY), [])

    def test_each_rule_rejects(self):
        cases = {
            'answer index out of range': lambda q: q['sections']['Alpha'][0].update(answer=3),
            'answer is a bool': lambda q: q['sections']['Alpha'][0].update(answer=True),
            'one question in a section': lambda q: q['sections']['Beta'].pop(),
            'em dash': lambda q: q['sections']['Alpha'][0].update(prompt='a \u2014 b'),
            'wrong lesson id': lambda q: q.update(lesson='other'),
            'heading not in lesson': lambda q: q['sections'].update(Gamma=q['sections']['Beta']),
            'concept without a check': lambda q: q['sections'].pop('Beta'),
            'tryit key not a part label': lambda q: q['tryit'].update({'Part 9: nope': [q['tryit']['Part 1: do a thing'][0]]}),
            'Try it key in a lesson with Parts (S5 M3)': lambda q: q['tryit'].update({'Try it': [q['tryit']['Part 1: do a thing'][0]]}),
            'no tryit': lambda q: q.update(tryit={}),
            'unknown type': lambda q: q['sections']['Alpha'][0].update(type='essay'),
            'self in a section check': lambda q: q['sections']['Alpha'].append(q['tryit']['Part 1: do a thing'][2]),
            'two options': lambda q: q['sections']['Alpha'][0].update(options=['aa', 'bb']),
            'unbalanced options': lambda q: q['sections']['Alpha'][0].update(options=['a', 'b', 'c' * 40]),
            'one accepted answer': lambda q: q['sections']['Alpha'][1].update(accepted=['x']),
            'repeated accepted answer': lambda q: q['sections']['Alpha'][1].update(accepted=['x', ' X ']),
            'empty explanation': lambda q: q['sections']['Alpha'][1].update(explanation=' '),
            'extra key': lambda q: q['sections']['Alpha'][1].update(hint='h'),
            'unanchored pattern': lambda q: q['tryit']['Part 1: do a thing'][1].update(pattern='[0-9]+'),
            'example fails pattern': lambda q: q['tryit']['Part 1: do a thing'][1].update(example='abc'),
            'self without expected': lambda q: q['tryit']['Part 1: do a thing'][2].update(expected=''),
        }
        for name, f in cases.items():
            with self.subTest(rule=name):
                self.assertNotEqual(self.bad(f), [], name)

    def test_tryit_parts_placeable(self):
        """S5 M3 (Owner: boxes under each Part): a Part lead-in in another form is rejected; a lesson without Parts may still
        use the plain "Try it" key."""
        for lead in ('**Part 2. other thing**', '**Part 2 (lab only): other thing**', '**Part 2: other (x). More.**'):
            with self.subTest(lead=lead):
                body = self.BODY.replace('\n\n## Check', '\n\n' + lead + ' y\n\n## Check')
                self.assertTrue(any('cannot sit under it' in p for p in Q.check_lesson_quiz(self.good(), 's', self.CONCEPTS, body)))
        q = self.good()
        q['tryit'] = {'Try it': q['tryit'].pop('Part 1: do a thing')}
        body = self.BODY.replace('**Part 1: do a thing (about 5 minutes).** x', 'Do a thing.')
        self.assertEqual(Q.check_lesson_quiz(q, 's', self.CONCEPTS, body), [])

    def test_module_test_rules(self):
        q = {'type': 'choice', 'prompt': 'p', 'options': ['aa', 'bb', 'cc'], 'answer': 0, 'explanation': 'e'}
        good = {'module': '1', 'questions': [dict(q, lesson='a'), dict(q, lesson='b')]}
        self.assertEqual(Q.check_module_test(good, '1', ['a', 'b']), [])
        for name, t in {
            'lesson not covered': {'module': '1', 'questions': [dict(q, lesson='a'), dict(q, lesson='a')]},
            'lesson from another module': {'module': '1', 'questions': [dict(q, lesson='a'), dict(q, lesson='z')]},
            'wrong module number': dict(good, module='2'),
            'too few questions': {'module': '1', 'questions': [dict(q, lesson='a')]},
            'no lesson field': {'module': '1', 'questions': [q, dict(q, lesson='b')]},
        }.items():
            with self.subTest(rule=name):
                self.assertNotEqual(Q.check_module_test(t, '1', ['a', 'b']), [], name)

    def test_rewritten_test_rules(self):
        """Audit R-24: a rewritten module test gives nothing away by option length, repeats no lesson question and mixes its lessons."""
        def q(right, wrong, lesson, prompt):
            return {'type': 'choice', 'prompt': prompt, 'options': [right] + wrong, 'answer': 0, 'explanation': 'e', 'lesson': lesson}
        good = [q('a' * 9, ['b' * 7, 'c' * 11, 'd' * 9], x, p) for x, p in
                (('a', 'One host sends too much'), ('b', 'Which rule fires?'), ('a', 'Who owns it now?'), ('b', 'What is missing here?'))]
        lessons = ['Name the port that a web server uses by default']
        ev = {'log': {'title': 'A log', 'text': '\n'.join('line %d' % i for i in range(6))}}
        test = {'module': '1', 'revised': '2027-01-02', 'questions': good, 'evidence': ev}
        prompts = {'a': lessons, 'b': [], 'z': ['Which port does SSH use?']}

        def found(t=None, of=None, **change):
            return Q.rewritten_problems('1', dict(t or test, **change), dict(prompts, **(of or {})), {'z'})
        self.assertEqual(found(), [])
        self.assertEqual(Q.guess_scores([q('aaaa', ['bb', 'cccc'], 'a', 'p')]), (50.0, 0.0))
        back = dict(good[0], lesson='z', prompt='Two rules open one port. Which one is used?')
        self.assertEqual(found(review=[back]), [])
        for name, got in (
                ('longest wins', found(questions=[dict(x, options=['a' * 12] + x['options'][1:]) for x in good])),
                ('shortest wins', found(questions=[dict(x, options=['a' * 6] + x['options'][1:]) for x in good])),
                ('asks a lesson question again', found(of={'b': ['Which rule fires now?']})),
                ('in lesson order', found(questions=good[::2] + good[1::2])),
                ('no excerpt', found(evidence={})),
                ('looks back at its own module', found(review=[dict(back, lesson='a')])),
                ('looking back copies a lesson question', found(review=[dict(back, prompt='Which port does SSH use now?')])),
                ('too many asked again', found(questions=[dict(x, again=True) for x in good + good[:2]]))):
            with self.subTest(rule=name):
                self.assertEqual(len(got), 1, '%s: %s' % (name, got))
        self.assertEqual(found(of={'b': ['Which rule fires now?']}, questions=[dict(x, **({'again': True} if x['prompt'] == 'Which rule fires?' else {})) for x in good]), [])

    def test_evidence_rules(self):
        """Audit R-24 (MF-118): an excerpt is short, is read by three questions or more, and those stand together."""
        def q(lesson, e=None, n=0):
            return dict({'type': 'choice', 'prompt': 'p%d' % n, 'options': ['a', 'b', 'c'], 'answer': 0, 'explanation': 'e', 'lesson': lesson}, **({'evidence': e} if e else {}))
        text = '\n'.join('line %d' % i for i in range(6))
        good = {'module': '1', 'evidence': {'log': {'title': 'A log', 'text': text}}, 'questions': [q('a', 'log', 1), q('a', 'log', 2), q('b', 'log', 3), q('b', None, 4)]}
        self.assertEqual(Q.check_module_test(good, '1', ['a', 'b']), [])
        g = good['questions']
        for name, t in (('read by two', dict(good, questions=[g[0], g[1], dict(g[3], prompt='x'), g[3]])),
                        ('apart', dict(good, questions=[g[0], g[1], g[3], g[2]])),
                        ('unknown name', dict(good, questions=g + [q('a', 'other', 5)])),
                        ('too long', dict(good, evidence={'log': {'title': 'A log', 'text': '\n'.join('x' * 21)}})),
                        ('too wide', dict(good, evidence={'log': {'title': 'A log', 'text': text + '\n' + 'x' * 121}})),
                        ('no title', dict(good, evidence={'log': {'title': '', 'text': text}})),
                        ('bad day', dict(good, revised='January 2')),
                        ('unknown key', dict(good, extra=1)),
                        ('looks back at its own lesson', dict(good, review=[q('a', None, 6)]))):
            with self.subTest(rule=name):
                self.assertNotEqual(Q.check_module_test(t, '1', ['a', 'b']), [], name)

    def test_required_modules_present(self):
        """S5: Module 1 stays required; every required module has every lesson's quiz file and its module test on disk,
        all valid; and missing_required reports each one taken away (and an unknown required module).
        S5 Module 2: '2' joins '1'; S5 Module 3: '3' joins them; S5 Module 4: '4'; S5 Module 5: '5'; S5 Module 6: '6'; S5 Module 7: '7'; S5 Module 8: '8'; S5 Module 9: '9'; S5 Module 10: '10'; S5 Module 11: '11'; S5 Module 12: '12'; S5 Module 13: '13'; S5 Module 14: '14'; S5 Module 15: '15'; S5 Module 16: '16'; S5 Module 17: '17'; S5 Module 18: '18'; S5 Module 19: '19'; S5 Module 20: '20'; S5 Module 21: '21'; S5 Module 22: '22'; S5 Module 23: '23'; S5 Module 24: '24'; S5 Module 25: '25'; S5 Module 26: '26'; S5 Module 27: '27'; S5 Module 28: '28'; S5 Module A: 'A'; S5 Module B: 'B'; all are asserted so none can be dropped from the list."""
        self.assertIn('1', Q.REQUIRED_MODULES)
        self.assertIn('0', Q.REQUIRED_MODULES)
        self.assertIn('2', Q.REQUIRED_MODULES)
        self.assertIn('3', Q.REQUIRED_MODULES)
        self.assertIn('4', Q.REQUIRED_MODULES)
        self.assertIn('5', Q.REQUIRED_MODULES)
        self.assertIn('6', Q.REQUIRED_MODULES)
        self.assertIn('7', Q.REQUIRED_MODULES)
        self.assertIn('8', Q.REQUIRED_MODULES)
        self.assertIn('9', Q.REQUIRED_MODULES)
        self.assertIn('10', Q.REQUIRED_MODULES)
        self.assertIn('11', Q.REQUIRED_MODULES)
        self.assertIn('12', Q.REQUIRED_MODULES)
        self.assertIn('13', Q.REQUIRED_MODULES)
        self.assertIn('14', Q.REQUIRED_MODULES)
        self.assertIn('15', Q.REQUIRED_MODULES)
        self.assertIn('16', Q.REQUIRED_MODULES)
        self.assertIn('17', Q.REQUIRED_MODULES)
        self.assertIn('18', Q.REQUIRED_MODULES)
        self.assertIn('19', Q.REQUIRED_MODULES)
        self.assertIn('20', Q.REQUIRED_MODULES)
        self.assertIn('21', Q.REQUIRED_MODULES)
        self.assertIn('22', Q.REQUIRED_MODULES)
        self.assertIn('23', Q.REQUIRED_MODULES)
        self.assertIn('24', Q.REQUIRED_MODULES)
        self.assertIn('25', Q.REQUIRED_MODULES)
        self.assertIn('26', Q.REQUIRED_MODULES)
        self.assertIn('27', Q.REQUIRED_MODULES)
        self.assertIn('28', Q.REQUIRED_MODULES)
        self.assertIn('A', Q.REQUIRED_MODULES)
        self.assertIn('B', Q.REQUIRED_MODULES)
        self.assertIn('C', Q.REQUIRED_MODULES)
        sources = {}
        for rel in FILES:
            fm, body, _ = load(rel)
            sources[fm['id']] = (fm, body)
        quizzes, tests, problems = Q.load_all(CUR, LESSONS, sources)
        self.assertEqual(problems, [])
        mods = {m['number']: m for m in CUR['modules']}
        self.assertEqual(Q.missing_required(CUR['modules'], quizzes, tests), [])
        for n in Q.REQUIRED_MODULES:
            m = mods[n]
            self.assertTrue(os.path.isfile(os.path.join(L.LESSONS_DIR, Q.test_rel(m))), 'module %s: no module-test.json' % n)
            self.assertIn(n, tests)
            self.assertGreater(len(m['lessons']), 0)
            for l in m['lessons']:
                with self.subTest(module=n, lesson=l['slug']):
                    self.assertTrue(os.path.isfile(os.path.join(L.LESSONS_DIR, Q.quiz_rel(BY_SLUG[l['slug']]))))
                    self.assertIn(l['slug'], quizzes)
                    fewer = {k: v for k, v in quizzes.items() if k != l['slug']}
                    self.assertNotEqual(Q.missing_required(CUR['modules'], fewer, tests), [])
            with self.subTest(module=n, missing='module test'):
                self.assertNotEqual(Q.missing_required(CUR['modules'], quizzes, {k: v for k, v in tests.items() if k != n}), [])
        self.assertNotEqual(Q.missing_required(CUR['modules'], quizzes, tests, required=['no-such-module']), [])


class CommandComments(unittest.TestCase):
    """S5C: in every module of lessonlib.COMMENTED_MODULES, each command line in each shell block of each lesson and the
    Mission has its own plain-English comment line directly above it (lessonlib.uncommented has the exact rule)."""

    GOOD_BASH = '\n'.join([
        'FENCEbash', '# Make a folder', 'mkdir -p ~/lab', '',
        '# Write a two-line script; the body is file content, not commands', "cat > s.sh <<'EOF'", 'echo inside', 'ls', 'EOF',
        '# Count matches; the pipe carries on to the next line', 'grep -c x file |', '  sort',
        '# Fetch quietly; the backslash continues the command', 'curl -s \\', '  https://example.com',
        '# For each name', 'for f in a b; do', '  # print it', '  echo "$f"', 'done',
        '# Run the next lines in a subshell', '(', '# go to /tmp inside it', 'cd /tmp', ')',
        "# Run Python with a program spread over an open quote", "python3 -c '", 'import sys', "print(1)'", 'FENCE'])
    GOOD_PS = '\n'.join([
        'FENCEpowershell', '# List running services', 'Get-Service |', '  Where-Object Status -eq Running',
        '# Build a table', '$h = @{', '  A = 1', '}',
        '# For each number', 'foreach ($x in 1..2) {', '  # show it', '  $x', '}',
        '# Keep a two-line string', '$s = @"', 'line one', 'line two', '"@', 'FENCE'])

    def fix(self, t):
        return t.replace('FENCE', '```')

    def test_commented_modules_list(self):
        """Append-only list of real module numbers; S5C sessions add one assertIn per module so none can be dropped."""
        self.assertIsInstance(L.COMMENTED_MODULES, list)
        self.assertIn('C', L.COMMENTED_MODULES)
        self.assertIn('0', L.COMMENTED_MODULES)
        self.assertIn('B', L.COMMENTED_MODULES)
        self.assertIn('A', L.COMMENTED_MODULES)
        self.assertIn('28', L.COMMENTED_MODULES)
        self.assertIn('27', L.COMMENTED_MODULES)
        self.assertIn('26', L.COMMENTED_MODULES)
        self.assertIn('25', L.COMMENTED_MODULES)
        self.assertIn('24', L.COMMENTED_MODULES)
        self.assertIn('23', L.COMMENTED_MODULES)
        self.assertIn('22', L.COMMENTED_MODULES)
        self.assertIn('21', L.COMMENTED_MODULES)
        self.assertIn('20', L.COMMENTED_MODULES)
        self.assertIn('19', L.COMMENTED_MODULES)
        self.assertIn('18', L.COMMENTED_MODULES)
        self.assertIn('17', L.COMMENTED_MODULES)
        self.assertIn('16', L.COMMENTED_MODULES)
        self.assertIn('15', L.COMMENTED_MODULES)
        self.assertIn('14', L.COMMENTED_MODULES)
        self.assertIn('13', L.COMMENTED_MODULES)
        self.assertIn('12', L.COMMENTED_MODULES)
        self.assertIn('11', L.COMMENTED_MODULES)
        self.assertIn('10', L.COMMENTED_MODULES)
        self.assertIn('9', L.COMMENTED_MODULES)
        self.assertIn('8', L.COMMENTED_MODULES)
        self.assertIn('7', L.COMMENTED_MODULES)
        self.assertIn('6', L.COMMENTED_MODULES)
        self.assertIn('5', L.COMMENTED_MODULES)
        self.assertIn('4', L.COMMENTED_MODULES)
        self.assertIn('3', L.COMMENTED_MODULES)
        self.assertIn('2', L.COMMENTED_MODULES)
        self.assertIn('1', L.COMMENTED_MODULES)
        numbers = [m['number'] for m in CUR['modules']]
        self.assertEqual(len(L.COMMENTED_MODULES), len(set(L.COMMENTED_MODULES)))
        for n in L.COMMENTED_MODULES:
            self.assertIn(n, numbers)

    def test_rule_on_fixtures(self):
        for good in (self.GOOD_BASH, self.GOOD_PS):
            text = self.fix(good)
            self.assertEqual(L.uncommented(text), [])
            lines = text.split('\n')
            comments = [i for i, x in enumerate(lines) if x.strip().startswith('#')]
            self.assertGreaterEqual(len(comments), 4)
            for i in comments:  # strip any one comment: the command under it must be reported
                with self.subTest(stripped=lines[i]):
                    self.assertNotEqual(L.uncommented('\n'.join(lines[:i] + lines[i + 1:])), [])
        bad = {
            'one comment over two commands': '# list then print\nls\npwd',
            'command inside a loop body': '# loop\nfor f in a; do\n  echo "$f"\ndone',
            'command inside a subshell': '# group\n(\ncd /tmp\n)',
            'command after a here-doc': "# write\ncat > a <<'EOF'\nx\nEOF\nls",
            'command after a closer': '# loop\nfor f in a; do\n  # say\n  echo x\ndone\nls',
        }
        for name, body in bad.items():
            with self.subTest(case=name):
                self.assertNotEqual(L.uncommented('```' + 'bash\n' + body + '\n' + '```'), [])
        with self.subTest(case='PowerShell brace body'):
            self.assertNotEqual(L.uncommented('```' + 'powershell\n# loop\nforeach ($x in 1..2) {\n  $x\n}\n' + '```'), [])
        with self.subTest(case='indented fence in a list item'):
            self.assertNotEqual(L.uncommented('1. Step\n\n    ' + '```' + 'bash\n    ls\n    ' + '```'), [])
        for lang in ('sh', 'shell', 'console', 'ps1', 'pwsh'):
            with self.subTest(lang=lang):
                self.assertNotEqual(L.uncommented('```' + lang + '\nls\n' + '```'), [])
        with self.subTest(case='text, python and bare fences are not checked'):
            self.assertEqual(L.uncommented('```' + 'text\nls\n' + '```' + '\n' + '```' + 'python\nprint(1)\n' + '```' + '\n' + '```' + '\nls\n' + '```'), [])

    def module_files(self):
        for m in CUR['modules']:
            if m['number'] not in L.COMMENTED_MODULES:
                continue
            rels = [L.source_rel(BY_SLUG[l['slug']]) for l in m['lessons']]
            if os.path.exists(os.path.join(L.LESSONS_DIR, L.mission_source_rel(m))):
                rels.append(L.mission_source_rel(m))
            for rel in rels:
                yield m['number'], rel, open(os.path.join(L.LESSONS_DIR, rel), encoding='utf-8').read().replace('\r\n', '\n')

    def test_commented_modules_have_a_comment_above_every_command(self):
        for n, rel, text in self.module_files():
            with self.subTest(module=n, file=rel):
                self.assertEqual(['line %d: %s' % p for p in L.uncommented(text)], [])

    def test_commented_modules_mutation(self):
        """Taking away one comment line in any shell block of a listed module's file is caught."""
        for n, rel, text in self.module_files():
            lines = text.split('\n')
            for _lang, first, block in L.shell_blocks(text):
                k = next((j for j in range(len(block) - 1) if block[j].strip().startswith('#') and block[j + 1].strip()
                          and not block[j + 1].strip().startswith('#')), None)
                if k is None:
                    continue
                i = first - 1 + k
                with self.subTest(module=n, file=rel, line=i + 1):
                    self.assertNotEqual(L.uncommented('\n'.join(lines[:i] + lines[i + 1:])), [])
                break


# ---------------------------------------------------------------- Phase 4 P1 (added November 16, 2026; add-only)
import shutil  # noqa: E402
import tempfile  # noqa: E402

REVIEWS_DIR = os.path.join(L.AUTHORING, 'reviews', 'phase4')   # one <lesson id>.txt per reviewed lesson
REVIEW_CHECKS = 6                                               # the six lines of handoff/REVIEW-CHECKLIST.txt
RECORD_DATE = re.compile(r'^DATE: (\d{4}-\d{2}-\d{2})$')
RECORD_CHECK = re.compile(r'^CHECK ([0-9]+): (PASS|FIXED|OPEN)( .*)?$')
RECORD_OWNER = re.compile(r'^OWNER: yes (\d{4}-\d{2}-\d{2})$')


def _iso_ok(s):
    try:
        datetime.date.fromisoformat(s)
        return True
    except ValueError:
        return False


# MF-273, MF-267: sources, outputs and keys can all pass while the advice is wrong. Every review dated JUDGMENT_FROM or
# later writes one answer per question of REVIEW-CHECKLIST.txt and the day somebody looked for a newer edition.
JUDGMENT_FROM = '2027-01-02'
JUDGMENT = {1: 'what would a responder still have to do', 2: 'which bad case must the script refuse, and did it',
            3: 'which other lesson uses the same account, host or date, and does it agree'}
JUDGMENT_LINE = re.compile(r'^JUDGMENT (\d+): (.*)$')
SUCCESSOR_LINE = re.compile(r'^SUCCESSOR LOOKED FOR ON: (\d{4}-\d{2}-\d{2})\b(.*)$')
ANSWERED_BY = re.compile(r'\(answered by [^()]+\)\s*$')


def judgment_problems(lines):
    """Needs "JUDGMENT n: <answer> (answered by <who, not the writer>)" once for each n in 1..3, and one
    "SUCCESSOR LOOKED FOR ON: YYYY-MM-DD <what was found>" line. A bare yes, no, PASS or none is no answer."""
    out, seen = [], {}
    for ln in lines:
        m = JUDGMENT_LINE.match(ln)
        if m:
            seen.setdefault(int(m.group(1)), []).append(m.group(2).strip())
        elif ln.startswith('JUDGMENT'):
            out.append('judgment line not in the "JUDGMENT n: answer (answered by who)" form: %r' % ln[:60])
    for n, question in JUDGMENT.items():
        got = seen.pop(n, [])
        if len(got) != 1:
            out.append('judgment question %d (%s) answered %d times, needs 1' % (n, question, len(got)))
            continue
        if not ANSWERED_BY.search(got[0]):
            out.append('judgment answer %d does not end with "(answered by ...)"' % n)
        if len(ANSWERED_BY.sub('', got[0]).split()) < 5:
            out.append('judgment answer %d is not a written answer: %r' % (n, got[0][:60]))
    if seen:
        out.append('judgment numbers outside 1..3: %s' % sorted(seen))
    found = [m for m in map(SUCCESSOR_LINE.match, lines) if m]
    if len(found) != 1 or not _iso_ok(found[0].group(1)) or not found[0].group(2).strip():
        out.append('needs exactly one "SUCCESSOR LOOKED FOR ON: YYYY-MM-DD <what was found>" line')
    return out


def record_problems(text):
    """Problems with a review record, judged as the record of a lesson whose status is reviewed or published.
    Format (handoff/REVIEW-CHECKLIST.txt): a "DATE: YYYY-MM-DD" line; "CHECK n: PASS|FIXED|OPEN ..." exactly once for
    each n in 1..6 and no other n; none OPEN; the last non-blank line is "OWNER: yes YYYY-MM-DD" (a real date), and it
    is the only OWNER line. A record dated JUDGMENT_FROM or later also answers the three judgment questions and says
    when a newer edition was looked for (judgment_problems)."""
    out = []
    lines = [ln.rstrip() for ln in text.replace('\r\n', '\n').split('\n')]
    dates = [m.group(1) for m in map(RECORD_DATE.match, lines) if m]
    if len(dates) != 1 or not _iso_ok(dates[0]):
        out.append('needs exactly one "DATE: YYYY-MM-DD" line with a real date (found %d)' % len(dates))
    seen = {}
    for ln in lines:
        m = RECORD_CHECK.match(ln)
        if m:
            seen.setdefault(int(m.group(1)), []).append(m.group(2))
        elif ln.startswith('CHECK'):
            out.append('check line not in the "CHECK n: PASS|FIXED|OPEN reason" form: %r' % ln[:60])
    for n in range(1, REVIEW_CHECKS + 1):
        got = seen.get(n, [])
        if not got:
            out.append('check %d missing' % n)
        elif len(got) > 1:
            out.append('check %d listed %d times' % (n, len(got)))
        elif got[0] == 'OPEN':
            out.append('check %d is OPEN' % n)
    extra = sorted(set(seen) - set(range(1, REVIEW_CHECKS + 1)))
    if extra:
        out.append('check numbers outside 1..%d: %s' % (REVIEW_CHECKS, extra))
    # Audit November 19, 2026: REVIEW-CHECKLIST says a lesson with a VERIFY LATER open cannot be signed off; now tested.
    vl = [i for i, ln in enumerate(lines) if ln.startswith('VERIFY LATER:')]
    if len(vl) != 1:
        out.append('needs exactly one "VERIFY LATER:" line (found %d)' % len(vl))
    else:
        rest = lines[vl[0]][len('VERIFY LATER:'):].strip()
        nxt = lines[vl[0] + 1] if vl[0] + 1 < len(lines) else ''
        if rest.lower().rstrip('.') != 'none' or nxt.startswith('- '):
            out.append('VERIFY LATER is not "none"')
    if len(dates) == 1 and _iso_ok(dates[0]) and dates[0] >= JUDGMENT_FROM:
        out += judgment_problems(lines)
    body = [ln for ln in lines if ln.strip()]
    m = RECORD_OWNER.match(body[-1]) if body else None
    if not m or not _iso_ok(m.group(1)):
        out.append('last line is not "OWNER: yes YYYY-MM-DD" (only Owner says yes; Assistant never writes it)')
    if sum(1 for ln in body if ln.startswith('OWNER')) > 1:
        out.append('more than one OWNER line')
    return out


def lesson_record_problems(fm, reviews_dir):
    """A lesson with status reviewed or published needs reviews_dir/<id>.txt with record_problems == []."""
    if fm.get('status') not in ('reviewed', 'published'):
        return []
    path = os.path.join(reviews_dir, fm['id'] + '.txt')
    if not os.path.isfile(path):
        return ['%s: status %s but no review record %s' % (fm['id'], fm['status'], path)]
    with open(path, encoding='utf-8') as f:
        return ['%s: %s' % (fm['id'], p) for p in record_problems(f.read())]


GOOD_RECORD = '\n'.join(['REVIEW RECORD cia-and-risk', 'DATE: 2026-11-20', 'CHECK 1: PASS 4 facts, sources below',
                         'CHECK 2: FIXED Part 3 expected output corrected', 'CHECK 3: PASS', 'CHECK 4: PASS',
                         'CHECK 5: PASS Mission 1 seed 4242', 'CHECK 6: PASS nothing carried', 'FIXES:', '- Part 3 output',
                         'SOURCES:', '- https://example.invalid/page', 'VERIFY LATER: none', '', 'OWNER: yes 2026-11-21', ''])


class ReviewRecords(unittest.TestCase):
    """Phase 4 P1: a lesson marked reviewed or published has a signed review record whose six checks all PASS or FIXED."""

    def test_real_lessons(self):
        probs, n = [], 0
        for rel in FILES:
            fm = load(rel)[0]
            n += 1
            probs += lesson_record_problems(fm, REVIEWS_DIR)
        self.assertEqual(n, len(LESSONS))
        self.assertEqual(probs, [])

    def test_signoff_order(self):
        """Audit November 19, 2026, changed November 20, 2026 at Owner's word (PHASE4-LOG "SIGN-OFF ORDER"): a module is
        signed off whole (still tested here), in any order (the course-order rule for status reviewed is dropped).
        Course order now applies to what learners get: no module is published before every earlier module is signed
        off (tested here), and build.py --release holds back a signed-off module that follows an unsigned one
        (build.held_back, test_release.py test_6 and test_7)."""
        by_module = {}
        for l in LESSONS:
            by_module.setdefault(l['module']['number'], []).append(L.read_lesson(os.path.join(L.LESSONS_DIR, L.source_rel(l)))[0]['status'])
        order = list(dict.fromkeys(l['module']['number'] for l in LESSONS))
        done = [all(s in ('reviewed', 'published') for s in by_module[n]) for n in order]
        for n in order:
            st = by_module[n]
            self.assertTrue(all(s == 'draft' for s in st) or all(s in ('reviewed', 'published') for s in st),
                            'Module %s is partly signed off: %s' % (n, st))
        for i in range(1, len(order)):
            if 'published' in by_module[order[i]]:
                self.assertTrue(all(done[:i]), 'Module %s is published before every earlier module is signed off' % order[i])

    def test_records_name_real_lessons(self):
        if not os.path.isdir(REVIEWS_DIR):
            return
        ids = {load(rel)[0]['id'] for rel in FILES}
        stray = [n for n in os.listdir(REVIEWS_DIR) if n.endswith('.txt') and n[:-4] not in ids]
        self.assertEqual(stray, [], 'review records that name no lesson id')

    def test_rule_on_fixture(self):
        """A copy of Lesson 1.1 under ~ (never the course folder) with its status rewritten in the copy only."""
        tmp = tempfile.mkdtemp(prefix='p1-review-fixture-', dir=os.path.expanduser('~'))
        try:
            src = os.path.join(L.LESSONS_DIR, FILES[0])
            with open(src, encoding='utf-8') as f:
                raw = f.read()
            reviews = os.path.join(tmp, 'reviews')
            os.mkdir(reviews)

            def lesson(status):
                p = os.path.join(tmp, 'lesson.md')
                with open(p, 'w', encoding='utf-8', newline='') as f:
                    f.write(re.sub(r'(?m)^status: *\S+', 'status: ' + status, raw, count=1))
                fm = L.read_lesson(p)[0]
                self.assertEqual(fm['status'], status)
                return fm

            def record(text):
                with open(os.path.join(reviews, lesson('draft')['id'] + '.txt'), 'w', encoding='utf-8') as f:
                    f.write(text)

            self.assertEqual(lesson_record_problems(lesson('draft'), reviews), [], 'draft, no record')
            for st in ('reviewed', 'published'):
                with self.subTest(case='%s, no record' % st):
                    self.assertNotEqual(lesson_record_problems(lesson(st), reviews), [])
            bad = {
                'a check OPEN': GOOD_RECORD.replace('CHECK 4: PASS', 'CHECK 4: OPEN 2 facts not sourced'),
                'no OWNER line': GOOD_RECORD.replace('OWNER: yes 2026-11-21', ''),
                'OWNER line not last': GOOD_RECORD + 'note after the yes\n',
                'OWNER says no': GOOD_RECORD.replace('OWNER: yes', 'OWNER: no'),
                'OWNER date not real': GOOD_RECORD.replace('2026-11-21', '2026-13-40'),
                'two OWNER lines': GOOD_RECORD.replace('SOURCES:', 'OWNER: yes 2026-11-19\nSOURCES:'),
                'check 5 missing': GOOD_RECORD.replace('CHECK 5: PASS Mission 1 seed 4242\n', ''),
                'check 2 twice': GOOD_RECORD.replace('CHECK 3: PASS', 'CHECK 2: PASS\nCHECK 3: PASS'),
                'check 7 extra': GOOD_RECORD.replace('CHECK 6: PASS nothing carried', 'CHECK 6: PASS\nCHECK 7: PASS'),
                'result word not allowed': GOOD_RECORD.replace('CHECK 3: PASS', 'CHECK 3: PASSED'),
                'no DATE line': GOOD_RECORD.replace('DATE: 2026-11-20\n', ''),
                'no VERIFY LATER line': GOOD_RECORD.replace('VERIFY LATER: none\n', ''),
                'VERIFY LATER open': GOOD_RECORD.replace('VERIFY LATER: none', 'VERIFY LATER:\n- a date not yet checked'),
            }
            for name, text in bad.items():
                record(text)
                with self.subTest(case=name):
                    self.assertNotEqual(lesson_record_problems(lesson('reviewed'), reviews), [], name)
            # From JUDGMENT_FROM on: three written answers and a look for newer editions (MF-273, MF-267).
            newer = GOOD_RECORD.replace('DATE: 2026-11-20', 'DATE: ' + JUDGMENT_FROM)
            answers = ('JUDGMENT 1: end the open sessions; the lesson says so in Part 3 (answered by second reader)\n'
                       'JUDGMENT 2: an empty log must be refused; it printed NO DATA (answered by second reader)\n'
                       'JUDGMENT 3: ws21 also stands in 16.3, same address and day (answered by second reader)\n'
                       'SUCCESSOR LOOKED FOR ON: 2027-01-02 none newer at the publisher\n')
            full = newer.replace('VERIFY LATER:', answers + 'VERIFY LATER:')
            first = answers.split('\n')[0]
            for name, text in {
                    'new record without answers': newer,
                    'judgment 2 missing': re.sub(r'JUDGMENT 2:.*\n', '', full),
                    'judgment 1 twice': full.replace(first, first + '\n' + first),
                    'judgment 1 a bare yes': full.replace(first, 'JUDGMENT 1: yes (answered by second reader)'),
                    'judgment 1 by nobody': full.replace(first, first.split(' (answered')[0]),
                    'no look for a successor': re.sub(r'SUCCESSOR.*\n', '', full),
                    'successor line says nothing': full.replace(' none newer at the publisher', '')}.items():
                record(text)
                with self.subTest(case=name):
                    self.assertNotEqual(lesson_record_problems(lesson('reviewed'), reviews), [], name)
            record(full)
            self.assertEqual(lesson_record_problems(lesson('reviewed'), reviews), [], 'new record with answers')
            record(GOOD_RECORD)
            for st in ('reviewed', 'published'):
                with self.subTest(case='%s, good record' % st):
                    self.assertEqual(lesson_record_problems(lesson(st), reviews), [])
            record(GOOD_RECORD.replace('\n', '\r\n'))
            self.assertEqual(lesson_record_problems(lesson('reviewed'), reviews), [], 'good record saved by Notepad (CRLF)')
        finally:
            shutil.rmtree(tmp)
        self.assertFalse(os.path.exists(tmp))


class TryitLeadSpacing(unittest.TestCase):
    """Phase 4 P1 (Phase 3 M10 (8)): quizlib flags a Try it Part lead-in with no blank line before it."""
    LEAD = '**Part 2: other thing.** y'

    def test_rule_on_fixtures(self):
        good = QuizRules.BODY.replace('\n\n## Check', '\n\n' + self.LEAD + '\n\n## Check')
        self.assertEqual(Q.unspaced_part_leads(good), [])
        for name, body in {
            'after a bullet': good.replace('\n\n' + self.LEAD, '\n\n- a bullet\n' + self.LEAD),
            'after a text line': good.replace('\n\n' + self.LEAD, '\n\nsome text\n' + self.LEAD),
            'right after the heading': QuizRules.BODY.replace('## Try it\n\n**Part 1', '## Try it\n**Part 1'),
        }.items():
            with self.subTest(case=name):
                self.assertNotEqual(Q.unspaced_part_leads(body), [])
                self.assertTrue(any('no blank line before it' in p for p in
                                    Q.check_lesson_quiz(QuizRules().good(), 's', QuizRules.CONCEPTS, body)))

    def test_real_lessons(self):
        """Every real lesson passes; and in each lesson that has Parts, taking away the blank line before its first Part
        lead-in (in memory only) is caught."""
        mutated = 0
        for rel in FILES:
            body = load(rel)[1]
            with self.subTest(lesson=rel):
                self.assertEqual(Q.unspaced_part_leads(body), [])
                m = re.search(r'\n\n(\*\*Part\b)', body[body.find('\n## Try it'):]) if '\n## Try it' in body else None
                if m:
                    at = body.find('\n## Try it') + m.start()
                    self.assertNotEqual(Q.unspaced_part_leads(body[:at + 1] + 'x' + body[at + 1:]), [])   # blank line becomes "x"
                    mutated += 1
        self.assertGreater(mutated, 0)


class BuildHashNote(unittest.TestCase):
    """Added December 17, 2026 (Module 26 hash drift): a lesson that compiles a program and prints SHA-256 digests in its
    captured output must tell learners that their digests depend on their compiler build and say what to compare instead.
    Ubuntu's gcc-13 13.3.0-6ubuntu2~24.04.2 still reports gcc 13.3.0 but builds updater-train as 33a367b4..., not the
    e4e5395d... the lessons print, so an unexplained digest reads as a broken lab."""
    MARK = 'Your hashes will not match the ones printed here'
    COMPILE = re.compile(r'^\s*(?:[A-Z_]+=\S+\s+)*(?:gcc|g\+\+|cc|clang|(?:x86_64|i686)-w64-mingw32-(?:gcc|g\+\+)|go build)\b', re.M)
    FENCE = re.compile(r'^```(\w*)\n(.*?)^```', re.M | re.S)
    HASHING = re.compile(r'sha256sum|sha256\(|hashlib\.sha256|Get-FileHash')
    DIGEST = re.compile(r'\b[0-9a-fA-F]{16,64}\b')

    @classmethod
    def needs_note(cls, body):
        blocks = cls.FENCE.findall(body)
        shell = [t for k, t in blocks if k in ('bash', 'sh')]
        return (any(cls.COMPILE.search(t) for t in shell) and any(cls.HASHING.search(t) for t in shell)
                and any(k == 'text' and cls.DIGEST.search(t) for k, t in blocks))

    @classmethod
    def problems(cls, body):
        if not cls.needs_note(body):
            return []
        before = dict(L.sections(body, 2)).get('Before you start', '')
        return [] if cls.MARK in before else ['compiles a program and prints its SHA-256 but Before you start has no "%s" note' % cls.MARK]

    def test_rule_on_fixture(self):
        good = ('## Before you start\n\n- %s, and that is expected.\n\n## Worked\n\n**Linux**\n\n```bash\n'
                'gcc -O0 -o t t.c\nsha256sum t\n```\n```text\n%s  t\n```\n' % (self.MARK, 'ab' * 32))
        self.assertEqual(self.problems(good), [])
        self.assertNotEqual(self.problems(good.replace(self.MARK, 'Hashes may vary')), [])
        self.assertNotEqual(self.problems(good.replace('gcc -O0', 'x86_64-w64-mingw32-gcc -O0').replace(self.MARK, 'x')), [])
        # A downloaded file's digest (no compile step) needs no note
        self.assertEqual(self.problems(good.replace('gcc -O0 -o t t.c', 'curl -fLo t https://example.invalid/t').replace(self.MARK, 'x')), [])

    def test_real_lessons(self):
        hit = 0
        for rel in FILES:
            body = load(rel)[1]
            with self.subTest(lesson=rel):
                self.assertEqual(self.problems(body), [])
                hit += self.needs_note(body)
        self.assertGreaterEqual(hit, 8)   # 26.1, 26.2, 26.5, 26.6, 26.8, 26.9, 26.10, 26.11 on December 17, 2026


class Pictures(unittest.TestCase):
    """Phase 4 P4 (N5): pictures in lessons and Missions. A line holding only ![alt](assets/<name>.svg|.png) names a file
    in the assets folder beside the source; the build copies it into Lessons and embeds it in the page HTML."""

    @classmethod
    def setUpClass(cls):
        import build as B
        cls.B = B
        cls.pages = {}
        for m in CUR['modules']:
            folder = os.path.join(L.LESSONS_DIR, L.module_source_folder(m))
            if not os.path.isdir(folder):
                continue
            for name in sorted(os.listdir(folder)):
                if name.endswith('.md'):
                    with open(os.path.join(folder, name), encoding='utf-8') as f:
                        cls.pages[L.module_source_folder(m) + '/' + name] = f.read().replace('\r\n', '\n')

    def test_real_pages(self):
        found = 0
        for rel, text in self.pages.items():
            lines = text.split('\n')
            for n, line in enumerate(lines):
                if not line.startswith('!['):
                    continue
                found += 1
                with self.subTest(page=rel, line=n + 1):
                    m = self.B.IMAGE_LINE.match(line)
                    self.assertTrue(m, 'a picture line must hold only ![alt](path)')
                    alt, target = m.group(1), m.group(2)
                    self.assertGreaterEqual(len(alt.strip()), 20, 'alt text missing or under 20 characters')
                    self.assertNotIn(L.EM_DASH, alt)
                    self.assertRegex(target, self.B.IMAGE_TARGET)
                    self.assertTrue(n > 0 and not lines[n - 1].strip() and n + 1 < len(lines) and not lines[n + 1].strip(),
                                    'a picture line needs a blank line before and after it')
                    path = os.path.join(L.LESSONS_DIR, posixpath.dirname(rel), *target.split('/'))
                    self.assertTrue(os.path.isfile(path), 'file not found: ' + target)
        self.assertGreaterEqual(found, 3, 'Module 1 has three pictures (P4)')

    def test_no_orphan_assets(self):
        used = {posixpath.normpath(posixpath.join(posixpath.dirname(rel), t))
                for rel, text in self.pages.items() for _a, t in self.B.IMAGE_LINE.findall(text)}
        for m in CUR['modules']:
            folder = os.path.join(L.LESSONS_DIR, L.module_source_folder(m), 'assets')
            if os.path.isdir(folder):
                for name in os.listdir(folder):
                    rel = L.module_source_folder(m) + '/assets/' + name
                    self.assertIn(rel, used, 'picture file no page uses: ' + rel)

    def test_built_pages_embed_pictures(self):
        with open(os.path.join(L.COURSE, self.B.DATA_REL), encoding='utf-8') as f:
            raw = f.read()
        docs = json.loads(raw[len(self.B.PREFIX):raw.rindex(';')])['docs']
        with open(os.path.join(L.COURSE, self.B.MANIFEST_REL), encoding='utf-8') as f:
            manifest = json.load(f)
        checked = 0
        for key, d in docs.items():
            if not key.startswith(L.OUTPUT_ROOT + '/'):
                continue
            for alt, target in self.B.IMAGE_LINE.findall(d['text']):
                rel = posixpath.join(posixpath.dirname(key), target)
                with self.subTest(page=key, picture=target):
                    path = os.path.join(L.COURSE, *rel.split('/'))
                    self.assertTrue(os.path.isfile(path), 'not copied into the package (run build.py): ' + rel)
                    with open(path, 'rb') as f:
                        data = f.read()
                    self.assertEqual(manifest.get(rel), self.B.sha(data), 'not in the manifest or stale: ' + rel)
                    uri = 'data:%s;base64,%s' % ('image/svg+xml' if rel.endswith('.svg') else 'image/png',
                                                 base64.b64encode(data).decode('ascii'))
                    self.assertIn('src="%s"' % uri, d['html'], 'page HTML does not embed the current file (run build.py)')
                    self.assertIn('alt="%s"' % html.escape(alt, quote=True), d['html'])
                    checked += 1
        self.assertGreaterEqual(checked, 3)

    def test_rule_on_fixture(self):
        """The build's picture rule rejects each kind of bad picture and accepts a good one (temp folder, not the course)."""
        top = tempfile.mkdtemp()
        old_dir = L.LESSONS_DIR
        try:
            os.makedirs(os.path.join(top, 'm', 'assets'))
            good_svg = '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><title>t</title></svg>'
            files = {'good.svg': good_svg.encode(), 'script.svg': b'<svg><script>alert(1)</script></svg>',
                     'link.svg': b'<svg><image href="https://example.com/x.png"/></svg>',
                     'handler.svg': b'<svg onload="x()"></svg>', 'dash.svg': ('<svg>—</svg>').encode(),
                     'fake.png': b'not a png', 'good.png': b'\x89PNG\r\n\x1a\n' + b'0' * 20}
            for n, data in files.items():
                with open(os.path.join(top, 'm', 'assets', n), 'wb') as f:
                    f.write(data)
            L.LESSONS_DIR = top
            alt = 'A long enough description of the picture'
            cases = {'good.svg': 0, 'good.png': 0, 'script.svg': 1, 'link.svg': 1, 'handler.svg': 1, 'dash.svg': 1,
                     'fake.png': 1, 'missing.svg': 1}
            for name, bad in cases.items():
                with self.subTest(case=name):
                    b = object.__new__(self.B.Build)
                    b.problems, b.assets = [], {}
                    b.outputs = {'Lessons/M/page.md': 'x\n\n![%s](assets/%s)\n' % (alt, name)}
                    b.collect_assets('m/page.md', 'Lessons/M/page.md')
                    self.assertEqual(len(b.problems), bad, b.problems)
                    if not bad:
                        self.assertIn('Lessons/M/assets/' + name, b.assets)
            for line, why in (('![short](assets/good.svg)', 'alt'), ('![%s](../good.svg)' % alt, 'name'),
                              ('![%s](assets/Good.SVG)' % alt, 'name')):
                with self.subTest(case=why):
                    b = object.__new__(self.B.Build)
                    b.problems, b.assets = [], {}
                    b.outputs = {'Lessons/M/page.md': 'x\n\n%s\n' % line}
                    b.collect_assets('m/page.md', 'Lessons/M/page.md')
                    self.assertTrue(b.problems)
        finally:
            L.LESSONS_DIR = old_dir
            shutil.rmtree(top, ignore_errors=True)
        r = self.B.mdrender.render
        self.assertIn('<p>Text</p>\n<figure class="diagram"><img src="assets/x.svg" alt="A grid"',
                      r('Text\n![A grid](assets/x.svg)', 'Lessons/M/a.md'))
        self.assertIn('src="data:image/svg+xml;base64,PHN2Zy8+"',
                      r('![A grid](assets/x.svg)', 'Lessons/M/a.md', {'Lessons/M/assets/x.svg': b'<svg/>'}))


class Emphasis(unittest.TestCase):
    """November 17, 2026: *italic* used to render with its asterisks showing (676 places in 90 pages)."""

    def test_italic_and_lookalikes(self):
        sys.path.insert(0, os.path.join(L.TOOLS, 'render'))
        import mdrender
        i = lambda t: mdrender.inline(t, '')
        self.assertEqual(i('a *and* b'), 'a <em>and</em> b')
        self.assertEqual(i('**bold** and *it*'), '<strong>bold</strong> and <em>it</em>')
        self.assertEqual(i('*Van Buren v. United States*,'), '<em>Van Buren v. United States</em>,')
        for same in ['2 * 3 * 4', '*.log and *.txt', 'x*y*z', 'a * b*']:
            self.assertEqual(i(same), same.replace('&', '&amp;'))
        self.assertEqual(i('`ls *notes*`'), '<code>ls *notes*</code>')

    def test_no_lesson_page_shows_raw_italics(self):
        import build
        sys.path.insert(0, os.path.join(L.TOOLS, 'render'))
        import mdrender
        b = build.Build()
        b.generate()
        bad = []
        for rel, text in b.outputs.items():
            out = re.sub(r'<code>.*?</code>|<pre>.*?</pre>', '', mdrender.render(text, rel), flags=re.S)
            if re.search(r'(?<![\w*])\*[A-Za-z][^*<\n]{0,40}[A-Za-z.:?]\*(?![\w*])', out):
                bad.append(rel)
        self.assertEqual(bad, [])


class HouseStyle(unittest.TestCase):
    """Editorial review, December 21, 2026: the style slips that review found by the hundred, checked so they stay fixed.
    Each rule reads prose only (fenced code, inline code, URLs and link targets are left out) unless it says otherwise."""
    BRITISH = re.compile(r"\b(?:practis(?:e|es|ed|ing)|afterwards|onwards|towards|labell(?:ed|ing)|licences?|judgements?|"
                         r"(?:un)?authoris(?:e|ed|es|ing)|recognis(?:e|ed|es|ing)|organisations?|analys(?:e|ed|ing)|summaris(?:e|ed|es|ing)|"
                         r"behaviours?|colours?|favourites?|defences?|cancell(?:ed|ing)|travell(?:ed|ing|ers?)|modell(?:ed|ing)|signall(?:ed|ing)|"
                         r"tunnell(?:ed|ing)|artefacts?|whilst|learnt|centres?|grey)\b", re.I)
    # official names and one direct quotation keep their own spelling
    NAMES = re.compile(r"(?:Cyber|Security|Technology|Computer|Canadian) (?:Crime )?Centre\b|Centre for the Protection|Favourite [Bb]yte|grey IT|not authorised")
    CAST = 'dana|jlee|jdoe|pwalsh|mpatel|tgray|avega|mchen|kokafor|rmorales'
    LOGIN = re.compile(r"(?<![\w@./\\=:'-])(?:%s)(?![\w@/\\=-]|\.\w|'(?!s))" % CAST)
    NUMBERED = re.compile(r'\bLessons? (?:\d+|[ABC])\.\d+')
    # a Mission's "Complete Lessons 24.1 to 24.4" line sets what its track needs (tracklib.mission_needs)
    MISSION_RANGE = re.compile(r'\bLessons (?:\d+|[ABC])\.\d+ to (?:\d+|[ABC])\.\d+')
    LABEL = re.compile(r'^(?:[-*] )?(?:\*\*|\*|_)(?:Purpose|Do|Expected|If it differs)[:.]?(?:\*\*|\*|_)')
    HOMES = {'learner', 'kali', 'remnux', 'analyst', 'Public', 'Administrator', 'IT01', 'jlee', 'jdoe', 'dana', 'mpatel', 'tgray', 'sdiaz', 'you'}
    SCRATCH = re.compile(r'/home/\w+/p\d+s\d+')

    @staticmethod
    def prose(raw):
        """(line number, line with inline code, URLs, link targets and image text blanked) outside fences and front matter."""
        fence, front = None, raw.startswith('---')
        for i, line in enumerate(raw.split('\n'), 1):
            line = line.rstrip('\r')
            if front:
                front = not (i > 1 and line == '---')
                continue
            m = re.match(r'\s*(`{3,})', line)
            if m:
                fence = None if fence else m.group(1)
                continue
            if fence:
                continue
            yield i, re.sub(r'`[^`]*`|!\[[^\]]*\]\([^)]*\)|\[[^\]]*\]\(https?:[^)]*\)|\]\([^)]*\)|https?://\S+', ' ` ', line)

    @classmethod
    def problems(cls, raw, mission=False):
        out = []
        for i, line in cls.prose(raw):
            plain = cls.NAMES.sub(' ', line)
            for m in cls.BRITISH.finditer(plain):
                out.append('line %d: British spelling "%s"' % (i, m.group()))
            for m in cls.LOGIN.finditer(line):
                out.append('line %d: login "%s" in prose: use the name, or put the login in code (README, The Northstar cast)' % (i, m.group()))
            if cls.NUMBERED.search(cls.MISSION_RANGE.sub(' ', line) if mission else line):
                out.append('line %d: a numbered lesson reference: link the title instead' % i)
            if cls.LABEL.match(line):
                out.append('line %d: write Purpose:, Do:, Expected: and If it differs: as plain labels' % i)
            if re.search(r'summari[sz]ing fetch|pass \d review', line, re.I):
                out.append('line %d: an author note in learner text' % i)
        fence, prev = None, ''
        for i, line in enumerate(raw.split('\n'), 1):
            line = line.rstrip('\r')
            m = re.match(r'\s*(`{3,})(.*)$', line)
            if m and fence is None:
                fence = m.group(1)
            elif m and len(m.group(1)) >= len(fence):
                if m.group(2).strip():
                    out.append('line %d: text after a closing fence keeps the code block open' % i)
                else:
                    fence = None
            elif fence is None and re.match(r'> *[^\s>|]', line) and re.match(r'> *[^\s>]', prev) and not prev.endswith('  ') \
                    and not re.match(r'> *(?:\d+\.|[-*]) ', line):
                out.append('line %d: quoted lines join into one paragraph: put a line holding only > between them' % i)
            if cls.SCRATCH.search(line) and 'scratch home folder' not in raw:   # a page may say why a captured path is longer
                out.append('line %d: an author scratch folder' % i)
            for m in re.finditer(r'(?:/home/|C:\\Users\\)([A-Za-z]\w*)(?=[/\\])', line):
                if '~' not in line and m.group(1) not in cls.HOMES and not m.group(1).startswith(('ADMI', 'svc', 'klog', 'service', 'testuser')):
                    out.append('line %d: home folder of "%s", not a course account' % (i, m.group(1)))
            prev = line
        if fence:
            out.append('a code block is never closed')
        return out

    @staticmethod
    def quiz_items(x):
        if isinstance(x, dict):
            if 'explanation' in x:
                yield x
            for v in x.values():
                yield from HouseStyle.quiz_items(v)
        elif isinstance(x, list):
            for v in x:
                yield from HouseStyle.quiz_items(v)

    @classmethod
    def quiz_problems(cls, data):
        out = []
        for q in cls.quiz_items(data):
            for k in ('prompt', 'explanation'):
                s = q.get(k) or ''
                if re.match(r'[a-z$/.-]', s):
                    out.append('%s starts with a bare lowercase word: name it and put it in code: %s' % (k, s[:70]))
            text = ' '.join([q.get('prompt') or '', q.get('explanation') or '', q.get('expected') or ''] + list(q.get('options') or []))
            text = re.sub(r'`[^`]*`|https?://\S+', ' ', text)
            for m in cls.LOGIN.finditer(text):
                out.append('login "%s" outside code: %s' % (m.group(), (q.get('prompt') or '')[:70]))
            for m in cls.BRITISH.finditer(cls.NAMES.sub(' ', text)):
                out.append('British spelling "%s": %s' % (m.group(), (q.get('prompt') or '')[:70]))
            if cls.NUMBERED.search(text):
                out.append('a numbered lesson reference: %s' % (q.get('prompt') or '')[:70])
        return out

    @staticmethod
    def answer_bias(questions):
        """The share of the most common right-answer position (the app shuffles options; the printed file should not lean either)."""
        at = [q['answer'] for q in questions if q.get('type') == 'choice']
        return max(at.count(p) for p in set(at)) / len(at) if len(at) >= 10 else 0

    def sources(self, end):
        for d, _dirs, names in os.walk(L.LESSONS_DIR):
            for n in sorted(names):
                if n.endswith(end):
                    yield os.path.relpath(os.path.join(d, n), L.LESSONS_DIR).replace('\\', '/'), os.path.join(d, n)

    def test_real_pages(self):
        seen = 0
        for rel, path in self.sources('.md'):
            with open(path, encoding='utf-8', newline='') as f:
                raw = f.read()
            with self.subTest(page=rel):
                self.assertEqual(self.problems(raw, mission=rel.endswith('mission.md')), [])
            seen += 1
        self.assertGreaterEqual(seen, len(FILES))

    def test_real_quizzes(self):
        for rel, path in self.sources('.json'):
            with open(path, encoding='utf-8') as f:
                data = json.load(f)
            with self.subTest(quiz=rel):
                self.assertEqual(self.quiz_problems(data), [])
                if rel.endswith('module-test.json'):
                    self.assertLessEqual(self.answer_bias(data['questions']), 0.6, 'the right answer sits in one position too often')

    def test_each_rule_rejects(self):
        good = 'Dana (`dana`) asks. See [Hashing](lesson:hashing).\n\nPurpose: practice.\n\n> a\n>\n> b\n\n```bash\nls /home/learner/x\n```\n'
        self.assertEqual(self.problems(good), [])
        self.assertEqual(self.problems('Complete Lessons 24.1 to 24.4 first.', mission=True), [])
        self.assertEqual(self.problems('The Canadian Cyber Centre and the National Cyber Security Centre.'), [])
        for name, bad in {
            'spelling': 'Time to practise.', 'login': 'Then jlee signs in.', 'number': 'As Lesson 3.4 said.',
            'label': '**Purpose:** practice.', 'note': 'Read through a summarizing fetch tool.',
            'fence': '```bash\nls\n``` Then go on.\n', 'open block': '```bash\nls\n', 'quote': '> User: a\n> Device: b',
            'scratch': '```text\n/home/learner/p6s8/x\n```', 'home': '```text\n/home/someone/x\n```',
        }.items():
            with self.subTest(case=name):
                self.assertNotEqual(self.problems(bad), [])
        ok = {'type': 'choice', 'prompt': 'What is it?', 'options': ['a', 'b', 'c'], 'answer': 0, 'explanation': 'The command `ls` lists.'}
        self.assertEqual(self.quiz_problems([ok]), [])
        for k, v in (('explanation', 'ls lists.'), ('prompt', 'Why did jlee sign in?'), ('explanation', 'See Lesson 3.4.'),
                     ('explanation', 'A question of behaviour.')):
            with self.subTest(quiz=v):
                self.assertNotEqual(self.quiz_problems([dict(ok, **{k: v})]), [])
        self.assertEqual(self.answer_bias([ok] * 12), 1)


class ListNumbers(unittest.TestCase):
    """November 17, 2026 (Module 2 review): every ordered list restarted at 1, so "Check your understanding" 4 to 6
    showed as 1 to 3 and steps after a code block restarted (335 lists on 173 pages)."""

    def test_start_number_kept(self):
        sys.path.insert(0, os.path.join(L.TOOLS, 'render'))
        import mdrender
        r = lambda t: mdrender.render(t, 'Lessons/M/a.md')
        self.assertIn('<ol start="4">', r('4. one\n5. two'))
        self.assertIn('<ol start="3">', r('1. a\n2. b\n\n```bash\nls\n```\n\n3. c'))
        self.assertIn('<ol>', r('1. one\n2. two'))
        self.assertNotIn('start=', r('- one\n- two'))

    def test_real_page_questions_keep_numbers(self):
        import build
        sys.path.insert(0, os.path.join(L.TOOLS, 'render'))
        import mdrender
        b = build.Build()
        b.generate()
        rel = next(k for k in b.outputs if k.endswith('_data-representation.md'))
        html = mdrender.render(b.outputs[rel], rel)
        self.assertIn('<ol start="4">', html)


class ModelBoxes(unittest.TestCase):
    """Audit R-27 (January 2, 2027): a capstone's model answer ships only in a box that opens after the learner's own report."""
    TOOLS = os.path.join(L.TOOLS, 'modelbox')

    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, cls.TOOLS)
        import modelbox
        cls.box, cls.kits = modelbox, {}
        top = os.path.join(L.COURSE, 'Lab_Toolkit')
        for d in sorted(os.listdir(top)):
            for n in sorted(os.listdir(os.path.join(top, d))) if d.startswith('Capstone') else []:
                with zipfile.ZipFile(os.path.join(top, d, n)) as z:
                    cls.kits[d + '/' + n] = {i: z.read(i) for i in z.namelist() if not i.endswith('/')}

    @staticmethod
    def sentences(text):
        """The long lines of a model answer, flat, without the lines it shares with the empty form."""
        return {x for x in (re.sub(r'\s+', ' ', y).strip() for y in text.split('\n')) if len(x) >= 60}

    def test_1_every_box_opens_only_for_a_report(self):
        with open(os.path.join(self.TOOLS, 'open_model.py'), 'rb') as f:
            opener = f.read().replace(b'\r\n', b'\n')
        self.assertEqual(sorted(k.split('/')[0] for k in self.kits), ['Capstone02', 'Capstone08', 'Capstone09'])
        for kit, files in self.kits.items():
            boxes = [n for n in files if n.endswith('.locked')]
            self.assertTrue(boxes, kit)
            self.assertEqual([n for n, b in files.items() if n.endswith('/open_model.py') and b == opener], [n for n in files if n.endswith('/open_model.py')], kit)
            self.assertTrue([n for n in files if n.endswith('/open_model.py')], kit)
            plain = {n: re.sub(r'\s+', ' ', b.decode('utf-8', 'replace')) for n, b in files.items() if not n.endswith(('.locked', '.pcap'))}
            for n in boxes:
                box = self.box.unlock(files[n].decode('ascii'))
                from open_model import own_words, unfinished
                if box['sections']:
                    self.assertEqual(len(unfinished(box['template'], box)), len(box['sections']), '%s %s: the empty form opens it' % (kit, n))
                    done = ''.join('## %s\n%s\n' % (h, 'word ' * k) for h, k in box['sections'].items())
                    self.assertEqual(unfinished(done, box), [], '%s %s: a full report does not open it' % (kit, n))
                    self.assertIn(box['template'].strip(), [b.decode('utf-8').replace('\r\n', '\n').strip() for m, b in files.items() if m.endswith('.md')],
                                  '%s %s: its form is not the one in the kit' % (kit, n))
                given = self.sentences(box['template'])
                for text in box['files'].values():
                    shown = [(m, x) for x in self.sentences(text) - given for m, b in plain.items() if x in b]
                    self.assertEqual(shown, [], '%s %s: a line of the model stands in the open' % (kit, n))

    def test_2_the_public_folder_shows_no_model(self):
        """No line of a model answer stands on a page, and the sources are in the repository only as boxes."""
        pages = {}
        for d in ('Capstones', 'Reference_Library'):
            for top, _dirs, names in os.walk(os.path.join(L.COURSE, d)):
                for n in names:
                    if n.endswith('.md'):
                        with open(os.path.join(top, n), encoding='utf-8') as f:
                            pages[n] = re.sub(r'\s+', ' ', f.read())
        for kit, files in self.kits.items():
            for n in files:
                if n.endswith('.locked'):
                    box = self.box.unlock(files[n].decode('ascii'))
                    for text in box['files'].values():
                        for x in self.sentences(text) - self.sentences(box['template']):
                            self.assertEqual([p for p, t in pages.items() if x in t], [], '%s: %s' % (kit, x))
        found = sorted(os.listdir(os.path.join(self.TOOLS, 'sources')))
        self.assertEqual(found, ['capstone02.locked', 'capstone08.locked', 'capstone09.locked'])
        for n in found:
            with open(os.path.join(self.TOOLS, 'sources', n), encoding='ascii') as f:
                self.assertIn('NOTES.md', self.box.unlock(f.read())['files'], n)


class LabKits(unittest.TestCase):
    """MF-177 and MF-176 (January 1, 2027): every kit has a link a browser can follow, and every kit block takes any path."""
    LINK = re.compile(r'\[[^\]]+\]\(([^)\s]*Lab_Toolkit/[^)\s]+\.(?:zip|pcap))\)')
    ONLINE = 'Reading online? Download the kit and use the path of your download below.'
    # the block's own lines; %(f)s is the file, %(w)s is zip or file
    BLOCK = ("# Find %(f)s in File Explorer, right-click it (in Windows 10, hold Shift while you right-click) and choose\n"
             "# Copy as path. Paste it between the single quotes; the double quotes around it may stay. Example:\n"
             "# KIT_WIN='\"C:\\Users\\you\\Downloads\\%(f)s\"'\n"
             "KIT_WIN='<full path of the %(w)s>'\n"
             "# Take the double quotes out of the path\n"
             'KIT_WIN="${KIT_WIN//\\"/}"\n'
             "# Take away spaces and line ends before and after it\n"
             """KIT_WIN="$(printf '%%s' "$KIT_WIN" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"\n"""
             "# Put the Linux path in KIT: wslpath turns a Windows path into one WSL can open; a path that starts with / stays as it is\n"
             'case "$KIT_WIN" in /*) KIT="$KIT_WIN" ;; *) KIT="$(wslpath "$KIT_WIN")" ;; esac\n')
    NOTE = ("Spaces in the path are fine. If it holds an apostrophe, copy the %(w)s to `C:\\Users\\Public\\Documents` first. "
            "In an Ubuntu VM, also on a Mac, copy the %(w)s into the VM and use its full Linux path, such as `/home/you/Downloads/%(f)s`.")

    ERROR = 'If `wslpath` says `Invalid argument`, the block got no full path: put yours between the single quotes and run it again.'
    # 26.8 is two words under its limit: there the same news is a comment in the block, right after the line that can fail
    ERROR_IN_BLOCK = '# Invalid argument here means: no full path in KIT_WIN. No such file or directory further down means: a wrong path'
    # the one page that may name its kit a second time, before the block: (page, kit, the words that must follow the link)
    EARLY = {('28-professional-practice-and-portfolio/mission.md', 'mission28-lab-kit.zip'):
             '. The block that unpacks it is in step 1 of Check your work: run that one block now.'}
    # where each block may write, below the home folder
    PLACE = {'handshake.pcap': 'm4lab/packet-capture', '14-07-wazuh-data.zip': 'm14files', '17-04-portal01-evtx.zip': 'm17lab/win/evtx-kit', '17-06-network-forensics-lab.zip': 'm17lab/network',
             'mission17-seed8.zip': 'm17lab/mission-seed8', 'mission22-lab-kit.zip': 'm22mission', 'mission23-lab-kit.zip': 'm23mission',
             'mission24-lab-kit.zip': 'm24mission', 'mission25-lab-kit.zip': 'm25mission', '26-08-windows-results.zip': 'm26lab/win/out',
             'mission26-lab-kit.zip': 'm26mission', 'mission27-lab-kit.zip': 'm27mission', 'mission28-lab-kit.zip': 'm28mission',
             'missionA-lab-kit.zip': 'missionA', 'missionB-lab-kit.zip': 'missionB',
             'network-case.zip': 'capstone02', 'vendor-file.zip': 'capstone08', 'branch-office.zip': 'capstone09'}
    # these blocks also copy the kit's empty forms, so that the learner never writes into the form itself: copy -> form in the kit
    FORMS = {'vendor-file.zip': {'vendor-file/my-report.md': 'vendor-file/templates/report.md', 'vendor-file/my-plan.csv': 'vendor-file/templates/control-plan.csv'},
             'branch-office.zip': {'branch-office/my-stage-1.md': 'branch-office/templates/stage-1-report.md', 'branch-office/my-stage-2.md': 'branch-office/templates/stage-2-report.md'}}

    @classmethod
    def page_problems(cls, rel, text):
        """What is wrong with the kit links and blocks of one source page. text: as saved, LF."""
        out = []
        links = [(m.group(1), m.end()) for m in cls.LINK.finditer(text)]
        if len(links) == 2 and links[0][0] == links[1][0]:      # a page in EARLY: the second link still has to meet every rule
            after = cls.EARLY.get((rel, posixpath.basename(links[0][0])))
            if after and text[links[0][1]:].startswith(after) and links[0][0].startswith('../../Lab_Toolkit/'):
                links = links[1:]
        for (page, name), _after in cls.EARLY.items():
            if rel == page and len(cls.LINK.findall(text)) != 2:
                out.append('%s: the link to %s is also needed where the script is first needed' % (rel, name))
        for target, end in links:
            name = posixpath.basename(target)
            part = {'f': name, 'w': 'zip' if name.endswith('.zip') else 'file'}
            up = '../Lab_Toolkit/' if rel.startswith('Capstones/') else '../../Lab_Toolkit/'      # a capstone page stands one folder higher
            if not target.startswith(up):
                out.append('%s: %s must start with %s, which works on GitHub' % (rel, target, up))
            if cls.ONLINE not in text[end:end + 300].split('\n')[0]:
                out.append('%s: no "%s" right after the link to %s' % (rel, cls.ONLINE, name))
            below = re.sub(r'(?m)^ +(?=\S)', '', text[end:])      # a block inside a numbered step is indented
            if cls.BLOCK % part not in below:
                out.append('%s: no standard kit block for %s below its link' % (rel, name))
            if cls.NOTE % part not in below:
                out.append('%s: no standard note on paths for %s below its link' % (rel, name))
            if cls.ERROR not in below and cls.BLOCK % part + cls.ERROR_IN_BLOCK + '\n' not in below:
                out.append('%s: nothing says what Invalid argument means for %s' % (rel, name))
        if text.count('KIT_WIN=\'<') != len(links):
            out.append('%s: %d kit blocks for %d kit links' % (rel, text.count('KIT_WIN=\'<'), len(links)))
        for i, line in enumerate(text.split('\n'), 1):
            if re.search(r'Cybersecurity Engineering - Mission Academy|Users\\<you>.*Lab_Toolkit|<course>', line):
                out.append('%s: line %d depends on the name or place of the course folder' % (rel, i))
        return out

    @staticmethod
    def pages():
        for d, _dirs, names in os.walk(L.LESSONS_DIR):
            for n in sorted(names):
                if n.endswith('.md'):
                    with open(os.path.join(d, n), encoding='utf-8') as f:
                        yield os.path.relpath(os.path.join(d, n), L.LESSONS_DIR).replace('\\', '/'), f.read()
        for n in sorted(os.listdir(os.path.join(L.COURSE, 'Capstones'))):      # January 2, 2027: capstones bring kits of their own
            if n.endswith('.md'):
                with open(os.path.join(L.COURSE, 'Capstones', n), encoding='utf-8') as f:
                    yield 'Capstones/' + n, f.read().replace('\r\n', '\n')

    @staticmethod
    def kits():
        top = os.path.join(L.COURSE, 'Lab_Toolkit')
        return sorted(os.path.relpath(os.path.join(d, n), top).replace('\\', '/') for d, _s, names in os.walk(top) for n in names
                      if n.endswith('.zip') or (n.endswith('.pcap') and os.path.basename(d) == 'data'))

    def test_1_links_and_blocks(self):
        bad = [x for rel, text in self.pages() for x in self.page_problems(rel, text)]
        self.assertEqual(bad, [], '\n' + '\n'.join(bad))

    def test_2_every_kit_is_linked(self):
        linked = {m.group(1).split('Lab_Toolkit/')[1] for _rel, text in self.pages() for m in self.LINK.finditer(text)}
        with open(os.path.join(L.COURSE, 'Lab_Toolkit', 'README.md'), encoding='utf-8') as f:
            readme = set(re.findall(r'\]\(([^)\s]+\.(?:zip|pcap))\)', f.read()))
        self.assertEqual(sorted(set(self.kits()) - linked), [], 'a kit that no lesson or Mission links')
        self.assertEqual(sorted(readme), self.kits(), 'Lab_Toolkit/README.md must link every kit, and nothing else')

    def test_3_the_rule_finds_planted_faults(self):
        part = {'f': 'x.zip', 'w': 'zip'}
        good = ('Get [x](../../Lab_Toolkit/M/x.zip). %s\n\n```bash\n%s```\n\n%s %s\n' % (self.ONLINE, self.BLOCK % part, self.NOTE % part, self.ERROR))
        self.assertEqual(self.page_problems('p', good), [])
        for old, new, says in (('../../Lab', '../Lab', 'must start with'), ('Reading online? ', '', 'right after the link'),
                               ('single quotes', 'quotes', 'no standard kit block'), ('Spaces in the path', 'Spaces', 'no standard note'),
                               ('Invalid argument', 'an error', 'nothing says what'), ('Get [x]', 'Get [x](../../Lab_Toolkit/M/x.zip) [x]', '1 kit blocks for 2 kit links'),
                               ('[x](../../Lab_Toolkit/M/x.zip)', 'x.zip', '1 kit blocks for 0 kit links'),
                               ('```bash\n', "```bash\ncp 'C:\\Users\\<you>\\Desktop\\c\\Lab_Toolkit\\x' .\n", 'depends on the name')):
            self.assertIn(says, ' '.join(self.page_problems('p', good.replace(old, new))), old)

    def test_5_the_path_lines_take_what_a_learner_pastes(self):
        """The shared lines run for real, with a stand-in for wslpath: quotes, spaces and a line end around the path do no harm."""
        bash = shutil.which('bash')
        if os.name == 'nt' or not bash:
            self.skipTest('the block runs in Linux; CI runs it')
        part = {'f': 'x.zip', 'w': 'zip'}
        fake = 'wslpath() { case "$1" in [A-Z]:\\\\*) printf "/mnt/c/%s\\n" "$(printf %s "${1#??\\\\}" | tr "\\\\" /)" ;; *) return 1 ;; esac; }\n'
        for path, want in (('C:\\My files\\x.zip', '/mnt/c/My files/x.zip'), ('/home/you/My files/x.zip', '/home/you/My files/x.zip')):
            for pasted in (path, '"%s"' % path, path + ' ', '"%s" ' % path, ' "%s"' % path, '"%s"\r' % path, path + '\r\n'):
                code = fake + self.BLOCK % part + 'printf "%s" "$KIT"'
                r = subprocess.run([bash, '-c', code.replace('<full path of the zip>', pasted)], capture_output=True)
                self.assertEqual((r.returncode, r.stdout.decode()), (0, want), (pasted, r.stderr.decode()))

    @classmethod
    def block_of(cls, text, name):
        """The page's own kit block, without the indentation of a numbered step, and the output block printed right after it or None."""
        end = [m.end() for m in cls.LINK.finditer(text) if posixpath.basename(m.group(1)) == name][-1]
        found = [(m.group(2), re.sub('(?m)^' + m.group(1), '', m.group(3))) for m in re.finditer(r'(?ms)^( *)```(\w*)\n(.*?)^\1```', text[end:])]
        i = next(k for k, (_lang, code) in enumerate(found) if "KIT_WIN='<full" in code)
        return found[i][1], found[i + 1][1] if found[i + 1][0] == 'text' else None

    @classmethod
    def run_problems(cls, name, kit, text, tmp):
        """Runs the page's block on the real kit, with a stand-in for wslpath: a good path, then a wrong path and the line as printed,
        both in an empty home and after the good run. Nothing outside the kit's own folder may appear."""
        out, (code, shown), place = [], cls.block_of(text, name), cls.PLACE[name]
        holder = '<full path of the %s>' % ('zip' if name.endswith('.zip') else 'file')
        good = '"C:\\My files\\%s"' % name

        def run(home, path):
            work = os.path.join(home, place) if name == 'handshake.pcap' else home      # that page works in this folder already
            os.makedirs(work, exist_ok=True)
            r = subprocess.run(['bash', '-c', code.replace("KIT_WIN='" + holder, "KIT_WIN='" + path)], cwd=work, capture_output=True, timeout=60,
                               env={'HOME': home, 'FAKE_C': tmp, 'PATH': os.path.join(tmp, 'bin') + os.pathsep + os.environ['PATH'], 'LC_ALL': 'C.UTF-8'})
            return r.returncode, r.stdout.decode('utf-8', 'replace'), r.stderr.decode('utf-8', 'replace')

        def files(home):
            return {os.path.relpath(os.path.join(d, n), home).replace('\\', '/') for d, _s, names in os.walk(home) for n in names}
        if name.endswith('.zip'):
            with zipfile.ZipFile(kit) as z:
                want = {place + '/' + n for n in z.namelist() if not n.endswith('/')}
        else:
            want = {place + '/' + name}
        want |= {place + '/' + n for n in cls.FORMS.get(name, {})}
        used = tempfile.mkdtemp(dir=tmp)
        code_, said, err = run(used, good)
        if code_ or err:
            out.append('the right path fails: %s %s' % (code_, err.strip()[-200:]))
        if files(used) != want:
            out.append('the right path leaves other files than the kit holds in ~/%s: %s' % (place, sorted(files(used) ^ want)[:4]))
        for copy, form in cls.FORMS.get(name, {}).items():      # an exact copy, and a second run leaves the learner's words alone
            mine, theirs = pathlib.Path(used, place, copy), pathlib.Path(used, place, form)
            if mine.exists() and mine.read_bytes() != theirs.read_bytes():
                out.append('%s is not a copy of %s' % (copy, form))
            mine.write_bytes(b'my own words')
            run(used, good)
            if mine.read_bytes() != b'my own words':
                out.append('a second run overwrites %s' % copy)
        plain = lambda s: re.sub(r'(?m)^Python 3\.[\d.]+$', 'Python 3', s)
        if shown is not None and plain(said) != plain(shown):
            out.append('the page shows other output: %r' % said[:200])
        for path, says in (('"C:\\My files\\no-%s"' % name, 'No such file or directory'), (holder, 'Invalid argument')):
            for home in (tempfile.mkdtemp(dir=tmp), used):
                code_, said, err = run(home, path)
                # 26.8 never unpacks over results that are there: it says so and looks no further
                stop = name == '26-08-windows-results.zip' and home == used and said.startswith('STOP: out/ already holds files, nothing unpacked.')
                if not stop and says not in err:
                    out.append('%s: the error does not say %s: %s' % (path, says, err[-200:]))
                if not stop and (said or not code_):
                    out.append('%s: looks like success: exit code %s, output %r' % (path, code_, said[:100]))
                if files(home) != (want if home == used else set()):
                    out.append('%s: changes files' % path)
        return out

    @classmethod
    def fake_windows(cls, tmp):
        """A drive C: in tmp with every kit in the folder My files, and a wslpath that reads it."""
        os.makedirs(os.path.join(tmp, 'bin'))
        os.makedirs(os.path.join(tmp, 'My files'))
        with open(os.path.join(tmp, 'bin', 'wslpath'), 'w', encoding='utf-8', newline='\n') as f:
            f.write('#!/bin/sh\ncase "$1" in\n[A-Z]:\\\\*) printf \'%s/%s\\n\' "$FAKE_C" "$(printf %s "${1#???}" | tr \'\\\\\' /)" ;;\n'
                    '*) echo "wslpath: $1: Invalid argument" >&2; exit 1 ;;\nesac\n')
        os.chmod(os.path.join(tmp, 'bin', 'wslpath'), 0o755)
        kits = {}
        for rel in cls.kits():
            kits[posixpath.basename(rel)] = os.path.join(tmp, 'My files', posixpath.basename(rel))
            shutil.copy(os.path.join(L.COURSE, 'Lab_Toolkit', *rel.split('/')), kits[posixpath.basename(rel)])
        return kits

    def test_6_every_block_runs_on_its_real_kit(self):
        if os.name == 'nt' or not shutil.which('bash'):
            self.skipTest('the blocks run in Linux; CI runs them')
        with tempfile.TemporaryDirectory() as tmp:
            kits, jobs = self.fake_windows(tmp), {}
            for rel, text in self.pages():
                for m in self.LINK.finditer(text):
                    jobs[(rel, posixpath.basename(m.group(1)))] = text
            self.assertEqual(sorted(name for _rel, name in jobs), sorted(self.PLACE), 'every kit has one page and one folder')
            with concurrent.futures.ThreadPoolExecutor(4) as pool:
                done = pool.map(lambda j: ['%s: %s' % (j[0][0], x) for x in self.run_problems(j[0][1], kits[j[0][1]], j[1], tmp)], jobs.items())
                bad = [x for one in done for x in one]
            self.assertEqual(bad, [], '\n' + '\n'.join(bad))
            # faults planted in real pages: each must be seen
            text = {name: t for (_rel, name), t in jobs.items()}
            for name, old, new, says in (
                    ('mission22-lab-kit.zip', '-e "$KIT"', '-e "$K"', 'the right path fails'),
                    ('mission22-lab-kit.zip', '-e "$KIT" ~/m22mission', '-e "$KIT" ~', 'other files than the kit holds'),
                    ('mission23-lab-kit.zip', 'set -eu\n', '', 'looks like success'),
                    ('17-04-portal01-evtx.zip', 'set -eu\n', '', 'looks like success'),
                    ('17-06-network-forensics-lab.zip', 'set -eu\n', '', 'looks like success'),
                    ('vendor-file.zip', '[ -e my-plan.csv ] || ', '', 'a second run overwrites'),
                    ('missionA-lab-kit.zip', 'seed220\n```', 'seed221\n```', 'the page shows other output')):
                code = self.block_of(text[name], name)
                at = text[name].index("KIT_WIN='<full")
                head, tail = text[name][:at], text[name][at:]
                if old in head[-900:] and old not in tail[:1500]:
                    k = head.rindex(old)
                    planted = head[:k] + new + head[k + len(old):] + tail
                else:
                    planted = head + tail.replace(old, new, 1)
                self.assertNotEqual(self.block_of(planted, name), code, (name, old))
                self.assertIn(says, ' '.join(self.run_problems(name, kits[name], planted, tmp)), (name, old))

    def test_7_the_way_to_the_kits(self):
        with open(os.path.join(L.COURSE, 'Reference_Library', '06_Downloads_and_Templates.md'), encoding='utf-8') as f:
            self.assertIn('](../Lab_Toolkit/README.md)', f.read())
        with open(os.path.join(L.COURSE, 'Lab_Toolkit', 'README.md'), encoding='utf-8') as f:
            self.assertIn('On GitHub, click the kit, then the download button.', f.read())
        for rel, text in self.pages():
            self.assertNotRegex(text, r"the zip's path, the user name", rel)

    def test_4_the_build_makes_links_the_app_can_follow(self):
        import build
        html = lambda t, rel: build.mdrender.render(t, rel)
        self.assertEqual(html('[a](../../Lab_Toolkit/M/x.zip)', 'Lessons/M/a.md'), '<p><a href="../Lab_Toolkit/M/x.zip" download>a</a></p>')
        self.assertEqual(html('[a](M/x.zip)', 'Lab_Toolkit/README.md'), '<p><a href="../Lab_Toolkit/M/x.zip" download>a</a></p>')
        self.assertIn('data-doc="Lab_Toolkit/README.html"', html('[a](../../Lab_Toolkit/README.md)', 'Lessons/M/a.md'))
        self.assertEqual(html('[a](../My_Work/t.csv)', 'Reference_Library/a.md'), '<p><a href="../My_Work/t.csv">a</a></p>')
        b = build.Build()
        b.generate()
        self.assertEqual(b.problems, [])
        listed = {'Lab_Toolkit/Module22/mission22-lab-kit.zip'}
        for target, says in (('../../Lab_Toolkit/Module22/mission22-lab-kit.zip', ''), ('../../Lab_Toolkit/Module22/none.zip', 'no such file'),
                             ('../../Lab_Toolkit/module22/mission22-lab-kit.zip', 'no such file'), ('../Lab_Toolkit/Module22/mission22-lab-kit.zip', 'points to Lessons/Lab_Toolkit'),
                             ('../../Lab_Toolkit/Module23/mission23-lab-kit.zip', 'not in App/Verification')):
            got = build.kit_link_problems('Lessons/M/a.md', '[a](%s)' % target, listed)
            self.assertEqual(len(got), 1 if says else 0, got)
            self.assertIn(says, ' '.join(got))


class PortfolioRecord(unittest.TestCase):
    """MF-85 (January 1, 2027): the last step of a Mission names the app's export first and never says the module waits for it."""

    # What differs by Mission, and nothing else does: the last words of the check, and what Add files copies.
    PUBLISH = {'7': 'publish your report and evidence tables instead.', '8': 'publish your own tool, tests and report instead.',
               '17': 'publish the report and your `answer.json` instead.',
               'C': 'publish the report, the evidence table and your detection instead, never the atomic test files.'}
    FILES = {'28': 'those evidence files', 'C': '`report.md`, `evidence.csv`, your detection and your screenshots'}

    @classmethod
    def record(cls, number):
        """The whole portfolio record of one Mission, word for word."""
        code = ('0' + number)[-2:] if number.isdigit() else number
        early, late = number.isdigit() and int(number) < 8, not number.isdigit() or number == '28'
        start = ("Not ready for GitHub? Keep your files in this Mission's folder in `My_Work` and go on; you can export all write-ups later. "
                 'Reading online, where there is no `My_Work`? Keep them in a folder of your own.\n\n') if early else ''
        jordan = (' In this Mission the hand-in files speak as Jordan, who wrote the tool; you did not. So `PORTFOLIO.md`, `HANDOFF.md`, `facts.json` and '
                  '`repo.bundle` stay private. Write the record as yourself, with five sections: What it is (a supplied FAKE project: what the course gave you, '
                  'what you found, repaired and wrote, and what help you had), Reproduce (the name of this Mission and the seed, because the kit\'s code is not '
                  'included), Evidence, Skills shown, What it does not show. As evidence add your `reproduce.sh`, a part of your own runbook without names, and '
                  'the PASS line, which is a self-check.') if number == '28' else ''
        return ('**Portfolio record.** ' + start + 'The folder this step makes is optional for the module and needed for your portfolio.' + jordan + '\n\n'
                'Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential '
                'or key. ' + ("Do not publish the lab kit's own code." if number == '28' else
                              'Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; '
                              + cls.PUBLISH.get(number, 'publish the report and the detections instead.')) + '\n\n'
                "The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes "
                'into Evidence' + ('. In this Mission, delete that text and write your own.' if number == '28' else ': read that text before you export.') +
                ' Click **Mark ready**, then open **Check and export** and follow '
                '[Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. '
                'It makes the folder `module-' + code + '` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its '
                'lines. **Add files** on the write-up copies ' + cls.FILES.get(number, 'your scripts, notes and screenshots') + ' into them.\n\n' +
                ('**The other way, with Git, comes later.** You learn Git in *Git fundamentals* and commit Modules 1 to 8 together when you finish Module 8. '
                 'Then copy your hand-in files' if early else '**The other way, with Git.** Copy ' + ('that evidence' if number == '28' else 'your hand-in files')) +
                ' to a folder named `module-' + code + '` in your portfolio repository (a repository of your own work, private at first, described in ' +
                ('[Building a portfolio](lesson:portfolio)' if late else '*Building a portfolio*') + '). Add a `README.md` with five sections: What it is, '
                'Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, '
                'what you would check next. ' +
                ('' if early else 'Do the same for Missions 1 to 7, in the folders `module-01` to `module-07`. Commit all eight together and push, as '
                 '[Git fundamentals](lesson:git) taught. ' if number == '8' else 'Commit and push it, as [Git fundamentals](lesson:git) taught. ') +
                'Read it on GitHub as a stranger would before you make the repository public.\n\n')

    @classmethod
    def problems(cls, number, text):
        out = []
        if re.search(r'not finished until (?:this|the|that) folder', text):
            out.append('says the module is not finished until a folder exists')
        rec = re.findall(r'(?ms)^\*\*Portfolio record\.\*\*.*?(?=^## |\Z)', text)      # all its paragraphs
        if len(rec) != 1:
            return out + ['%d portfolio records' % len(rec)]
        want = cls.record(number)
        if rec[0] != want:
            i = next((k for k, (a, b) in enumerate(zip(rec[0], want)) if a != b), min(len(rec[0]), len(want)))
            out.append('the record differs from the shared text: %r, expected %r' % (rec[0][max(0, i - 30):i + 60], want[max(0, i - 30):i + 60]))
        return out

    def test_planted_faults_are_found(self):
        for number in ('1', '8', '22', '28', 'C'):
            good = 'x\n\n' + self.record(number) + '## Check your work\n'
            self.assertEqual(self.problems(number, good), [])
            for old, new in (('is optional', 'is not optional'), ('Edge or Chrome', 'any browser'), ('The app copies', 'The app never copies'),
                             ('credential or key. ', 'credential or key. Publish your keys too. '), ('private at first', 'public'),
                             ('if you filled in its lines', 'always'), ('\n\n## Check', '\n\nPublish your keys too.\n\n## Check'),
                             ('`module-', '`module-9'), ('**Portfolio record.**', '**Record.**')):
                self.assertIn(old, good)
                self.assertEqual(len(self.problems(number, good.replace(old, new, 1))), 1, (number, old))

    def test_every_record(self):
        bad = []
        for m in CUR['modules']:
            if m['number'] == '0':      # Module 0 asks for no portfolio record
                continue
            with open(os.path.join(L.LESSONS_DIR, L.mission_source_rel(m)), encoding='utf-8') as f:
                bad += ['Mission %s: %s' % (m['number'], x) for x in self.problems(m['number'], f.read())]
        self.assertEqual(bad, [], '\n' + '\n'.join(bad))

    def test_the_folder_is_the_one_the_app_writes(self):
        with open(os.path.join(L.COURSE, 'App', 'app.js'), encoding='utf-8') as f:
            app = f.read()
        for part in ("function writeupFolder(m) { return m.cap ? m.folder : 'module-' + missionCode(m.number); }",
                     "return /^[0-9]+$/.test(String(n)) ? ('0' + n).slice(-2) : String(n);", "getDirectoryHandle('files', { create: true })",
                     "getDirectoryHandle('screenshots', { create: true })", "writeGenerated(sub, 'NOTES.md', notes)", "if (/\\n- /.test(notes) || (await hasEntry(sub, 'NOTES.md', 'file')))",
                     "if (key === 'evidence' && !m.cap) {\n      const w = handedWork(progress, m.number)", "esc(handInFolder(m))", "getDirectoryHandle(handInFolder(m), { create: true })", '>Mark ready</button>', "'Check and export'"):
            self.assertIn(part, app, 'app.js changed what it exports: read the portfolio records again')


class WazuhPack(unittest.TestCase):
    """MF-169 (January 1, 2027): the supplied Wazuh files give the answers that Lessons 14.7 and 14.8 and Mission 14 print."""
    KIT = os.path.join(L.COURSE, 'Lab_Toolkit', 'Module14', '14-07-wazuh-data.zip')
    LAB = os.path.join(L.AUTHORING, 'tools', 'lab', 'm14-wazuh')
    M14 = '14-logging-siem-and-security-operations/'
    PAGES = ('14-07-wazuh-depth.md', '14-08-wazuh-response.md', 'mission.md')
    PAIR = re.compile(r'```bash\n(.*?)```(?:\n\n```text\n(.*?)```)?', re.S)
    # blocks without an output below them: what the answers on the page say they print
    ANSWERS = {
        'grep -o \'src=[^ ]*\' spray.log': ['6 src=203.0.113.9', '1 user=mpark', "id: '100303'", '6 failed sign-ins from 203.0.113.9 within 2 minutes',
                                            'failed sign-in for lgarcia from 203.0.113.9'],
        "jq '.data.affected_items | length' sca-failed.json": None,       # compared with the answer's own numbers in test_3
        'test("RV320")': ['GET /cgi-bin/config.exp', '404', 'Nmap Scripting Engine'],
        'T5)': ['100303 nsportal: 6 failed sign-ins from 198.51.100.77 within 2 minutes [198.51.100.77]',
                '100303 nsportal: 6 failed sign-ins from 203.0.113.99 within 2 minutes [203.0.113.99]',
                '651 Host Blocked by firewall-drop Active Response [203.0.113.99]'],
        'guard.sh': ['exit status 1\nexit status 1\ndo not delete\n2\n'],
    }

    @classmethod
    def setUpClass(cls):
        if os.name == 'nt' or not shutil.which('bash') or not shutil.which('jq'):
            raise unittest.SkipTest('needs bash and jq')
        cls.tmp = tempfile.TemporaryDirectory()
        cls.home = os.path.join(cls.tmp.name, 'home')
        os.mkdir(cls.home)
        cls.text = {}
        for page in cls.PAGES:
            with open(os.path.join(L.LESSONS_DIR, cls.M14 + page), encoding='utf-8') as f:
                cls.text[page] = f.read()
        os.mkdir(os.path.join(cls.home, 'mission-14'))
        for name in ('live14.py', 'mission14.py'):
            body = next(re.sub(r'(?m)^' + m.group(1), '', m.group(2)) for m in
                        re.finditer(r'(?ms)^( *)```python\n(.*?)^ *```', cls.text['mission.md'])
                        if ('live14.py make' in m.group(2)[:400]) == (name == 'live14.py'))
            with open(os.path.join(cls.home, 'mission-14', name), 'w') as f:
                f.write(body)
        cls.ran = []
        for page in cls.PAGES:
            for block, out in cls.PAIR.findall(cls.text[page]):
                if '~/m14files' in block:
                    code = block.replace("KIT_WIN='<full path of the zip>'", "KIT_WIN='%s'" % cls.KIT)
                    cls.ran.append((page, block, out, cls.run_block(code), cls.run_block(code)))      # a learner runs a block again

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @classmethod
    def run_block(cls, block):
        r = subprocess.run(['bash', '-c', block], cwd=cls.home, env=dict(os.environ, HOME=cls.home, LC_ALL='C.UTF-8'), capture_output=True, text=True, timeout=120)
        return r.stdout + r.stderr

    def read(self, *parts):
        with open(os.path.join(self.home, 'm14files', *parts), encoding='utf-8') as f:
            return f.read()

    def test_1_every_block_prints_what_the_page_says(self):
        count = {p: 0 for p in self.PAGES}
        used = set()
        for page, block, printed, got, again in self.ran:
            count[page] += 1
            with self.subTest(page=page, block=block.split('\n')[2][:80]):
                self.assertNotIn('ssh wazuh', block)
                self.assertNotIn('sudo', block)
                self.assertEqual(again, got, 'the second run gives another answer')
                if printed:
                    self.assertEqual(got.rstrip(), printed.rstrip())
                    continue
                key = [k for k in self.ANSWERS if k in block]
                self.assertEqual(len(key), 1, 'a block without printed output and without an answer here')
                used.add(key[0])
                for part in self.ANSWERS[key[0]] or []:
                    self.assertIn(re.sub(r'\s+', ' ', part), re.sub(r'\s+', ' ', got) + ' ')
        self.assertEqual(used, set(self.ANSWERS))
        self.assertGreaterEqual(min(count.values()), 2, count)

    def try_rules(self, decoders, rules, log):
        """What the pack's try_rules.py says: (exit code, [[rule, level, description] or None per line], its message)."""
        folder = tempfile.mkdtemp(dir=self.tmp.name)
        for name, body in (('d.xml', decoders), ('r.xml', rules), ('l.log', log)):
            with open(os.path.join(folder, name), 'w', encoding='utf-8') as f:
                f.write(body)
        r = subprocess.run([sys.executable, os.path.join(self.home, 'm14files', '14-07', 'try_rules.py'), 'd.xml', 'r.xml', 'l.log'],
                           cwd=folder, capture_output=True, text=True, timeout=60)
        answers = [[a, b, c] if a else None for a, b, c in re.findall(r'(?m)^ *\d+  (?:(\d+)  level (\d+)  (.*)|none of your rules)$', r.stdout)]
        return r.returncode, answers, r.stdout.count('\n'), r.stderr

    # Where the script answers, its answer is the server's. Everywhere else it must stop with one plain message and no answer.
    ANSWERED = """rules repaired, test.log|rules repaired, spray.log|rules repaired, twenty failures|rules repaired, mixed lines
        rules as first written, test.log|rules as first written, spray.log|rules as first written, twenty failures|rules as first written, mixed lines
        rules counting per user, test.log|rules counting per user, spray.log|rules counting per user, twenty failures|rules counting per user, mixed lines
        bigger export, sibling with a higher level|bigger export, sibling with a lower level|bigger export, sibling with the same level
        sibling with level 0|child of 100304|child of 100304 with a lower level|upper case in the status|upper case in the log
        upper case in the action|upper case in a field|upper case in a message|upper case in the program name|upper case in one user name
        twelve failures|frequency 3|frequency 4|frequency 5|frequency 8|two addresses in turn|same address and same user|no same tag
        a sign-in between the failures|spray, then one user|level 16|status without anchors|part of the action
        decoder whose regex does not match|another program
        timeframe 6, third line after 6 seconds, in real time|timeframe 6, third line after 9 seconds, in real time
        timeframe 10, third line after 10 seconds, in real time|timeframe 10, third line after 13 seconds, in real time
        timeframe 6, a window that slides, in real time"""

    def test_2_try_rules_gives_the_servers_answer_or_stops(self):
        """cases.json holds what wazuh-logtest 4.14.10 answered on January 1, 2027 (docker/cases.py): 93 variants of the lesson's files."""
        with open(os.path.join(self.LAB, 'cases.json'), encoding='utf-8') as f:
            cases = json.load(f)
        base = {'decoders': self.read('14-07', 'nsportal_decoders.xml'),
                'rules': self.read('14-07', 'nsportal_rules.xml').replace('>^export_users$<', '>export_users<')}
        want = {n.strip() for n in re.split(r'[|\n]', self.ANSWERED)}
        answered = set()
        for c in cases:
            with self.subTest(case=c['name']):
                files = dict(base)
                for what, old, new in c['edits']:
                    self.assertEqual(files[what].count(old), 1, old)
                    files[what] = files[what].replace(old, new)
                code, mine, printed, said = self.try_rules(files['decoders'], files['rules'], c['log'])
                if code:
                    self.assertRegex(said, r'\Atry_rules: [^\n]+\n\Z')
                    self.assertEqual(printed, 0, 'it printed answers before it stopped')
                else:
                    answered.add(c['name'])
                    self.assertIsNone(c['refused'], 'the server refuses this file')
                    self.assertEqual((mine, printed), (c['answers'], c['log'].count('\n')))
        self.assertEqual(answered, want)
        # the numbers that the page and README.txt print
        for text in (self.text['14-07-wazuh-depth.md'], self.read('README.txt')):
            text = re.sub(r'\s+', ' ', text)
            self.assertIn('%d combinations' % len(cases), text)
            self.assertRegex(text, r'%d\b.{0,60}stopped with a message in (?:the other )?%d\b' % (len(answered), len(cases) - len(answered)))
        # the four saved answers in the pack are the same server's, for the same rules and lines
        for name, file in (('rules as first written, test.log', 'logtest-test-before.txt'), ('rules repaired, test.log', 'logtest-test-after.txt'),
                           ('rules repaired, spray.log', 'logtest-spray.txt'), ('rules counting per user, spray.log', 'logtest-spray-by-user.txt')):
            theirs = [[re.search(r"\t%s: '(.*)'" % k, p).group(1) for k in ('id', 'level', 'description')]
                      for p in self.read('14-07', file).split('**Phase 3')[1:]]
            self.assertEqual(theirs, next(c['answers'] for c in cases if c['name'] == name), file)

    def test_3_numbers_in_the_text(self):
        q = lambda flt, path: subprocess.run(['jq', '-r', flt, os.path.join(self.home, 'm14files', path)], capture_output=True, text=True).stdout.split('\n')[:-1]
        mission = self.text['mission.md']
        for n, flt, path in ((1, '.rule.id == "100303"', '14-07/alerts.json'), (2, '.rule.id == "554"', '14-07/alerts.json'),
                             (3, '.rule.groups | index("suricata")', '14-07/alerts.json'), (4, '.rule.level >= 7', '14-07/alerts.json'),
                             (5, '.rule.id == "651"', '14-08/alerts.json'), (6, '.rule.id == "100330"', '14-08/alerts.json')):
            row = re.search(r'(?m)^\| %d\. .*\| `%s` \| ([\d,]+) \|$' % (n, re.escape(path)), mission)
            self.assertIsNotNone(row, 'question %d' % n)
            self.assertEqual(len(q('select(%s) | .rule.id' % flt, path)), int(row.group(1).replace(',', '')), 'question %d' % n)
        failed = q('.data.affected_items[] | "\\(.id) \\(.title)"', '14-07/sca-failed.json')
        listed = next(got for _p, block, _o, got, _again in self.ran if 'affected_items | length' in block).split('\n')[:-1]
        answer = self.text['14-07-wazuh-depth.md'].split('**Try it answers.**')[1]
        self.assertIn('%d failed checks, and %d ' % (len(failed), len(listed) - 1), answer)
        for check in re.findall(r'\((\d{5})\)', answer):
            self.assertTrue(any(line.startswith(check + ' ') for line in listed), 'check %s is not in the printed list' % check)

    def test_4_mission_task_9_passes_for_every_last_digit(self):
        text = self.text['mission.md']
        block = next(b for b, _o in self.PAIR.findall(text) if 'm14files/mission-14' in b)
        steps = [re.sub(r'(?m)^    ', '', m) for m in re.findall(r'(?ms)^    ```bash\n(.*?)^    ```', text) if 'state/live/bastion.log' in m]
        queue, silent = next(s for s in steps if 'uniq -c' in s), next(s for s in steps if 'alerted.txt' in s)
        for digit in range(10):
            with self.subTest(seed=10 + digit):
                self.run_block(re.sub(r'(?m)^SEED=\d+$', 'SEED=%d' % (10 + digit), block))
                top = self.run_block('cd ~/mission-14\n' + queue).split('\n')[0].split()
                lines = [int(x.split(':')[0]) for x in self.run_block('cd ~/mission-14\n' + silent).split('\n')[:-1]]
                with open(os.path.join(self.home, 'mission-14', 'answer.json'), 'w') as f:
                    json.dump({'live': {'top_rule': top[2], 'top_level': int(top[1]), 'top_srcip': top[3], 'no_alert_lines': lines}}, f)
                self.assertEqual(self.run_block('cd ~/mission-14\npython3 live14.py check state/live answer.json'), 'PASS\n')

    def test_5_the_pack_is_whole_and_holds_nothing_private(self):
        spec = importlib.util.spec_from_file_location('m14_build_kit', os.path.join(self.LAB, 'build_kit.py'))
        kit = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(kit)
        with zipfile.ZipFile(self.KIT) as z:
            files = {n: z.read(n) for n in z.namelist()}
        sums = dict(reversed(line.split('  ')) for line in files['SHA256SUMS'].decode().splitlines())
        self.assertEqual(sums, {n: hashlib.sha256(b).hexdigest() for n, b in files.items() if n != 'SHA256SUMS'})
        readme = files['README.txt'].decode()
        self.assertEqual([p for n, b in files.items() for p in kit.problems(n, b.decode('utf-8'))], [])
        for planted in ('-----BEGIN PRIVATE KEY-----', '8.8.4.4', '001 nslab-wsl any ' + 'a' * 64):
            self.assertTrue(kit.problems('x', planted), planted)
        for name in set(files) - {'README.txt'}:
            base = re.sub(r'^alerts-1\d\d', 'alerts-100', name.split('/')[-1])
            self.assertTrue(base in readme or re.match(r'T\d$|logtest-', base), '%s is not in README.txt' % name)
        for name, source in (('README.txt', 'README.txt'), ('14-07/try_rules.py', 'try_rules.py')):
            with open(os.path.join(self.LAB, 'files', source), 'rb') as f:
                self.assertEqual(files[name], f.read().replace(b'\r\n', b'\n'), source + ' changed: run build_kit.py again')
        for n in range(100, 110):       # only what the server said about this log, and its own start
            places = {json.loads(line)['location'] for line in files['mission-14/alerts-%d.json' % n].decode().splitlines()}
            self.assertEqual(places, {'/opt/nslab/replay.log', 'wazuh-monitord'}, n)
        self.assertIn('from a real run', re.sub(r'\s+', ' ', readme))

    def test_7_the_right_blocks_are_named_and_the_scan_file_exists_in_time(self):
        """The pages tell a learner without a server which blocks to run; the rule they give must pick exactly the blocks for the files."""
        rule = 'run only the blocks whose first command is `cd ~/m14files` or a folder in it, and skip all the others'
        for page in self.PAGES[:2]:
            self.assertIn(rule, self.text[page])
            for block, _out in self.PAIR.findall(self.text[page]):
                first = next(x for x in block.split('\n') if x.strip() and not x.startswith('#'))
                if "KIT_WIN='<" not in block:
                    self.assertEqual(bool(re.match(r'cd ~/m14files(/|$)', first)), '~/m14files' in block, '%s: %s' % (page, block[:200]))
        depth = self.text['14-07-wazuh-depth.md']
        self.assertLess(depth.index(rule), depth.index('sudo apt install'), 'the rule comes after the installs')
        # without the file the agent opened eve.json too late, and 656 alerts never arrived (run of January 1, 2027)
        scan = next(b for b, _out in self.PAIR.findall(depth) if '-k start' in b)
        lines = [x for x in scan.split('\n') if x and not x.startswith('#')]
        self.assertLess(lines.index('touch /opt/nslab/suricata/eve.json'), lines.index('sleep 70'))

    def test_6_every_part_says_lab_or_file(self):
        for page in self.PAGES[:2]:
            for head in re.findall(r'(?m)^### Worked example: .*$|^\*\*Part \d: .*\*\*$', self.text[page]):
                after = self.text[page].split(head + '\n\n', 1)[1].split('\n')[0]
                self.assertRegex(after, r'^\*\*Lab:\*\* .*\*\*File to use:\*\* ', '%s: %s' % (page, head))


if __name__ == '__main__':
    unittest.main(verbosity=2)

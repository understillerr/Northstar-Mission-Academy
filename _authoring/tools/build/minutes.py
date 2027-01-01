"""Lesson minutes against a model: python3 minutes.py [--json]

Every lesson states its `minutes` in the front matter. This tool works out a second number for each lesson from what
is on the page, on the same yardstick for all of them, and lists the lessons where the two are far apart. The estimate
is a MODEL AND NOT A MEASUREMENT: no learner was timed. It compares lessons with each other; the absolute speed rests
on the constants below, which are assumptions. Only notes from real learners can settle those.

  python3 minutes.py          list lessons whose stated minutes are more than 25 percent off (of the estimate) and have
                              no reason in _authoring/build/minutes_reasons.json. Exit code 1 if there are any.
  python3 minutes.py --json   print the estimate and the counts behind it for every lesson. Exit code 0.

Counted: prose, printed output, commands and scripts, Try it Parts (or its numbered steps), the question boxes of the
quiz file, and the answers.
Not counted: the sources section, and every Try it Part with "optional" in its label.
What a count cannot see (installs, downloads, waiting, a cloud console) needs a reason, or a line in OWN_EXERCISE.

Reasons file: {"<lesson slug>": {"minutes": N, "reason": "..."}}. A reason holds only for the stated minutes it was
written for: when a lesson's minutes change, the entry no longer counts and has to be written again.
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lessonlib as L  # noqa: E402

REASONS = os.path.join(L.AUTHORING, 'build', 'minutes_reasons.json')

# The middle case of the time model in the audit of December 23, 2026 (report 16).
READ_WPM = 180        # prose, words a minute: reading to understand some new ideas
OUTPUT_SHARE = 0.75   # printed output: share of its words that is read, at READ_WPM
CODE_WPM = 90         # commands and scripts, words a minute
CODE_SHARE = 0.5      # share of the words in a block that is read and not only pasted
BLOCK_MIN = 1         # copy, run and compare one block of commands
PART_MIN = 5          # think, change something and write it down, per Try it Part
QUESTION_MIN = 1      # one question or answer box
TOLERANCE = 0.25      # stated minutes may be this far off, as a share of the estimate

# Lessons whose exercise is mostly installing, waiting, writing or a cloud account: the time the lesson itself gives
# for its exercise is used when it is longer than the count.
OWN_EXERCISE = {'ids-ips': 95, 'log-sources': 140, 'siem-and-edr': 255, 'event-search': 145, 'memory-forensics': 85,
                'defense-compliance': 150, 'fab-security': 150}

FENCE = re.compile(r'^[ ]*```([a-z0-9]*)[^\n]*\n(.*?)^[ ]*```[ ]*$', re.M | re.S)
PART = re.compile(r'^(?=\*\*Part \w+:)', re.M)
NOT_RUN = ('', 'text', 'json', 'xml')    # fence languages that are read and not run


def count(text):
    """Words of prose, printed output and code, and the number of blocks to run."""
    c = {'prose': 0, 'output': 0, 'code': 0, 'blocks': 0}
    for lang, block in FENCE.findall(text):
        run = lang not in NOT_RUN
        c['code' if run else 'output'] += len(block.split())
        c['blocks'] += run
    c['prose'] = len(FENCE.sub('\n', text).split())
    return c


def required_parts(tryit):
    """(text of Try it without its optional Parts, number of Parts that count, number of optional Parts)."""
    intro, *parts = PART.split(tryit)
    if not parts:                        # a few lessons number their steps instead
        return tryit, len(L.numbered_items(FENCE.sub('\n', tryit))), 0
    keep = [p for p in parts if 'optional' not in p.split('\n', 1)[0].lower()]
    return intro + ''.join(keep), len(keep), len(parts) - len(keep)


def work_minutes(c, boxes):
    return (c['prose'] + OUTPUT_SHARE * c['output']) / READ_WPM + CODE_SHARE * c['code'] / CODE_WPM \
        + BLOCK_MIN * c['blocks'] + QUESTION_MIN * boxes


def estimate(slug, body, quiz):
    text = dict(L.sections(body))
    tryit, parts, optional = required_parts(text.pop('Try it', ''))
    text.pop('Sources and further reading', None)
    read, work = count('\n'.join(text.values())), count(tryit)
    checks = sum(len(v) for v in quiz.get('sections', {}).values())
    boxes = sum(len(v) for k, v in quiz.get('tryit', {}).items() if 'optional' not in k.lower())
    exercise = max(work_minutes(work, boxes) + PART_MIN * parts, OWN_EXERCISE.get(slug, 0))
    total = {k: read[k] + work[k] for k in read}
    return dict(total, parts=parts, optional_parts=optional, questions=checks + boxes, exercise=round(exercise),
                estimate=round(work_minutes(read, checks) + exercise))


def rows():
    """One row per lesson in course order: stated minutes, estimate and the counts."""
    out = []
    for l in L.load_map()[1]:
        path = os.path.join(L.LESSONS_DIR, L.source_rel(l))
        fm, body, _ = L.read_lesson(path)
        with open(path[:-3] + '.quiz.json', encoding='utf-8') as f:
            quiz = json.load(f)
        out.append(dict({'number': l['number'], 'slug': l['slug'], 'minutes': fm['minutes']},
                        **estimate(l['slug'], body, quiz)))
    return out


def load_reasons():
    if not os.path.isfile(REASONS):
        return {}
    with open(REASONS, encoding='utf-8') as f:
        return json.load(f)


def is_off(row):
    return abs(row['minutes'] - row['estimate']) > TOLERANCE * row['estimate']


def without_reason(all_rows, reasons):
    """Rows that are off and have no reason written for the minutes they state now."""
    out = []
    for r in all_rows:
        why = reasons.get(r['slug'], {})
        if is_off(r) and not (why.get('minutes') == r['minutes'] and why.get('reason', '').strip()):
            out.append(r)
    return out


def main(argv):
    all_rows = rows()
    if '--json' in argv:
        print(json.dumps(all_rows, indent=1))
        return 0
    bad = without_reason(all_rows, load_reasons())
    for r in bad:
        print('%-5s %-44s states %3d, estimate %3d (%d words, %d blocks, %d parts, %d questions)'
              % (r['number'], r['slug'], r['minutes'], r['estimate'], r['prose'], r['blocks'], r['parts'], r['questions']))
    print('%d lessons, %.1f hours stated, %.1f hours estimated by the model. %d more than %d percent off without a reason.'
          % (len(all_rows), sum(r['minutes'] for r in all_rows) / 60, sum(r['estimate'] for r in all_rows) / 60,
             len(bad), TOLERANCE * 100))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

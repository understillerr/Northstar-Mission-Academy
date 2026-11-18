"""Phase 1 fixes for Northstar Mission Academy.

Usage: python3 phase1.py "<course root>"

Edits Markdown sources and the app's embedded copies (text + HTML) together,
regenerates the content and file hash lists, and writes a change log.
Never touches learner work in 06_My_Work except creating missing blank answer sheets.
Aborts before writing anything if a file it would change differs from the shipped manifest.
"""
import csv
import hashlib
import io
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import mdrender  # noqa: E402
from content import MISSIONS, SCORING  # noqa: E402

ROOT = sys.argv[1]
TODAY = '2026-10-29'
log = []


def p(rel):
    return os.path.join(ROOT, rel)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read_bytes(rel):
    with open(p(rel), 'rb') as f:
        return f.read()


def write_bytes(rel, data):
    os.makedirs(os.path.dirname(p(rel)), exist_ok=True)
    with open(p(rel), 'wb') as f:
        f.write(data)


def read_md(rel):
    return read_bytes(rel).decode('utf-8').replace('\r\n', '\n')


def write_md(rel, text_lf):
    write_bytes(rel, text_lf.replace('\n', '\r\n').encode('utf-8'))


def dump_crlf_json(obj):
    return json.dumps(obj, indent=2).replace('\n', '\r\n').encode('utf-8')


# ---------------------------------------------------------------- load
MANIFEST_REL = '07_App/Verification/SHA256_Manifest.json'
HASHES_REL = '07_App/Verification/Content_Source_Hashes.json'
DATA_REL = '07_App/academy-data.js'
PREFIX = 'const ACADEMY = '

manifest = json.loads(read_bytes(MANIFEST_REL))
content_hashes = json.loads(read_bytes(HASHES_REL))
raw_data = read_bytes(DATA_REL).decode('utf-8')
assert raw_data.startswith(PREFIX) and raw_data.endswith(';\r\n'), 'unexpected academy-data.js framing'
academy = json.loads(raw_data[len(PREFIX):-3])
docs = academy['docs']
aliases = academy['documentAliases']

ANSWER_RE = re.compile(r'^01_Missions/([^/]+)/05_Reference/(\d\d)_Answers\.md$')
answer_files = sorted(k for k in manifest if ANSWER_RE.match(k))
briefings = sorted(k for k in manifest if re.match(r'^01_Missions/[^/]+/01_Briefing\.md$', k))
capstones = sorted(k for k in manifest if re.match(r'^02_Capstones/0[1-6]_.*\.md$', k))
labs = sorted(k for k in manifest if re.match(r'^01_Missions/[^/]+/03_Guided_Lab\.md$', k))
touched = set(answer_files + briefings + capstones + labs + [
    DATA_REL, HASHES_REL, '05_Reference_Library/04_Flashcards.csv', '00_START_HERE.html',
    '04_Lab_Toolkit/starter_analyzer.py', '04_Lab_Toolkit/ai_guard.py',
    '07_App/Verification/Current_Status.md'])

# ---------------------------------------------------------------- precondition
changed = [k for k in sorted(touched) if sha(read_bytes(k)) != manifest[k]]
if changed:
    sys.exit('ABORT: these files differ from the shipped manifest, nothing was changed:\n  ' + '\n  '.join(changed))
if os.path.exists(p('07_App/Verification/Change_Log.md')):
    sys.exit('ABORT: Change_Log.md already exists; Phase 1 appears to have run already.')


def doc_key(md_rel):
    return md_rel[:-3] + '.html'


def set_doc(md_rel, text_lf, title=None):
    """Write the embedded copy of a doc; regenerate HTML only when the renderer reproduces the old HTML."""
    key = doc_key(md_rel)
    old = docs.get(key)
    if old is not None:
        reproduces = mdrender.render(old['text'], md_rel) == old['html']
        new_html = mdrender.render(text_lf, md_rel)
        if not reproduces and new_html != old['html']:
            raise SystemExit('ABORT: renderer cannot safely regenerate ' + key)
        docs[key] = {'title': title or old['title'], 'text': text_lf, 'html': new_html}
    else:
        docs[key] = {'title': title or mdrender.title_of(text_lf), 'text': text_lf,
                     'html': mdrender.render(text_lf, md_rel)}


# ---------------------------------------------------------------- 1. capstone links
n_links = 0
for rel in capstones:
    text = read_md(rel)
    new = re.sub(r'(\.\./01_Missions/[^)\s]+/01_Briefing)\.html', r'\1.md', text)
    n_links += len(re.findall(r'\.\./01_Missions/[^)\s]+/01_Briefing\.html', text))
    if new != text:
        write_md(rel, new)
        set_doc(rel, new)
log.append('Repointed %d capstone prerequisite links from 01_Briefing.html to 01_Briefing.md in %d files.' % (n_links, len(capstones)))

# ---------------------------------------------------------------- 2. hours from roadmap
roadmap = read_md('05_Reference_Library/01_Master_Roadmap.md')
HOURS = {}
for m in re.finditer(r'^\| (\d\d) \| [^|]+\| \d+ \| ([\d.]+) \| ([\d.]+)–([\d.]+) \| (?:([\d.]+)–([\d.]+)|—) \|', roadmap, re.M):
    num, study, rlo, rhi, ilo, ihi = m.groups()
    lo = float(study) + float(rlo) + 1 + float(ilo or 0)
    hi = float(study) + float(rhi) + 1 + float(ihi or 0)
    HOURS[num] = (study, '%.1f' % lo, '%.1f' % hi)
assert len(HOURS) == 21, HOURS


def planned(num):
    study, lo, hi = HOURS[num]
    return ('Planned time: about **%s–%s hours**, including %s study hours, review and a one-hour supplied-data lab '
            '([master roadmap](../../05_Reference_Library/01_Master_Roadmap.md)).' % (lo, hi, study))


BUDGET_RE = re.compile(r'Planning budget: \*\*\d+ hours\*\* including practice, repetition, and evidence\.')
n_budget = 0
for rel in briefings:
    num = rel.split('/')[1][:2]
    if num in MISSIONS:
        continue
    text = read_md(rel)
    assert len(BUDGET_RE.findall(text)) == 1, rel
    new = BUDGET_RE.sub(lambda _m: planned(num), text)
    write_md(rel, new)
    set_doc(rel, new)
    n_budget += 1
log.append('Replaced the old "Planning budget" line in %d briefings with the master roadmap estimate.' % n_budget)

# ---------------------------------------------------------------- 3. answer renames
renames = {}
for rel in answer_files:
    new_rel = re.sub(r'/\d\d_Answers\.md$', '/99_Answers.md', rel)
    if new_rel != rel:
        renames[rel] = new_rel
for old_rel, new_rel in renames.items():
    os.rename(p(old_rel), p(new_rel))
    old_key, new_key = doc_key(old_rel), doc_key(new_rel)
    docs[new_key] = docs.pop(old_key)
    content_hashes[new_key] = content_hashes.pop(old_key)
    for k, v in list(aliases.items()):
        if v == old_key:
            aliases[k] = new_key
    aliases[old_key] = new_key
    manifest[new_rel] = manifest.pop(old_rel)


def apply_renames(text):
    for old_rel, new_rel in renames.items():
        text = text.replace(old_rel, new_rel)
        text = text.replace(old_rel[:-3] + '.html', new_rel[:-3] + '.html')
    return text


n_refs = 0
for rel in labs:
    text = read_md(rel)
    new = apply_renames(text)
    if new != text:
        n_refs += 1
        write_md(rel, new)
        set_doc(rel, new)
for key, d in docs.items():
    for field in ('text', 'html'):
        d[field] = apply_renames(d[field])
log.append('Renamed %d answer files to 05_Reference/99_Answers.md, updated %d lab pages, and kept the old paths working as aliases.' % (len(renames), n_refs))

# ---------------------------------------------------------------- 4. five stub missions
flash_rows = list(csv.DictReader(io.StringIO(read_bytes('05_Reference_Library/04_Flashcards.csv').decode('utf-8'), newline='')))
new_files = []
for num, m in MISSIONS.items():
    base = '01_Missions/%s' % m['folder']
    work = '06_My_Work/%s' % m['folder']
    briefing_rel = base + '/01_Briefing.md'
    old = read_md(briefing_rel)
    situation = re.search(r'## Situation\n\n(.*?)\n\n## ', old, re.S).group(1).strip()
    deliverable = re.search(r'## Deliverable\n\n(.*?)\s*$', old, re.S).group(1).strip()
    assignment = re.search(r'^# [^\n]+\n\n([^\n]+)\n', old).group(1).strip()
    brief = '\n'.join([
        '# Mission %s: %s' % (num, m['title']), '',
        '**Saving your work:** [Exact folder, filenames, and completion checklist](04_Save_Your_Work.md).', '',
        '**Your assignment:** %s' % assignment, '',
        planned(num), '',
        '## Situation', '', situation, '',
        '## Mission loop', '',
        '1. Predict: before the lab, %s (5 minutes).' % m['predict'],
        '2. Learn: work through the study sections and their quizzes in Study & questions.',
        '3. Investigate: do the guided lab in 45–90 minute sessions.',
        '4. Explain: answer the four [practice questions](05_Reference/03_Practice.md) closed-book and write why each answer follows.',
        '5. Ship: save the required artifacts in `%s/`, then record progress in the dashboard.' % work,
        '6. Replay: retry the questions tomorrow and seven days later; change an input and predict the result.', '',
        '## Completion gate', '',
        'Score at least 3 of 4 practice questions with reasoning, complete the lab evidence, and explain one limitation '
        'without reading the lesson. Revisit every missed question before advancing. A safety-boundary violation means '
        'stop and correct scope, regardless of score. This is a learning milestone, not professional certification.', '',
        '## Deliverable', '',
        deliverable + ' Preserve failed attempts and explain what changed. Use the evidence template; never publish '
        'personal machine details or secrets.', ''])
    write_md(briefing_rel, brief)
    set_doc(briefing_rel, brief)

    save = '**Saving your work:** [Exact folder, filenames, and completion checklist](../04_Save_Your_Work.md).'
    qs = m['questions']
    practice = ['# Closed-book practice', '', save, '',
                'Give each answer a reason. One point per correct, explained answer; 3/4 unlocks the mission only when the lab evidence also passes.', '']
    for i, (q, _a) in enumerate(qs, 1):
        practice.append('%d. %s' % (i, q))
        practice.append('')
    practice += ['## Boss round', '',
                 'Present your artifact to an imaginary teammate in 90 seconds. They ask: “What evidence supports this, '
                 'and what have you not tested?” Answer without claiming more than the evidence supports.', '']
    answers = ['# Mission %s: explained answers' % num, '', 'Try first; compare reasoning rather than memorizing wording.', '']
    for i, (q, a) in enumerate(qs, 1):
        answers += ['## %d. %s' % (i, q), '', a, '']
    answers += ['## Lab acceptance', '', m['acceptance'], '', '## Scoring', '', SCORING, '']
    cards = [r for r in flash_rows if r['Lesson'][:2] == num]
    glossary = ['# Study guide', '', save, '', '## Retrieval prompts', '']
    glossary += ['- Without notes: %s' % q for q, _a in qs]
    glossary += ['', '## Essential terms', '']
    for r in cards:
        glossary += ['**%s:** %s' % (r['Term'], r['Meaning']), '']
    sheet = ['# Mission %s: my practice answers' % num, '']
    for i, (q, _a) in enumerate(qs, 1):
        sheet += ['## %d. %s' % (i, q), '', 'My answer and reasoning:', '', 'Correction after checking (if any):', '']
    sheet += ['Score /4:', 'Teach-back summary:', 'Next review date:', '']

    for rel, lines, title in [(base + '/05_Reference/02_Study_Guide_and_Glossary.md', glossary, 'Study guide'),
                              (base + '/05_Reference/03_Practice.md', practice, 'Closed-book practice'),
                              (base + '/05_Reference/99_Answers.md', answers, None)]:
        assert not os.path.exists(p(rel)), rel
        text = '\n'.join(lines)
        write_md(rel, text)
        set_doc(rel, text, title)
        new_files.append(rel)
    sheet_rel = work + '/practice-answers.md'
    if not os.path.exists(p(sheet_rel)):
        write_md(sheet_rel, '\n'.join(sheet))
log.append('Gave missions %s the full briefing loop and a 05_Reference folder (study guide, closed-book practice, explained answers), plus a blank practice-answers.md in each work folder.' % ', '.join(MISSIONS))

# ---------------------------------------------------------------- 5. flashcards
with open(os.path.join(HERE, 'flashcard_purposes.json'), encoding='utf-8') as f:
    purposes = json.load(f)
raw_csv = read_bytes('05_Reference_Library/04_Flashcards.csv').decode('utf-8')
rows = list(csv.reader(io.StringIO(raw_csv, newline='')))
header = rows[0]
ti, pi, li = header.index('Term'), header.index('Purpose'), header.index('Lesson')
n_purpose = 0
for r in rows[1:]:
    if r[pi].startswith('Use this distinction when interpreting evidence'):
        r[pi] = purposes[r[ti]]
        n_purpose += 1
    if r[ti] == 'Retesting and closure':
        r[ti] += ' (vulnerability management)' if r[li].startswith('13.01') else ' (authorized testing)'
assert n_purpose == 38, n_purpose
out = io.StringIO()
csv.writer(out, lineterminator='\r\n').writerows(rows)
write_bytes('05_Reference_Library/04_Flashcards.csv', out.getvalue().encode('utf-8'))
log.append('Wrote a specific purpose for 38 flashcards that shared one generic line, and gave the two "Retesting and closure" cards distinct names by lesson.')

# ---------------------------------------------------------------- 6. scripts and CSP
starter = read_md('04_Lab_Toolkit/starter_analyzer.py')
old_main = ("if __name__=='__main__':\n"
            "    if len(sys.argv)!=2:raise SystemExit('Usage: python analyzer.py path/to/auth.csv')\n"
            "    with open(sys.argv[1],newline='',encoding='utf-8-sig') as f:\n")
new_main = ("if __name__=='__main__':\n"
            "    import argparse\n"
            "    parser=argparse.ArgumentParser(description='Count failed sign-ins per user in an auth CSV.')\n"
            "    parser.add_argument('csv_path',help='path to auth.csv')\n"
            "    args=parser.parse_args()\n"
            "    with open(args.csv_path,newline='',encoding='utf-8-sig') as f:\n")
assert starter.count(old_main) == 1
write_md('04_Lab_Toolkit/starter_analyzer.py', starter.replace(old_main, new_main))
guard = read_md('04_Lab_Toolkit/ai_guard.py')
old_g = ("if __name__=='__main__':\n"
         "    path=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).parent/'data/ai_cases.json'\n")
new_g = ("if __name__=='__main__':\n"
         "    import argparse\n"
         "    parser=argparse.ArgumentParser(description='Evaluate mock AI tool proposals against the allowlist.')\n"
         "    parser.add_argument('cases',nargs='?',type=Path,default=Path(__file__).parent/'data/ai_cases.json',help='case file (default: data/ai_cases.json)')\n"
         "    path=parser.parse_args().cases\n")
assert guard.count(old_g) == 1
write_md('04_Lab_Toolkit/ai_guard.py', guard.replace(old_g, new_g))
log.append('Added argument parsing to starter_analyzer.py and ai_guard.py so --help prints usage instead of a traceback.')

start = read_bytes('00_START_HERE.html').decode('utf-8')
anchor = '<meta charset="utf-8">'
csp = '<meta http-equiv="Content-Security-Policy" content="connect-src \'none\'; object-src \'none\'">'
assert start.count(anchor) == 1 and 'Content-Security-Policy' not in start
write_bytes('00_START_HERE.html', start.replace(anchor, anchor + csp).encode('utf-8'))
log.append("Added a Content-Security-Policy to 00_START_HERE.html (connect-src 'none'; object-src 'none'). The app makes no network requests, so nothing it does is blocked.")

# ---------------------------------------------------------------- 7. write app data and hashes
for key, d in docs.items():
    content_hashes[key] = sha(d['text'].encode('utf-8'))
write_bytes(DATA_REL, (PREFIX + json.dumps(academy, ensure_ascii=False) + ';\r\n').encode('utf-8'))
write_bytes(HASHES_REL, dump_crlf_json(content_hashes))

status = read_md('07_App/Verification/Current_Status.md')
status = status.rstrip('\n') + '\n\nPhase 1 audit fixes were applied on %s. See Change_Log.md in this folder for every change.\n' % TODAY
write_md('07_App/Verification/Current_Status.md', status)

LEARNER = re.compile(r'^06_My_Work/[^/]+/(practice-answers\.md|evidence\.md|02_Study/.*|Workspace/.*)$')
extra = []
for dirpath, _dirs, files in os.walk(p('06_My_Work')):
    for name in files:
        rel = os.path.relpath(os.path.join(dirpath, name), ROOT).replace(os.sep, '/')
        if rel not in manifest and not LEARNER.match(rel) and not rel.startswith('06_My_Work/Shared/Backups'):
            extra.append(rel)
log_text = ['# Change log', '', '## %s: Phase 1 audit fixes' % TODAY, '']
log_text += ['- ' + line for line in log]
log_text += ['- Regenerated Content_Source_Hashes.json and SHA256_Manifest.json. The manifest now also covers %d course-supplied files in 06_My_Work (templates, README, folder notes); learner answer sheets and saved work stay excluded because they change.' % len(extra), '']
write_md('07_App/Verification/Change_Log.md', '\n'.join(log_text))

for rel in new_files + sorted(extra) + ['07_App/Verification/Change_Log.md']:
    manifest[rel] = None
for rel in list(manifest):
    if rel == MANIFEST_REL:
        continue
    manifest[rel] = sha(read_bytes(rel))
write_bytes(MANIFEST_REL, dump_crlf_json(manifest))

print('\n'.join(log_text))

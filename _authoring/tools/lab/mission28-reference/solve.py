#!/usr/bin/env python3
"""Mission 28 reference solution. Usage: solve.py STATE OUT
Reads only STATE/brief.txt, STATE/rules.json and STATE/project.git (never truth.json or manifest.json).
Writes OUT/clean (the cleaned repository, one commit with a fixed identity and date), OUT/repo.bundle and
OUT/facts.json. FAKE teaching data; standard library plus git; no network."""
import csv
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
from pathlib import Path

KEY = re.compile(r'AKIA[0-9A-Z]{16}')
EVID = re.compile(r'\bEV-28-\d{2}\b')
WHEN = '2027-03-15T16:00:00Z'
SOURCES = 'evidence/SOURCES-FAKE.csv'


def git(args, cwd, data=None):
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': str(cwd), 'LC_ALL': 'C', 'TZ': 'UTC',
           'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_AUTHOR_NAME': 'jlee',
           'GIT_AUTHOR_EMAIL': 'jlee@lab.test', 'GIT_COMMITTER_NAME': 'jlee', 'GIT_COMMITTER_EMAIL': 'jlee@lab.test',
           'GIT_AUTHOR_DATE': WHEN, 'GIT_COMMITTER_DATE': WHEN}
    return subprocess.run(['git'] + args, cwd=cwd, env=env, input=data, capture_output=True, check=True).stdout


def fake_ok(path, first_line):
    return 'FAKE' in path.split('/')[-1] or first_line.startswith('#') and 'FAKE' in first_line


def main():
    state, out = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    repo = state / 'project.git'
    rules = json.loads((state / 'rules.json').read_text())
    project_id = re.search(r'^Project ID: (\S+)', (state / 'brief.txt').read_text(), re.M).group(1)
    g = lambda *a: git(['--git-dir', str(repo)] + list(a), state).decode()
    show = lambda path: g('show', 'main:' + path)
    files = g('ls-tree', '-r', '--name-only', 'main').split()

    # 1. The commit that added the credentials: the one whose diff adds a line with an AKIA key, on any ref.
    added, commit = [], None
    for line in g('log', '--all', '-p', '--no-color', '--format=COMMIT %H %as').splitlines():
        if line.startswith('COMMIT '):
            commit, day = line.split()[1:]
        elif line.startswith('+') and not line.startswith('+++') and KEY.search(line):
            added.append(commit)
            leaked = day
    assert len(set(added)) == 1, 'expected one commit that adds the key'

    # 2. Data files that break the FAKE-label rule on the tip of main. For each: the commit and author that added it,
    # and its source note, if there is one. No source note means unknown origin.
    data = sorted(f for f in files if f.startswith('data/'))
    unlabeled = [f for f in data if not fake_ok(f, show(f).split('\n', 1)[0])]
    notes = {r[0]: r for r in csv.reader(ln for ln in show(SOURCES).splitlines() if not ln.startswith('#'))}
    origin = {f: g('log', '--diff-filter=A', '--format=%h|%an|%as|%s', 'main', '--', f).strip().split('|')
              for f in unlabeled}

    # 3. The README names a file that is not on main; the tool's own default input is the real one.
    readme = show('README.md')
    missing = sorted({p for p in re.findall(r'(?<![\w./-])(data/[\w./-]*\w)', readme) if p not in files})
    assert len(missing) == 1, missing
    tool = re.search(r'python3 (\S+\.py)', readme).group(1)
    default_input = re.search(r"^DEFAULT_INPUT = '([^']+)'", show(tool), re.M).group(1)
    assert default_input in files

    # 4. The runbook step that changes something without both a Verify line and a Rollback line.
    draft = show('docs/runbook-draft.md')
    parts = re.split(r'\n## Step (\d+): ', draft)[1:]
    steps = [(int(n), body) for n, body in zip(parts[::2], parts[1::2])]
    broken = [n for n, body in steps if 'Verify: ' not in body or
              ('Read-only: no' in body and 'Rollback: ' not in body)]
    assert len(broken) == 1, broken
    titles = {n: body.split('\n', 1)[0] for n, body in steps}
    run_step = next(titles[n] for n, body in steps if re.search(r'^Action: Run (python3|reproduce)', body, re.M))

    # 5. Portfolio draft claims against the evidence index on main.
    index_rows = [r for r in csv.reader(ln for ln in show('evidence/INDEX-FAKE.csv').splitlines()
                                        if not ln.startswith('#')) if EVID.fullmatch(r[0])]
    index = {r[0]: r[1] for r in index_rows}
    # A file under data/ shows its rows; it cannot show that somebody checked the output by hand.
    shows = lambda text, e: not (index[e].startswith('data/') and 'by hand' in text)
    what = {r[1]: r[2] for r in index_rows}
    valid = {e for e, path in index.items() if path in files}
    words = lambda text: [w for w in rules['overclaim_words']
                          if re.search(r'(?<![\w-])%s(?![\w-])' % re.escape(w), text, re.I)]
    claims, unsupported, overstated = [], [], []
    for cid, text, ev in re.findall(r'^- (C\d+): (.*) Evidence: (.*)$', show('docs/portfolio-draft.md'), re.M):
        ids = [e for e in EVID.findall(ev) if e in valid and shows(text, e)]
        if not ids:
            unsupported.append(cid)
        elif words(text):
            overstated.append(cid)
        else:
            claims.append((text, ids))

    # 6. The cleaned repository: the tip of main only (no old history, branches or tags), with the fixes. Under data/
    # it keeps the tool's input and nothing else: the rest has no known origin or is not needed.
    out.mkdir(parents=True, exist_ok=True)
    clean = out / 'clean'
    clean.mkdir()
    tar_bytes = git(['--git-dir', str(repo), 'archive', '--format=tar', 'main'], state)
    with tarfile.open(fileobj=io.BytesIO(tar_bytes)) as tar:
        tar.extractall(clean, filter='data')
    assert default_input in notes and default_input not in unlabeled
    unknown = [f for f in data if f not in notes]
    unneeded = [f for f in data if f in notes and f != default_input]
    for f in unknown + unneeded:
        (clean / f).unlink()
    (clean / SOURCES).write_text('# FAKE teaching data: where the files under data/ come from\npath,made_by,origin\n' +
                                 ','.join(notes[default_input]) + '\n')
    for f in ('docs/portfolio-draft.md', 'docs/runbook-draft.md'):
        (clean / f).unlink()
    (clean / 'docs').rmdir()
    rid = 'EV-28-%02d' % min(set(range(10, 100)) - {int(e[-2:]) for e in index})
    what['reproduce.sh'] = 'reproduces the recorded output'
    rows = [(e, index[e]) for e in sorted(valid)] + [(rid, 'reproduce.sh')]
    (clean / 'evidence/INDEX-FAKE.csv').write_text(
        '# FAKE teaching data: evidence index for %s\nevidence_id,path,what\n' % project_id +
        ''.join('%s,%s,%s\n' % (e, p, what[p]) for e, p in rows))
    (clean / 'reproduce.sh').write_text('#!/bin/bash\n# Reproduce the recorded output of %s on its FAKE input.\n'
                                        'set -eu\ncd "$(dirname "$0")"\npython3 %s %s\n' % (tool, tool, default_input))
    output = subprocess.run(['bash', 'reproduce.sh'], cwd=clean, capture_output=True, check=True,
                            env={'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'LC_ALL': 'C', 'TZ': 'UTC'}).stdout
    sha = hashlib.sha256(output).hexdigest()
    old_sha = re.search(r'Expected output sha256: ([0-9a-f]{64})', readme).group(1)
    readme = readme.replace(missing[0], default_input).replace(old_sha, sha)
    readme = readme.replace('## Files\n', 'Or run `bash reproduce.sh`, which runs the same command.\n\n## Files\n')
    blanket = 'Everything in data/ is FAKE teaching data.'
    assert blanket in readme
    readme = readme.replace(blanket, 'The one file in data/ is made up; %s says who made it and how.' % SOURCES)
    (clean / 'README.md').write_text(readme)
    title = readme.split('\n', 1)[0][2:].replace(' (FAKE teaching project)', '')
    desc = re.search(r'^The tool (.*?)\. Written', readme, re.M).group(1)
    task = re.search(r'^# Runbook draft: (.*) \(FAKE\)', draft, re.M).group(1)
    lines = ['## Purpose', '', '%s with %s, leaving the evidence in the ticket. Owner: avega from '
             'March 16, 2027; jlee wrote it.' % (task, tool), '', '## Before you start', '',
             'Clone the repository, run `bash reproduce.sh | sha256sum` and compare it with the hash in README.md. '
             'Real exports and logs stay in ~/ns-work, never in this repository. '
             'Read every step before the first change. A step that changes something has a Verify line and a '
             'Rollback line; do not start it without both.', '', '## Steps', '']
    for n, body in steps:
        got = dict(re.findall(r'^(Read-only|Action|Verify|Rollback): (.*)$', body, re.M))
        if n in broken:
            got.setdefault('Verify', 'Repeat the step "%s" and compare the result with the ticket.'
                           % run_step)
            got.setdefault('Rollback', 'Undo the change from the record taken before it, then repeat the Verify '
                                       'check.')
        lines.append('%d. %s (read-only: %s). Action: %s Verify: %s%s' % (
            n, body.split('\n', 1)[0], got['Read-only'], got['Action'], got['Verify'],
            ' Rollback: ' + got['Rollback'] if 'Rollback' in got else ''))
    lines += ['', '## Verification', '', 'Every step has its own Verify line. At the end, run `bash reproduce.sh` '
              'again: its sha256 must still match README.md, unless a step changed a file in the '
              'repository.', '', '## Rollback', '',
              'Every change step has a Rollback line. If a Verify check fails, stop, roll back that step, record '
              'what happened in the ticket and escalate.', '', '## Escalation', '',
              'If a rollback fails or a result looks wrong, page the on-call analyst and tell pwalsh (security '
              'lead) the same day.']
    (clean / 'RUNBOOK.md').write_text('# Runbook: %s (FAKE)\n\n' % task + '\n'.join(lines) + '\n')
    (clean / 'HANDOFF.md').write_text('\n'.join([
        '# Handoff: %s, jlee to avega (FAKE)' % title, '',
        '## Status', '', 'Tool ready; key incident open. On March 15, 2027 the tool runs on its FAKE input and '
        'reproduces the recorded output. The leaked upload key (FAKE) counts as working until it is replaced and '
        'revoked: see In progress and next.', '',
        '## Done', '',
        '- jlee told pwalsh and opened the incident ticket on March 15.',
        '- History rebuilt as one commit from the tip of main. FAKE credentials were added in commit %s and '
        'removed later, but they stayed in the old history; none of that history is in this repository. '
        'Deleting them from git does not revoke them.' % added[0][:7]] +
        ['- Left out, origin unknown: %s. %s added it in commit %s on %s ("%s"). It has no source note, so it counts '
         'as real data and gets no FAKE label.' % (f, origin[f][1], origin[f][0], origin[f][2], origin[f][3])
         for f in unknown] +
        ['- Left out, not needed: %s. Made up by %s, as its source note says, but the tool reads only %s.'
         % (f, notes[f][1], default_input) for f in unneeded] + [
        '- README.md fixed: its command named %s, which is no longer on main; it now names %s and the new '
        'output hash.' % (missing[0], default_input),
        '- RUNBOOK.md replaces the runbook draft; draft step %d, "%s", lacked a Verify or '
        'Rollback line.' % (broken[0], titles[broken[0]]),
        '- PORTFOLIO.md keeps only claims that a file on main shows.', '',
        '## In progress and next', '',
        '- avega: run `bash reproduce.sh` before the next %s and compare the hash.' % task.lower(),
        '- pwalsh, March 15, first: search the upload log from %s to now for use nobody can explain. If there is '
        'any, or if the search cannot be done that day, jdoe revokes the old key (FAKE) at once, even if uploads '
        'stop, then puts a new key in the vault and switches the upload to it.' % leaked,
        '- pwalsh, March 15, next: limit access to the old repository and stop new pushes to it. Nobody works from an '
        'old clone. jdoe lists by March 16 who has one.',
        '- jdoe, March 15, if the search found nothing: put the new key (FAKE) in the vault, switch the upload '
        'to it, and revoke the old key the same day.',
        '- pwalsh, by March 16: search the upload log again, from %s to the revocation, and confirm in the '
        'incident ticket that the old key is refused. jdoe committed the key, so jdoe does not confirm.' % leaked,
        '- jdoe, by March 16: say who made %s and from what. pwalsh compares the answer with the source on the '
        'shared drive and decides. Until then the file counts as real data.' % ', '.join(unknown), '',
        '## Watch for', '',
        'The README hash belongs to the FAKE sample on main. Real exports stay in the working folder the runbook '
        'names. This repository stays inside Northstar. A public copy is a new repository with one commit, which '
        'pwalsh approves. It holds no HANDOFF.md, no RUNBOOK.md, no Upload or Contact section, and no names, on-call '
        'times or key details. Names are also in the README, in evidence/SOURCES-FAKE.csv, in data/, in the output '
        'and in the commit author. Questions go to jlee (on call from March 16) or pwalsh.', '',
        '## How to reproduce', '',
        '`bash reproduce.sh | sha256sum` prints %s for the input on main.' % sha, '']))
    (clean / 'PORTFOLIO.md').write_text('\n'.join(
        ['# Portfolio entry: %s (course lab, FAKE data)' % title, '', '## Project', '',
         'A small Python tool that %s. Course lab, FAKE data: its one data file is made up, and %s '
         'says who made it.' % (desc, SOURCES),
         '', '## Claims', ''] +
        ['- %s [%s]' % (text, ', '.join(ids)) for text, ids in claims] +
        ['- `bash reproduce.sh` re-creates the recorded output; its sha256 is in README.md. [%s]' % rid, '',
         '## What it does not show', '',
         'It does not show that the tool works on real data, at scale, or for anyone but its author. %d draft '
         'claim(s) had no evidence that shows them and %d used a word from the overclaim list; they were dropped.'
         % (len(unsupported), len(overstated)), '', '## How to reproduce', '',
         'Run `bash reproduce.sh` in the folder that holds this file; README.md has the expected sha256.', '']))
    git(['init', '-q', '-b', 'main'], clean)
    git(['add', '-A'], clean)
    git(['commit', '-q', '--no-verify', '-m', 'Clean handoff of %s: one commit, only data with a source note' % title],
        clean)
    git(['bundle', 'create', '-q', str(out / 'repo.bundle'), '--all'], clean)
    facts = {'project_id': project_id, 'secret_commit': added[0], 'missing_file': missing[0],
             'unlabeled_files': unlabeled, 'runbook_step': broken[0], 'unsupported_claims': unsupported,
             'overstated_claims': overstated, 'output_sha256': sha}
    (out / 'facts.json').write_text(json.dumps(facts, indent=1) + '\n')
    print('wrote repo.bundle (%d files on main, 1 commit) and facts.json for %s'
          % (len(git(['ls-files'], clean).split()), project_id))


if __name__ == '__main__':
    main()

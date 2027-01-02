#!/usr/bin/env python3
"""Open the model answer after you have written your own.

    python3 open_model.py REPORT BOX

The page of the task names both files, such as my-report.md and answer.locked.

It checks that every section of your report holds your own words, keeps a dated copy of the report with its SHA-256, and
only then unpacks the model answer. It does not judge what you wrote. The box is a lid, not a safe: anybody can take it
apart, and then the exercise is gone for good. Needs Python 3 and nothing else. It sends nothing anywhere.
"""
import base64
import datetime
import hashlib
import json
import os
import re
import sys
import zlib

MAGIC = 'NORTHSTAR MODEL BOX 1'


def stream(salt, n):
    out = bytearray()
    i = 0
    while len(out) < n:
        out += hashlib.sha256(salt + i.to_bytes(8, 'big')).digest()
        i += 1
    return bytes(out[:n])


def unlock(text):
    """The box as a dict: title, sections (heading -> least number of own words), template, files (name -> text)."""
    lines = text.replace('\r\n', '\n').split('\n')
    if lines[0].strip() != MAGIC:
        raise ValueError('this is not a model box')
    salt = bytes.fromhex(lines[1].strip())
    data = base64.b64decode(''.join(lines[2:]))
    plain = bytes(a ^ b for a, b in zip(data, stream(salt, len(data))))
    return json.loads(zlib.decompress(plain).decode('utf-8'))


def split_sections(text):
    """Heading -> the text below it, for every line that starts with '## '."""
    out, name, fence = {}, None, False
    for line in text.replace('\r\n', '\n').split('\n'):
        if line.lstrip().startswith('```'):
            fence = not fence
        m = None if fence else re.match(r'##\s+(.+?)\s*$', line)
        if m:
            name = m.group(1)
            out.setdefault(name, [])
        elif name is not None:
            out[name].append(line)
    return {k: '\n'.join(v) for k, v in out.items()}


def own_words(body, printed):
    """Words in a section that are not on a line of the empty form."""
    given = {x.strip() for x in printed.split('\n')}
    return sum(len(re.findall(r'\w+', x)) for x in body.split('\n') if x.strip() not in given)


def unfinished(report, box):
    mine, form = split_sections(report), split_sections(box['template'])
    out = []
    for name, least in box['sections'].items():
        if name not in mine:
            out.append('missing: ## ' + name)
            continue
        n = own_words(mine[name], form.get(name, ''))
        if n < least:
            out.append('too short: ## %s (%d words of your own, at least %d)' % (name, n, least))
    return out


def main(argv):
    if len(argv) != 3:
        print('Use: python3 open_model.py <your report> <box>')
        return 2
    report_path, box_path = argv[1:]
    try:
        with open(report_path, 'rb') as f:
            raw = f.read()
        report = raw.decode('utf-8-sig')
        with open(box_path, encoding='ascii') as f:
            box = unlock(f.read())
    except (OSError, ValueError, zlib.error) as e:
        print('Cannot read a file: %s' % e)
        return 2
    problems = unfinished(report, box)
    if problems:
        print('Not opened. Your report is not finished:')
        for x in problems:
            print('  ' + x)
        print('"I could not find out, because ..." is an answer too.')
        return 1
    here = os.path.dirname(os.path.abspath(report_path))
    stem = os.path.splitext(os.path.basename(box_path))[0]
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    kept = os.path.join(here, 'handed-in-%s-%s.md' % (stem, stamp))
    with open(kept, 'wb') as f:
        f.write(raw)
    out = os.path.join(here, 'model-' + stem)
    os.makedirs(out, exist_ok=True)
    for name, text in box['files'].items():
        with open(os.path.join(out, os.path.basename(name)), 'w', encoding='utf-8', newline='\n') as f:
            f.write(text)
    print('Kept your report: %s' % kept)
    print('SHA-256: %s' % hashlib.sha256(raw).hexdigest())
    print('Opened: %s' % out)
    for name in box['files']:
        print('  ' + os.path.basename(name))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))

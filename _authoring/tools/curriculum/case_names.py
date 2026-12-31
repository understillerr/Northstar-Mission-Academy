#!/usr/bin/env python3
"""List every place of the Northstar case names in the course source.

The names are the code words in the first column of the tables in _authoring/CASE.md.
Usage: python3 case_names.py            count per name and file
       python3 case_names.py NAME ...   every line with the name, for comparison by hand
Quizzes, tests, pictures and lab generators are included. The script finds places; it does not judge them.
Exit code 1: a name on the page occurs nowhere in the course, so one of the two is out of date.
"""
import re
import sys
from pathlib import Path

AUTHORING = Path(__file__).resolve().parents[2]
SOURCES = ('lessons', 'tools/lab')
TEXT = {'.md', '.json', '.svg', '.py', '.sh', '.xml', '.csv', '.txt', '.yml', '.yaml', '.ps1'}


def page_names():
    page = (AUTHORING / 'CASE.md').read_text(encoding='utf-8')
    return re.findall(r'^\| `([^`]+)` \|', page, re.M)


def course_files():
    for source in SOURCES:
        for path in sorted((AUTHORING / source).rglob('*')):
            if path.is_file() and path.suffix in TEXT:
                text = path.read_text(encoding='utf-8', errors='replace')
                yield path.relative_to(AUTHORING).as_posix(), text.splitlines()


def places(name, files):
    # A name counts only as a whole word, so ws09 is not found in ws091
    word = re.compile(r'(?<![\w-])' + re.escape(name) + r'(?![\w-])', re.I)
    for path, lines in files:
        for number, line in enumerate(lines, 1):
            if name.lower() in line.lower():
                for hit in word.finditer(line):
                    yield path, number, line, hit.start()


def main():
    names = sys.argv[1:]
    missing = 0
    files = list(course_files())
    for name in names or page_names():
        found = list(places(name, files))
        print('%s: %d in %d files' % (name, len(found), len({f[0] for f in found})))
        missing += not found
        if names:
            for path, number, line, start in found:
                print('  %s:%d: %s' % (path, number, line[max(0, start - 70):start + 110].strip()))
        else:
            for path in sorted({f[0] for f in found}):
                print('  %4d  %s' % (sum(f[0] == path for f in found), path))
    return 1 if missing else 0


if __name__ == '__main__':
    sys.exit(main())

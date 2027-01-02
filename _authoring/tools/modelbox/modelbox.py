"""Make and read model boxes (audit R-27): a model answer that learners open after their own report is saved.

    python3 modelbox.py make SPEC.json OUT.locked    SPEC: title, sections {heading: least own words}, template (file),
                                                     files [file, ...]; the file names are read beside SPEC.json
    python3 modelbox.py open BOX.locked FOLDER       for maintainers: unpack a box without a report
    python3 modelbox.py pack FOLDER OUT.locked       put a folder of sources (generator, notes, keys) into one box
    python3 modelbox.py unpack BOX.locked FOLDER     the reverse of pack

The course repository is public. A plain model answer there would be found by the site search, by GitHub's search and by a
learner who looks for something else. So no plain answer, and no generator that names one, is committed: only boxes are.
This hides an answer from the eye and from a search. It does not protect it, and the pages say so.
open_model.py beside this file is the learner's half. Every kit carries a copy, and a test keeps the copies equal.
"""
import base64
import hashlib
import json
import os
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from open_model import MAGIC, stream, unlock  # noqa: E402


def lock(box):
    plain = zlib.compress(json.dumps(box, ensure_ascii=False, sort_keys=True).encode('utf-8'), 9)
    salt = hashlib.sha256(plain).digest()[:16]     # from the content, so the same sources always give the same box
    data = bytes(a ^ b for a, b in zip(plain, stream(salt, len(plain))))
    b64 = base64.b64encode(data).decode('ascii')
    return '\n'.join([MAGIC, salt.hex()] + [b64[i:i + 100] for i in range(0, len(b64), 100)]) + '\n'


def read(path):
    with open(path, encoding='utf-8') as f:
        return f.read().replace('\r\n', '\n')


def write(path, text):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)


def make(spec_path):
    spec, here = json.loads(read(spec_path)), os.path.dirname(os.path.abspath(spec_path))
    return {'title': spec['title'], 'sections': spec['sections'], 'template': read(os.path.join(here, spec['template'])),
            'files': {os.path.basename(n): read(os.path.join(here, n)) for n in spec['files']}}


def pack(folder):
    files = {}
    for d, dirs, names in os.walk(folder):
        dirs[:] = sorted(x for x in dirs if x not in ('__pycache__', 'out'))
        for n in sorted(names):
            p = os.path.join(d, n)
            with open(p, 'rb') as f:
                files[os.path.relpath(p, folder).replace(os.sep, '/')] = base64.b64encode(f.read()).decode('ascii')
    return {'title': 'sources', 'sections': {}, 'template': '', 'files': files}


def main(a):
    if len(a) != 4 or a[1] not in ('make', 'open', 'pack', 'unpack'):
        print(__doc__)
        return 2
    if a[1] == 'make':
        write(a[3], lock(make(a[2])))
    elif a[1] == 'pack':
        write(a[3], lock(pack(a[2])))
    else:
        for name, text in unlock(read(a[2]))['files'].items():
            path = os.path.normpath(os.path.join(a[3], name))
            if os.path.relpath(path, a[3]).startswith('..'):
                raise ValueError('bad name in the box: ' + name)
            if a[1] == 'open':
                write(path, text)
            else:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, 'wb') as f:
                    f.write(base64.b64decode(text))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))

#!/usr/bin/env python3
"""A stand-in for wsl.exe, for range_check.py only. It runs nothing: it keeps one made-up distro in $NS_FAKE (a folder), stores
what the hand-in writes there and answers each step the hand-in is known to run. $NS_FAKE/fail names one step that fails."""
import hashlib
import os
import re
import sys

S = os.environ['NS_FAKE']
a = sys.argv[1:]
D = 'northstar-lab'


def path(n):
    return os.path.join(S, n)


def log(x):
    with open(path('calls.log'), 'a') as f:
        f.write(x + '\n')


def fails(step):
    try:
        with open(path('fail')) as f:
            return f.read().strip() == step
    except OSError:
        return False


def inside(p):
    return path('fs' + p.replace('/', '_'))


up = os.path.exists(path('distro'))
if a[:1] == ['-l']:
    names = ['Ubuntu'] + ([D] if up else [])
    print('\n'.join(names) if '-q' in a else '\n'.join(['  NAME  STATE  VERSION'] + ['  %s  Stopped  2' % n for n in names]))
elif a[:1] == ['--terminate']:
    pass
elif a[:1] == ['--unregister']:
    if fails('unregister'):
        sys.exit(1)
    log('unregister')
    os.remove(path('distro'))
elif a[:2] == ['-d', D] and up:
    cmd = a[a.index('-e') + 1:]
    line = ' '.join(cmd)
    if cmd[0] == 'dd':
        with open(inside(cmd[1][3:]), 'wb') as f:
            f.write(sys.stdin.buffer.read().rstrip() + b'\n')   # PowerShell on Linux adds a line end to redirected input
    elif cmd[0] == 'cat':
        with open(inside(cmd[1]), 'rb') as f:
            sys.stdout.buffer.write(f.read())
    elif cmd[0] == 'tar':
        sys.stdin.buffer.read()
    elif cmd[0] == 'python3':
        log('judge')
        with open(inside(cmd[2]), 'rb') as f:
            f.read()   # the bundle has to be in the distro
        if fails('judge'):
            sys.exit('fake judge failed')
        print('FAULT: GONE (fixture)\nDECOY: INTACT (fixture)\nANYTHING ELSE CHANGED: nothing\nMust find:\n'
              '  1. Fixture item one\n  2. Fixture item two\n  3. Fixture item three')
    elif cmd[0] == 'bash':
        with open(inside(cmd[1]), encoding='utf-8') as f:
            text = f.read()
        if 'range-snapshot failed' in text:
            log('snapshot')
            if fails('snapshot'):
                sys.exit(1)
            data = b'fixture state\n'   # plain text: PowerShell on Linux copies redirected output as text
            n = 'range-snapshot-fixture.tar.gz'
            with open(inside('/tmp/ns-handin/' + n), 'wb') as f:
                f.write(data)
            print('ARCHIVE %s %s' % (n, hashlib.sha256(data).hexdigest()))
        elif 'sha256sum -c' in text:
            h, p = re.search(r"echo '([0-9a-f]{64})  (\S+)'", text).groups()
            with open(inside(p), 'rb') as f:
                sys.exit(0 if hashlib.sha256(f.read()).hexdigest() == h and not fails('bundle') else 1)
        elif 'JUDGE FILES GONE' in text:
            print('JUDGE FILES GONE')
        elif 'TEARDOWN INSIDE' in text:
            log('down')
            print('TEARDOWN INSIDE: CLEAN')
        elif text.count('\n') > 3:
            sys.exit('fake wsl: unknown step ' + text[:80])
    else:
        sys.exit('fake wsl: unknown command ' + line)
else:
    sys.exit('fake wsl: no such distro or command ' + ' '.join(a))

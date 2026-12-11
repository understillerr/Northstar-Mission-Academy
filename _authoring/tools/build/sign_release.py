"""Sign a learner package made by build.py --release DEST (December 11, 2026, security pass).

    python sign_release.py DEST [--key PATH]

Writes into DEST/App/Verification:
  Check_Download.ps1      the learner's checker (copied from _authoring/signing)
  RELEASE-SHA256.txt      "sha256  path" for every file in DEST (paths with /), sorted, LF line ends
  RELEASE-SHA256.txt.sig  an SSH signature of that list (ssh-keygen -Y sign, namespace northstar-release)
then verifies the signature with _authoring/signing/allowed_signers before it reports success.
The key defaults to ~/.ssh/northstar_signing (its public half is _authoring/signing/northstar-signing.pub).
Uses the ssh-keygen that ships with Git for Windows, Windows 10/11 and Linux: nothing to download.
Exit codes: 0 signed and verified, 1 failed (DEST is left without a signature)."""
import hashlib
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SIGNING = os.path.normpath(os.path.join(HERE, '..', '..', 'signing'))
NAMESPACE = 'northstar-release'
IDENTITY = '289188309+understillerr@users.noreply.github.com'
VER = 'App/Verification'
LIST = VER + '/RELEASE-SHA256.txt'
SIG = LIST + '.sig'
CHECKER = VER + '/Check_Download.ps1'


def file_list(dest):
    """Every file under DEST except the list and its signature, as sorted /-paths."""
    out = []
    for d, _ds, fs in os.walk(dest):
        for f in fs:
            rel = os.path.relpath(os.path.join(d, f), dest).replace(os.sep, '/')
            if rel not in (LIST, SIG):
                out.append(rel)
    return sorted(out)


def make_list(dest):
    lines = []
    for rel in file_list(dest):
        with open(os.path.join(dest, rel), 'rb') as f:
            lines.append('%s  %s' % (hashlib.sha256(f.read()).hexdigest(), rel))
    return ('\n'.join(lines) + '\n').encode('utf-8')


def verify(dest, allowed=None):
    """ssh-keygen -Y verify on DEST's list; returns (ok, output)."""
    allowed = allowed or os.path.join(SIGNING, 'allowed_signers')
    with open(os.path.join(dest, LIST), 'rb') as f:
        r = subprocess.run(['ssh-keygen', '-Y', 'verify', '-f', allowed, '-I', IDENTITY, '-n', NAMESPACE,
                            '-s', os.path.join(dest, SIG)], stdin=f, capture_output=True)
    return r.returncode == 0, (r.stdout + r.stderr).decode('utf-8', 'replace').strip()


def sign(dest, key, allowed=None):
    if not os.path.isdir(os.path.join(dest, VER)):
        return 'not a release folder (no %s): %s' % (VER, dest)
    if not os.path.exists(key):
        return 'signing key not found: ' + key
    for rel in (LIST, SIG):
        if os.path.exists(os.path.join(dest, rel)):
            os.remove(os.path.join(dest, rel))
    shutil.copyfile(os.path.join(SIGNING, 'Check_Download.ps1'), os.path.join(dest, CHECKER))
    with open(os.path.join(dest, LIST), 'wb') as f:
        f.write(make_list(dest))
    r = subprocess.run(['ssh-keygen', '-Y', 'sign', '-q', '-f', key, '-n', NAMESPACE, os.path.join(dest, LIST)],
                       capture_output=True)
    if r.returncode != 0 or not os.path.exists(os.path.join(dest, SIG)):
        return 'ssh-keygen could not sign: ' + (r.stdout + r.stderr).decode('utf-8', 'replace').strip()
    ok, out = verify(dest, allowed)
    if not ok:
        os.remove(os.path.join(dest, SIG))
        return 'the new signature does not verify against allowed_signers: ' + out
    return None


def main():
    args = sys.argv[1:]
    key = os.path.join(os.path.expanduser('~'), '.ssh', 'northstar_signing')
    if '--key' in args:
        i = args.index('--key')
        key = args[i + 1]
        del args[i:i + 2]
    if len(args) != 1:
        print(__doc__)
        return 1
    err = sign(os.path.abspath(args[0]), key)
    if err:
        print('NOT SIGNED: ' + err)
        return 1
    n = len(make_list(args[0]).splitlines())
    print('Signed %s: %d files listed in %s, signature %s (verified).' % (args[0], n, LIST, SIG))
    return 0


if __name__ == '__main__':
    sys.exit(main())

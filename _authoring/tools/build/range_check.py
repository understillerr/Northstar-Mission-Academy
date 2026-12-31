"""Opens a finished release and tries what only a release contains (audit MF-255, December 31, 2026):

  python range_check.py <unpacked release folder>

  1. paths   every course path a file in range\\ names exists in the release (a renamed folder broke the hand-in in Releases
             5 to 12 and no check saw it)
  2. hand-in range-handin.ps1 is run for real by PowerShell, on a copy of the release's range folder, with a stand-in for
             wsl.exe (fixtures/fake_wsl.py) and a made-up answer pack. The release's own pack.nsk is never read.
             Blank report refused, filled report locked and marked, a break at each step resumed, a changed report refused,
             -Abandon at each point. The Windows ticket goes from start to end with a stand-in for VBoxManage
             (fixtures/fake_vbox.py): the VM comes back with the work done after its last snapshot (MF-208).
It shows that the scripts hold together. The core range (range-start's WSL part) is NOT run here: nothing here shows that it builds, or that Windows PowerShell 5.1 and
Windows' own wsl.exe accept it: the release step still needs one hand-in by a person or a script on Windows from the packed ZIP.
Not on Windows (the stand-in is not an .exe). Exit code 0 only when nothing is wrong.
"""
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import build  # noqa: E402

TOP = r'(?:\d\d_[A-Z]\w*|Capstones|Lessons|Reference_Library|App|My_Work)'
COURSE_PATH = re.compile(r'(?<![\w\\/.-])(%s(?:[\\/][\w.-]+)+)' % TOP)
RANGE_FILE = re.compile(r'(?<![\w\\/.-])(range-[a-z-]+\.(?:ps1|sh|py)|report-template\.md|README\.txt)\b')
TEXT = ('.ps1', '.sh', '.py', '.txt', '.md')


def path_problems(dest):
    """Course paths and range file names in range\\ (not in the three course pages under range\\course) that lead nowhere."""
    rng = os.path.join(dest, build.RANGE_DEST)
    out = []
    for n in sorted(os.listdir(rng)):
        if not n.endswith(TEXT):
            continue
        with open(os.path.join(rng, n), encoding='utf-8') as f:
            text = f.read()
        for m in sorted(set(COURSE_PATH.findall(text))):
            rel = m.replace('\\', '/').rstrip('.')
            if not os.path.exists(os.path.join(dest, *rel.split('/'))):
                out.append('range/%s names %s, which is not in the release' % (n, m))
        if n in ('README.txt', 'range-start.ps1', 'range-handin.ps1'):
            for m in sorted(set(RANGE_FILE.findall(text))):
                if not os.path.exists(os.path.join(rng, m)):
                    out.append('range/%s names %s, which is not in range' % (n, m))
    return out


def pwsh():
    return shutil.which('pwsh')


def stand_ins(top):
    """The folder with the stand-in programs, one for all cases. Made once, before the cases run side by side: a program
    file still open for writing in one thread cannot be started from another."""
    folder = os.path.join(top, 'bin')
    if not os.path.isdir(folder):
        os.makedirs(folder)
        for n, script in (('wsl.exe', 'fake_wsl.py'), ('VBoxManage', 'fake_vbox.py')):
            shutil.copyfile(os.path.join(HERE, 'fixtures', script), os.path.join(folder, n))
            os.chmod(os.path.join(folder, n), 0o755)
        os.symlink(shutil.which('tar'), os.path.join(folder, 'tar.exe'))
    return folder


class HandIn:
    """One open run on made-up data: a copy of the release's range folder, a state folder and the wsl.exe stand-in."""

    def __init__(self, dest, top):
        self.top = tempfile.mkdtemp(dir=top)
        course = os.path.join(self.top, 'release')
        self.range = os.path.join(course, build.RANGE_DEST)
        shutil.copytree(os.path.join(dest, build.RANGE_DEST), self.range, ignore=shutil.ignore_patterns('*.nsk'))
        for n in ('Capstones', '02_Capstones'):   # the page, wherever the release has it
            if os.path.isdir(os.path.join(dest, n)):
                shutil.copytree(os.path.join(dest, n), os.path.join(course, n))
        mark = build.PACK_MARKER.decode() + '\n'
        key = build.pack_key(os.path.join(self.range, 'range-handin.ps1'))
        build.write_pack(os.path.join(self.range, 'pack.nsk'),
                         {'s1/judge.py': (mark + 'pass\n').encode(), 'debriefs/s1-v0.txt': (mark + 'Fixture debrief\n').encode()}, key)
        self.state = os.path.join(self.top, 'state')
        self.fake = os.path.join(self.top, 'fake')
        self.bin = stand_ins(top)
        self.stamp = '20270101T000000Z'
        self.run_dir = os.path.join(self.state, 'runs', self.stamp)
        for d in (self.fake, os.path.join(self.top, 'temp'), os.path.join(self.run_dir, 'key', 's1-fixture')):
            os.makedirs(d)
        self.env = dict(os.environ, NS_FAKE=self.fake, TEMP=os.path.join(self.top, 'temp'),
                        PATH=self.bin + os.pathsep + os.environ['PATH'], POWERSHELL_TELEMETRY_OPTOUT='1', NO_COLOR='1')
        with open(os.path.join(self.run_dir, 'key', 's1-fixture', 'manifest.json'), 'w') as f:
            f.write(mark + '{"fault": {"variant": 0}}')
        with open(os.path.join(self.state, 'history.json'), 'w') as f:
            json.dump({'runs': [{'run': self.stamp, 'scenario': 's1', 'seed': 1}]}, f)
        before = subprocess.run([os.path.join(self.bin, 'wsl.exe'), '-l', '-v'], env=self.env, capture_output=True, text=True).stdout
        with open(os.path.join(self.run_dir, 'wsl-before.txt'), 'w') as f:
            f.write(before)
        open(os.path.join(self.fake, 'distro'), 'w').close()
        self.open_file = os.path.join(self.state, 'open-run.json')
        with open(self.open_file, 'w') as f:
            json.dump({'run': self.run_dir, 'handed_utc': '2027-01-01T00:00:00Z', 'keepalive_pid': 0}, f)
        with open(os.path.join(dest, 'Capstones', '07_Unscripted_Range.md'), encoding='utf-8') as f:
            blank = build.hand_in_template(f.read())
        self.out = self.err = ''
        self.blank = self.write('blank.md', blank)
        self.filled = self.write('filled.md', blank.replace('Two sentences a manager can read.', 'The fixture was unplugged.'))

    def write(self, name, text):
        path = os.path.join(self.top, name)
        with open(path, 'w', encoding='utf-8') as f:
            f.write(text)
        return path

    def args(self, *a):
        return [pwsh(), '-NoProfile', '-File', os.path.join(self.range, 'range-handin.ps1'), '-StateDir', self.state] + list(a)

    def run(self, *a):
        r = subprocess.run(self.args(*a), env=self.env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=90)
        self.out, self.err = r.stdout, r.stderr
        return r.returncode

    def kill_during_marks(self):
        """Answers the first item and then ends the program, as a closed window does."""
        p = subprocess.Popen(self.args('-Report', self.filled), env=self.env, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, text=True, start_new_session=True)
        prog = os.path.join(self.run_dir, 'handin-progress.json')
        try:
            p.stdin.write('0.5\n')
            p.stdin.flush()
            for _ in range(300):
                try:
                    with open(prog, encoding='utf-8') as f:
                        if len(json.load(f)['marks']) == 1:
                            return True
                except (OSError, ValueError, KeyError):
                    pass
                time.sleep(0.1)
            return False
        finally:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            p.stdin.close()

    def fail(self, step):
        path = os.path.join(self.fake, 'fail')
        if step:
            with open(path, 'w') as f:
                f.write(step)
        elif os.path.exists(path):
            os.remove(path)

    def calls(self):
        try:
            with open(os.path.join(self.fake, 'calls.log')) as f:
                return f.read().split()
        except OSError:
            return []

    def handin(self):
        try:
            with open(os.path.join(self.run_dir, 'handin.txt'), encoding='utf-8-sig') as f:
                return f.read()
        except OSError:
            return ''

    def is_open(self):
        return os.path.exists(self.open_file)

    def distro(self):
        return os.path.exists(os.path.join(self.fake, 'distro'))


class WindowsTicket(HandIn):
    """The optional Windows ticket from range-start to the end, with a stand-in for VBoxManage and a VM that holds work done
    after its last snapshot (audit MF-208: that work has to survive)."""
    BEFORE = {'name': 'MY-DC', 'state': 'poweroff', 'disk': 'domain+my own work', 'current': 'later',
              'snaps': [['domain-ready', 'domain'], ['later', 'domain+more']]}

    def __init__(self, dest, top):
        HandIn.__init__(self, dest, top)
        shutil.rmtree(self.state)
        os.remove(os.path.join(self.fake, 'distro'))
        mark = build.PACK_MARKER.decode() + '\n'
        judge = ("print('  FAULT GONE\\n  DECOY (x): INTACT\\n  ANYTHING ELSE CHANGED: nothing\\n  - Fixture item one')\n")
        members = {'seeds.json': '{"s1": [1], "s5": [1]}', 's5/inject.ps1': '# FIXTURE INJECT', 's5/judge.py': judge}
        members.update({'s%d/inject.py' % n: 'pass' for n in range(1, 5)})
        build.write_pack(os.path.join(self.range, 'pack.nsk'), {k: (mark + v).encode() for k, v in members.items()},
                         build.pack_key(os.path.join(self.range, 'range-start.ps1')))
        self.vbox = os.path.join(self.bin, 'VBoxManage')
        self.vm(self.BEFORE)
        self.pw = self.write('dc.pw', 'fixture')

    def vm(self, new=None):
        path = os.path.join(self.fake, 'vm.json')
        if new:
            with open(path, 'w') as f:
                json.dump(new, f)
        with open(path) as f:
            return json.load(f)

    def call(self, script, *a):   # the waits for a booting Windows are skipped
        line = "function global:Start-Sleep {}; & '%s' -StateDir '%s' -VBoxManage '%s' -Python python3 %s; exit $LASTEXITCODE" % (
            os.path.join(self.range, script), self.state, self.vbox, ' '.join(a))
        r = subprocess.run([pwsh(), '-NoProfile', '-Command', line], env=self.env, stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=90)
        self.out, self.err = r.stdout, r.stderr
        runs = os.path.join(self.state, 'runs')
        if os.path.isdir(runs) and os.listdir(runs):
            self.run_dir = os.path.join(runs, sorted(os.listdir(runs))[-1])
        return r.returncode

    def start(self):
        return self.call('range-start.ps1', '-Windows', '-PwFile', "'%s'" % self.pw, '-VmName MY-DC -Snapshot domain-ready',
                         '-TestOnlyScenarios s5 -NoTerminal')

    def give_in(self, *a):
        return self.call('range-handin.ps1', *a)


def handin_problems(dest):
    """Every hand-in case; a list of what went wrong."""
    out = []
    top = tempfile.mkdtemp(prefix='northstar-handin-', dir=os.path.expanduser('~'))

    def want(ok, what, h):
        if not ok:
            out.append('%s; on the screen: %s; handin.txt: %s' % (what, ' / '.join(h.out.split('\n')[-5:]).strip()[-400:], h.handin()[-300:]))
        return ok

    def finished(h, name, marks='item 1: 1; item 2: 1; item 3: 1'):
        t = h.handin()
        want(t.startswith('LOCKED AT HAND-IN ') and marks in t and t.count('SELF-MARK: ') == 1 and t.count('SCENARIO ') == 1
             and 'TEARDOWN: TEARDOWN INSIDE: CLEAN' in t and 'IDENTICAL' in t and not h.is_open() and not h.distro(), name + ': not finished cleanly', h)
        with open(h.filled, 'rb') as f:
            want(hashlib.sha256(f.read()).hexdigest() in t, name + ': the lock does not name the report', h)

    def case_blank():
        # a blank and a missing report
        h = HandIn(dest, top)
        want(h.run('-Report', h.blank) == 1 and 'adds nothing to the blank template' in h.out + h.err and not h.handin() and h.is_open(),
             'blank report not refused', h)
        want(h.run('-Report', h.filled + 'x') == 1 and 'no report at' in h.out + h.err and not h.handin(), 'missing report not refused', h)

    def case_filled():
        # filled: locked, judged, marked, taken down
        h = HandIn(dest, top)
        want(h.run('-Report', h.filled, '-Marks', '1') == 0, 'filled report: exit code not 0', h)
        want(-1 < h.out.find('Report locked at hand-in') < h.out.find('FAULT: GONE') < h.out.find('MUST-FIND') < h.out.find('Fixture debrief')
             < h.out.find('SCORE: 3 of 3') < h.out.find('SCENARIO: S1'), 'filled report: not shown in order', h)
        finished(h, 'filled report')

    def case_snapshot():
        # a stop before the lock (snapshot), then again
        h = HandIn(dest, top)
        h.fail('snapshot')
        want(h.run('-Report', h.filled, '-Marks', '1') == 1 and 'STOP: ' in h.out and not h.handin() and h.is_open(), 'failed snapshot: no plain stop', h)
        h.fail('')
        h.run('-Report', h.filled, '-Marks', '1')
        finished(h, 'after a failed snapshot')

    def case_judge():
        # the judge fails, then again: same lock, one snapshot, judged again
        h = HandIn(dest, top)
        h.fail('judge')
        want(h.run('-Report', h.filled, '-Marks', '1') == 1 and 'Your report is locked' in h.out and h.handin().startswith('LOCKED') and h.is_open(),
             'failed judge: no plain stop', h)
        lock = h.handin().split('\n')[0]
        h.fail('')
        with open(h.filled, 'rb') as f:
            kept = f.read()
        with open(h.filled, 'a') as f:
            f.write('\nadded after the lock\n')
        h.run('-Report', h.filled, '-Marks', '1')
        with open(h.filled, 'wb') as f:
            f.write(kept)
        finished(h, 'after a failed judge')
        want(h.handin().split('\n')[0] == lock and h.calls().count('snapshot') == 1, 'after a failed judge: the lock was not kept', h)

    def case_window():
        # the window closed during the marks, then again: the first mark is kept, the judge does not run twice
        h = HandIn(dest, top)
        want(h.kill_during_marks(), 'the first mark was not saved', h)
        h.run('-Marks', '1')
        finished(h, 'after a closed window', 'item 1: 0.5; item 2: 1; item 3: 1')
        want(h.calls().count('judge') == 1, 'after a closed window: judged twice', h)

    def case_teardown():
        # the teardown fails, then again: nothing is judged or marked again
        h = HandIn(dest, top)
        h.fail('unregister')
        want(h.run('-Report', h.filled, '-Marks', '1') == 1 and 'could not be removed' in h.out and h.is_open(), 'failed teardown: run not kept open', h)
        h.fail('')
        h.run()
        want('already recorded' in h.out and not h.is_open() and not h.distro() and h.handin().count('SELF-MARK: ') == 1
             and h.calls().count('judge') == 1, 'after a failed teardown: not finished', h)

    def case_keep():
        # -KeepRange, then without it
        h = HandIn(dest, top)
        want(h.run('-Report', h.filled, '-Marks', '1', '-KeepRange') == 0 and h.is_open() and h.distro(), '-KeepRange did not keep the range', h)
        h.run()
        finished(h, 'after -KeepRange')

    def case_changed():
        # the locked copy or the bundle changed after the lock
        for n in ('report-as-handed-in.txt', 'range-snapshot-fixture.tar.gz'):
            h = HandIn(dest, top)
            h.fail('judge')
            h.run('-Report', h.filled, '-Marks', '1')
            h.fail('')
            with open(os.path.join(h.run_dir, n), 'ab') as f:
                f.write(b'x')
            want(h.run('-Marks', '1') == 1 and 'changed after the lock' in h.out and 'SCORE' not in h.out, 'changed %s was accepted' % n, h)
        # -Abandon on that locked run frees it, shows nothing, keeps the lock
        want(h.run('-Abandon') == 0 and 'FAULT' not in h.out and not h.is_open() and not h.distro()
             and h.handin().startswith('LOCKED') and 'LOCKED, NOT FINISHED' in h.handin(), '-Abandon did not free a locked run', h)

    def case_abandon():
        # -Abandon on a fresh run; a hand-in afterward has no open run; a stuck -Abandon can be repeated and never handed in
        h = HandIn(dest, top)
        h.fail('unregister')
        want(h.run('-Abandon') == 1 and h.is_open(), 'stuck -Abandon: run not kept open', h)
        want(h.run('-Report', h.filled, '-Marks', '1') == 1 and 'given up' in h.out and 'FAULT' not in h.out, 'an abandoned run was handed in', h)
        h.fail('')
        want(h.run('-Abandon') == 0 and not h.is_open() and not h.distro() and h.handin().startswith('ABANDONED')
             and h.handin().count('ABANDONED') == 1 and 'FAULT' not in h.out, '-Abandon did not finish', h)
        want(h.run('-Report', h.filled) == 1 and 'no open run' in h.out, 'hand-in without an open run', h)

    def case_mistakes():
        # the shipped blank report filled in itself; damaged state files; an abandoned locked run handed in again
        h = HandIn(dest, top)
        shutil.copyfile(h.filled, os.path.join(h.range, 'report-template.md'))
        h.run('-Report', os.path.join(h.range, 'report-template.md'), '-Marks', '1')
        finished(h, 'the shipped blank report filled in')
        h = HandIn(dest, top)   # and the page's own block filled in, with the same text handed in
        page = os.path.join(os.path.dirname(h.range), 'Capstones', '07_Unscripted_Range.md')
        blank = open(os.path.join(h.range, 'report-template.md')).read().strip()
        text = open(page).read().replace('\r\n', '\n')
        want(blank in text, 'the page does not hold the blank report', h)
        with open(page, 'w') as f:
            f.write(text.replace(blank, open(h.filled).read().strip()))
        h.run('-Report', h.filled, '-Marks', '1')
        finished(h, 'the page itself filled in')
        h = HandIn(dest, top)
        h.fail('judge')
        h.run('-Report', h.filled, '-Marks', '1')
        with open(os.path.join(h.run_dir, 'handin-progress.json'), 'w') as f:
            f.write('{"jud')
        h.fail('unregister')
        want(h.run('-Abandon') == 1 and h.is_open(), 'damaged progress file: -Abandon', h)
        h.fail('')
        want(h.run('-Report', h.filled, '-Marks', '1') == 1 and 'closed with -Abandon' in h.out and 'SCORE' not in h.out, 'a locked run given up was handed in', h)
        want(h.run('-Abandon') == 0 and not h.is_open(), 'a locked run given up: not freed', h)
        h = HandIn(dest, top)
        os.remove(os.path.join(h.fake, 'distro'))
        want(h.run('-Report', h.filled, '-Marks', '1') == 1 and not h.handin(), 'no distro, but something was locked', h)
        with open(h.open_file, 'w'):
            pass
        want(h.run('-Abandon') == 1 and 'by hand' in h.out, 'damaged open-run.json: no way out told', h)
        # the locked bundle does not arrive in the distro: the judge must not run
        h = HandIn(dest, top)
        h.fail('bundle')
        want(h.run('-Report', h.filled, '-Marks', '1') == 1 and 'could not put the state bundle in' in h.out and 'judge' not in h.calls(), 'judged without the bundle', h)

    def case_windows():
        # start, hand in: the VM ends with the work done after its last snapshot, and the same snapshots
        h = WindowsTicket(dest, top)
        want(h.start() == 0 and 'Fixture ticket' in h.out and h.vm()['disk'] == 'domain+baseline+fault', 'Windows ticket: did not start', h)
        want(h.give_in('-Report', "'%s'" % h.filled, '-Marks 1') == 0 and 'SCORE: 1 of 1' in h.out and not h.is_open(), 'Windows ticket: hand-in failed', h)
        want(h.vm() == h.BEFORE, 'Windows ticket: the VM is not as it was: %s' % h.vm(), h)

    def case_windows_abandon():
        # -Abandon: the way back fails once, then works; the work is there. A second -Abandon after the return restores nothing
        h = WindowsTicket(dest, top)
        h.start()
        h.fail('restore')
        want(h.give_in('-Abandon') == 1 and 'could not be put back' in h.out and h.is_open(), 'Windows ticket: a failed return freed the run', h)
        # VirtualBox gives no snapshot list at any one call: whatever is said, the only copy of the learner's work is never deleted
        h.fail('list')
        want(h.give_in('-Abandon') == 1 and 'could not list the snapshots' in h.out and h.is_open() and len(h.vm()['snaps']) == 3,
             'Windows ticket: a failed snapshot list was read as no snapshot', h)
        h.fail('delete')
        want(h.give_in('-Abandon') == 2 and 'could NOT be deleted' in h.out and h.vm()['disk'] == h.BEFORE['disk'], 'Windows ticket: a failed clean-up not told', h)

    def case_windows_again():
        # stopped after the way back, before the clean-up; the learner works on; the second call must not restore again
        h = WindowsTicket(dest, top)
        h.start()
        own = dict(h.BEFORE, disk='worked on since', snaps=h.vm()['snaps'])
        with open(h.open_file) as f:
            o = json.load(f)
        with open(h.open_file, 'w') as f:
            json.dump(dict(o, returned=True), f)
        h.vm(own)
        want(h.give_in('-Abandon') == 0 and h.vm()['disk'] == 'worked on since' and not h.is_open(), 'Windows ticket: a second return undid newer work', h)
        # stopped after its own snapshot, before the clean one was restored: the learner works on, nothing may be restored
        h = WindowsTicket(dest, top)
        with open(os.path.join(h.fake, 'fail'), 'w') as f:
            f.write('kill')
        h.start()
        want(h.is_open() and h.vm()['disk'] == h.BEFORE['disk'], 'Windows ticket: the stop before the restore', h)
        h.fail('')
        h.vm(dict(h.vm(), disk='worked on since', state='running'))
        want(h.give_in('-Abandon') == 0 and h.vm()['disk'] == 'worked on since' and h.vm()['state'] == 'running' and len(h.vm()['snaps']) == 2 and not h.is_open(),
             'Windows ticket: work done after an early stop was lost', h)
        # DC01's hour ran out: started again at hand-in. And its return snapshot deleted by hand: never called unchanged
        h = WindowsTicket(dest, top)
        h.start()
        h.vm(dict(h.vm(), state='poweroff'))
        want(h.give_in('-Report', "'%s'" % h.filled, '-Marks 1') == 0 and 'starting it again' in h.out and h.vm() == h.BEFORE, 'Windows ticket: DC01 off at hand-in', h)
        h = WindowsTicket(dest, top)
        h.start()
        h.vm(dict(h.vm(), snaps=h.vm()['snaps'][:2]))
        want(h.give_in('-Abandon') == 1 and 'is gone' in h.out and 'was deleted, so' in h.out and 'never changed' not in h.out and h.is_open(), 'Windows ticket: a lost return snapshot not told', h)

    def case_windows_stops():
        # no snapshot: nothing restored. A stop after the restore: put back at once. A VM that is on or saved: refused, untouched
        h = WindowsTicket(dest, top)
        h.fail('take')
        want(h.start() == 1 and 'could not take the snapshot' in h.out and h.vm() == h.BEFORE and not h.is_open(), 'Windows ticket: no snapshot, but it went on', h)
        h.fail('baseline')
        want(h.start() == 1 and 'STOP: ' in h.out and h.vm() == h.BEFORE and not h.is_open(), 'Windows ticket: a failed start did not put the VM back', h)
        h.fail('')
        for st in ('running', 'saved'):
            h.vm(dict(h.BEFORE, state=st))
            want(h.start() == 1 and 'not switched off' in h.out and h.vm() == dict(h.BEFORE, state=st) and not h.is_open(), 'Windows ticket: VM %s not refused' % st, h)

    try:
        case_blank()
        case_filled()
        if not out:   # else nothing below can work. The rest side by side: each case has its own run, state folder and distro.
            rest = [case_snapshot, case_judge, case_window, case_teardown, case_keep, case_changed, case_abandon,
                    case_windows, case_windows_abandon, case_windows_again, case_windows_stops, case_mistakes]
            with concurrent.futures.ThreadPoolExecutor(4) as pool:
                for f in [pool.submit(c) for c in rest]:
                    f.result()
    finally:
        shutil.rmtree(top, ignore_errors=True)
    return out


def main():
    if len(sys.argv) != 2 or not os.path.isdir(os.path.join(sys.argv[1], build.RANGE_DEST)):
        print('usage: python range_check.py <unpacked release folder with range in it>')
        return 2
    bad = path_problems(sys.argv[1])
    print('\n'.join(bad) if bad else 'paths: every course path named in range exists')
    if pwsh() and os.name != 'nt':
        h = handin_problems(sys.argv[1])
        print('\n'.join(h) if h else 'hand-in: every case passed')
        bad += h
    else:
        print('hand-in: NOT RUN (needs pwsh, and not Windows)')
        bad.append('not run')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())

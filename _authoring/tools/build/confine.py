"""Runs a Mission script for test_content.py and stops it when it leaves its folder:

  python -I -B confine.py FOLDER[:PREFIX...] PROGRAMS SCRIPT [arguments]

Ends the process with exit code 97 and a line on standard error when the script writes, renames or deletes outside
FOLDER (/dev/null is allowed, and so is a path that starts with a PREFIX), connects, binds or looks up a name beyond this computer, or starts a program that is not
in PROGRAMS (comma-separated names; this Python is always allowed). It is a guard against slips, not a jail: it watches
this one Python process through its audit events (files, folders, sqlite3, sockets, started programs). It does not see
what a started program does (only its name is checked), nor writes by C libraries without an audit event (dbm, ctypes).
"""
import os
import re
import runpy
import sys
import urllib.parse

WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
# event -> (index of a path, index of its dir_fd or None) for each path it changes
PATHS = {'os.mkdir': [(0, 2)], 'os.rmdir': [(0, 1)], 'os.remove': [(0, 1)], 'os.rename': [(0, 2), (1, 3)],
         'os.link': [(1, 3)], 'os.symlink': [(1, 2)], 'os.chmod': [(0, 2)], 'os.chown': [(0, 3)], 'os.utime': [(0, 3)],
         'os.truncate': [(0, None)], 'shutil.rmtree': [(0, None)], 'shutil.move': [(0, None), (1, None)]}


def guard(folder, programs, script):
    top, *also = folder.split(':')
    top = os.path.realpath(top)
    busy = []

    def stop(what):
        f = sys._getframe()
        while f and f.f_code.co_filename != script:   # the script's own line that led here, in a traceback's form
            f = f.f_back
        where = 'File "%s", line %d\n' % (script, f.f_lineno) if f else ''
        os.write(2, ('\n%sCONFINED: %s\n' % (where, what)).encode('utf-8', 'replace'))
        os._exit(97)

    def inside(path, dir_fd, what):
        if isinstance(path, int):   # an open file, which was checked when it was opened
            return
        path = os.fsdecode(path)
        if isinstance(dir_fd, int) and dir_fd >= 0 and not os.path.isabs(path):
            path = os.path.join(os.readlink('/proc/self/fd/%d' % dir_fd), path)
        real = os.path.join(os.path.realpath(os.path.dirname(os.path.abspath(path))), os.path.basename(path))
        if what == 'open':
            real = os.path.realpath(path)
        if real not in (top, '/dev/null') and not real.startswith((top + os.sep, *also)):
            stop('%s outside its folder: %s' % (what, real))

    def local(address, what):
        host = address[0] if isinstance(address, tuple) else None   # None: a Unix socket, a file
        if host is not None and os.fsdecode(host) not in ('localhost', '::1', '') and not os.fsdecode(host).startswith('127.'):
            stop('%s beyond this computer: %s' % (what, address))

    def hook(event, args):
        if busy:
            return
        busy.append(1)
        try:
            if event == 'open':
                path, mode, flags = args
                if (isinstance(mode, str) and set(mode) & set('wax+')) or (isinstance(flags, int) and flags & WRITE_FLAGS):
                    inside(path, None, 'open')
            elif event in PATHS:
                for at, fd in PATHS[event]:
                    inside(args[at], args[fd] if fd is not None and fd < len(args) else None, event)
            elif event == 'sqlite3.connect':
                path, _, options = os.fsdecode(args[0]).partition('?')
                uri = path.startswith('file:')
                path = urllib.parse.unquote(path[5:]) if uri else os.fsdecode(args[0])
                path = '/' + path.lstrip('/') if path.startswith('//') else path   # file:///etc/x
                if path not in ('', ':memory:') and not (uri and re.search(r'\bmode=(?:ro|memory)\b', options)):
                    inside(path, None, 'open')
            elif event in ('socket.connect', 'socket.bind', 'socket.sendto', 'socket.sendmsg'):
                local(args[1], event)
            elif event == 'socket.getaddrinfo':
                local((args[0] or '',), event)
            elif event == 'socket.gethostbyname':
                local((args[0],), event)
            elif event == 'os.system':
                stop('os.system: %s' % args[0])
            elif event in ('subprocess.Popen', 'os.exec', 'os.posix_spawn'):
                name = os.fsdecode(args[0])
                if os.path.realpath(name) != os.path.realpath(sys.executable) and os.path.basename(name) not in programs:
                    stop('%s: %s is not on the list of programs it may start' % (event, name))
        finally:
            busy.pop()
    return hook


if __name__ == '__main__':
    folder, allowed, script = sys.argv[1:4]
    sys.argv = sys.argv[3:]
    sys.addaudithook(guard(folder, set(allowed.split(',')), script))
    runpy.run_path(script, run_name='__main__')

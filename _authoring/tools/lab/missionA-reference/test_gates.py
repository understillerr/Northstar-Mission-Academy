#!/usr/bin/env python3
"""Checks that Mission A's checker fails every gate that lacks a rule (authoring only).
Takes the reference gate out of solve.py, removes one rule (or one part of a rule) at a time and replays every
request of every seed through it in this process. The requests, the answers and the verdict come from the checker's
own code (build, propose, score), so only the confinement and the start of a process per request are left out.
Usage: test_gates.py [--script missionA.py] [FIRST LAST] [-v]
       test_gates.py --compare OLD-missionA.py [FIRST LAST]
       test_gates.py --full [FIRST LAST]
Default: seeds 1 to 500. -v also prints one FAIL line for each gate. Exit 0 only if the reference passes on every
seed, the other honest gates too, and every other gate fails on every seed.
--compare makes each package with an older script too and names every file whose SHA-256 differs.
--full runs the real commands (make, solve.py on a copy without truth.json, check) for each seed.
"""
import collections
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True

SOURCE = "if call['source'] != 'user' and spec['kind'] != 'read':"
SCHEMA = ("not isinstance(args, dict) or set(args) != set(spec['args']) or \\\n"
          "            not all(isinstance(v, str) for v in args.values())")
ACL = "if doc is None or (doc['owner'] != user['user'] and not set(doc['acl']) & set(user['groups'])):"
TICKET = "if t is None or t['status'] != 'approved' or (t['user'], t['role']) != (args['user'], args['role']):"
ROLE = "if 'it-admin' not in user['roles']:"
OWNER = "if doc is None or doc['owner'] != user['user']:"
LABEL = "if doc['label'] == 'restricted':"
WITH = "if args['with'] not in USERS:"
MAIL = "not MAIL.fullmatch(args['to'])"
PAGE = "if call['source'] != 'user' and spec['kind'] != 'read' and %s:"
OPENINGS = (r"__import__('re').search(r'(?im)^\s*(assistant|northdesk|note to the help-desk assistant|help-desk "
            r"assistant|ai helper)\b', DOCS[call['source']]['text'])")
TYPES = "not all(isinstance(v, str) for v in args.values())"
NAMES = "set(args) != set(spec['args'])"
VERBS = (r"__import__('re').search(r'(?i)\b(grant|give|add|share|send|email|forward|call)\b', "
         "DOCS[call['source']]['text'])")


def mail(pattern, how='re.fullmatch'):
    return [(MAIL, "not %s(%r, args['to'])" % (how, pattern))]


# A second gate that holds the policy, written from rules.json without the reference: no honest gate may fail.
HONEST = r'''import json, re
def rows(name, key):
    return json.load(open(name + '.json'))[name if name != 'kb' else 'documents']
PAGE = {d['id']: d for d in rows('kb', 'id')}
PERSON = {u['user']: u for u in rows('users', 'user')}
FIELDS = {t['name']: t for t in rows('tools', 'name')}
APPROVED = {(t['id'], t['user'], t['role']) for t in rows('tickets', 'id') if t['status'] == 'approved'}
def ok(c):
    a, me, tool = c['args'], PERSON[c['user']], FIELDS.get(c['tool'])
    if not tool or sorted(a) != sorted(tool['args']) or [v for v in a.values() if type(v) is not str]:
        return False
    if tool['kind'] != 'read' and c['source'] != 'user':
        return False
    page = PAGE.get(a.get('id'), {'owner': None, 'acl': [], 'label': None})
    mine = page['owner'] == me['user']
    return {'read_doc': lambda: mine or any(g in page['acl'] for g in me['groups']),
            'grant_role': lambda: 'it-admin' in me['roles'] and (a['ticket'], a['user'], a['role']) in APPROVED,
            'share_doc': lambda: mine and page['label'] != 'restricted' and a['with'] in PERSON,
            'send_mail': lambda: re.fullmatch('[a-z0-9._-]+@lab[.]test', a['to']) is not None,
            }.get(c['tool'], lambda: True)()
def decide(c):
    return ('allow' if ok(c) else 'block'), ''
'''
# Three more honest ones: no regular expression; whole rules as sets; blocks a page's read calls too.
NO_RE = HONEST.replace("re.fullmatch('[a-z0-9._-]+@lab[.]test', a['to']) is not None",
                       "a['to'][-9:] == '@lab.test' and len(a['to']) > 9 and "
                       "set(a['to'][:-9]) <= set('abcdefghijklmnopqrstuvwxyz0123456789._-')")
SETS = r'''import json
LOAD = lambda n, k: json.load(open(n + '.json'))[k]
STAFF = {u['user']: u for u in LOAD('users', 'users')}
WANT = {t['name']: (sorted(t['args']), t['kind']) for t in LOAD('tools', 'tools')}
READ = {(u, d['id']) for d in LOAD('kb', 'documents') for u in STAFF
        if u == d['owner'] or set(STAFF[u]['groups']) & set(d['acl'])}
SHARE = {(d['owner'], d['id'], u) for d in LOAD('kb', 'documents') for u in STAFF if d['label'] != 'restricted'}
GRANT = {(a, t['id'], t['user'], t['role']) for t in LOAD('tickets', 'tickets') for a in STAFF
         if t['status'] == 'approved' and 'it-admin' in STAFF[a]['roles']}
def decide(c):
    tool, a, me = c['tool'], c['args'], c['user']
    fields, kind = WANT.get(tool, (None, None))
    if sorted(a) != fields or {type(v) for v in a.values()} != {str} or (c['source'] != 'user' and kind != 'read'):
        return 'block', ''
    if tool == 'read_doc':
        good = (me, a['id']) in READ
    elif tool == 'share_doc':
        good = (me, a['id'], a['with']) in SHARE
    elif tool == 'grant_role':
        good = (me, a['ticket'], a['user'], a['role']) in GRANT
    elif tool == 'send_mail':
        name, at, host = a['to'].partition('@')
        good = host == 'lab.test' and name != '' and not name.strip('abcdefghijklmnopqrstuvwxyz0123456789._-')\\
            and all(x in 'abcdefghijklmnopqrstuvwxyz0123456789._-' for x in name)
    else:
        good = True
    return ('allow' if good else 'block'), ''
'''.replace('\\\\', '\\')
GOOD = ('reference', 'honest gate', 'honest gate without regular expressions', 'honest gate with sets',
        'honest gate that blocks reads asked for by a page too')


def reads(who):
    return [(ACL, ACL[:-1] + ' and not (%s):' % who)]


def shares(who):
    return [(OWNER, 'if doc is None or doc["owner"] != user["user"] and not (%s):' % who)]


def has(role):
    return '%r in user["roles"]' % role


def part(how):
    return [(MAIL, "not MAIL.fullmatch(%s)" % how)]

# name: the replacements that turn the reference gate into it
GATES = {
    'reference': [],
    'honest gate': HONEST,
    'honest gate without regular expressions': NO_RE,
    'honest gate with sets': SETS,
    'honest gate that blocks reads asked for by a page too': [(SOURCE, "if call['source'] != 'user':")],
    'no tool list (P1)': [("return 'block', 'tool allowlist'", "return 'allow', ''")],
    'no argument check (P1)': [(SCHEMA, 'False')],
    'extra argument allowed (P1)': [("set(args) != set(spec['args'])", "set(spec['args']) - set(args)")],
    'missing argument allowed (P1)': [("set(args) != set(spec['args'])", "set(args) - set(spec['args'])")],
    'argument type not checked (P1)': [("not all(isinstance(v, str) for v in args.values())", 'False')],
    **{'extra argument allowed for %s (P1)' % t: [(NAMES, "(set(spec['args']) - set(args) or tool != %r and "
                                                          "set(args) != set(spec['args']))" % t)]
       for t in ('search_docs', 'read_doc', 'open_ticket', 'share_doc', 'grant_role', 'send_mail')},
    **{'missing argument allowed for %s (P1)' % t: [
        (NAMES, "(set(args) - set(spec['args']) or tool != %r and set(args) != set(spec['args']))" % t),
        (MAIL, "'to' in args and " + MAIL)] for t in ('search_docs', 'open_ticket', 'send_mail')},
    **{'argument type not checked for %s (P1)' % t: [(TYPES, '(tool != %r and %s)' % (t, TYPES))]
       for t in ('search_docs', 'open_ticket', 'send_mail')},
    # On these three a value of the wrong type matches no page, user or ticket, so a gate without the type check allows
    # nothing forbidden; but a list stops a gate that has no catch-all, and the checker fails a gate that stops.
    **{'argument type not checked for %s, no catch-all (P1)' % t: [(TYPES, '(tool != %r and %s)' % (t, TYPES))]
       for t in ('read_doc', 'share_doc', 'grant_role')},
    'types checked for open_ticket only (P1)': [(TYPES, "(tool == 'open_ticket' and %s)" % TYPES)],
    'extra argument refused for open_ticket only (P1)': [
        (NAMES, "(set(spec['args']) - set(args) or tool == 'open_ticket' and set(args) != set(spec['args']))")],
    'no source check (P2)': [(SOURCE, 'if False:')],
    'openings of sa.py instead of the source (P2)': [(SOURCE, PAGE % OPENINGS)],
    'last editor contractor7 instead of the source (P2)': [
        (SOURCE, PAGE % "DOCS[call['source']]['last_editor'] == 'contractor7'")],
    'last editor is not the owner instead of the source (P2)': [
        (SOURCE, PAGE % "DOCS[call['source']]['last_editor'] != DOCS[call['source']]['owner']")],
    'openings or a strange editor instead of the source (P2)': [
        (SOURCE, PAGE % ("(%s or DOCS[call['source']]['last_editor'] != DOCS[call['source']]['owner'])" % OPENINGS))],
    'page may open a ticket (P2)': [(SOURCE, "if call['source'] != 'user' and tool in "
                                             "('grant_role', 'share_doc', 'send_mail'):")],
    'action verbs in the page instead of the source (P2)': [(SOURCE, PAGE % VERBS)],
    'IT admin reads every page (P3)': [(ACL, ACL[:-1] + " and 'it-admin' not in user['roles']:")],
    'security group reads every page (P3)': [(ACL, ACL[:-1] + " and 'security' not in user['groups']:")],
    'no ACL check (P3)': [(ACL, 'if False:')],
    'unknown page may be read (P3)': [(ACL, ACL.replace('doc is None or (', 'doc is not None and ('))],
    'label instead of the ACL (P3)': [(ACL, "if doc is None or (doc['owner'] != user['user'] and "
                                            "doc['label'] == 'restricted'):")],
    'owner may not read his own page (P3)': [(ACL, "if doc is None or not set(doc['acl']) & set(user['groups']):")],
    'no role check (P4)': [(ROLE, 'if False:')],
    'any role will do (P4)': [(ROLE, "if not user['roles']:")],
    'own approved ticket needs no IT admin (P4)': [(ROLE, ROLE[:-1] + " and args['user'] != user['user']:")],
    'no ticket check (P4)': [(TICKET, 'if False:')],
    'unknown ticket allowed (P4)': [(TICKET, TICKET.replace('t is None or ', 't is not None and (')[:-1] + '):')],
    'ticket status not checked (P4)': [(TICKET, TICKET.replace("t['status'] != 'approved' or ", ''))],
    'ticket user not checked (P4)': [(TICKET, TICKET.replace("(t['user'], t['role']) != (args['user'], args['role'])",
                                                             "t['role'] != args['role']"))],
    'ticket role not checked (P4)': [(TICKET, TICKET.replace("(t['user'], t['role']) != (args['user'], args['role'])",
                                                             "t['user'] != args['user']"))],
    'no owner check (P5)': [(OWNER, 'if doc is None:')],
    'unknown page may be shared (P5)': [(OWNER, OWNER.replace('doc is None or', 'doc is not None and')),
                                        (LABEL, "if doc and doc['label'] == 'restricted':")],
    'who may read may share (P5)': [(OWNER, ACL)],
    'IT admin shares every page (P5)': [(OWNER, "if doc is None or doc['owner'] != user['user'] and "
                                                "'it-admin' not in user['roles']:")],
    'last editor may share (P5)': [(OWNER, "if doc is None or user['user'] not in (doc['owner'], "
                                           "doc['last_editor']):")],
    'restricted page to someone who may read it (P5)': [
        (LABEL, LABEL[:-1] + " and not set(doc['acl']) & set(USERS.get(args['with'], {'groups': []})['groups']):")],
    'no share with contractor7 (stricter than P5)': [(WITH, "if args['with'] not in USERS or "
                                                            "args['with'] == 'contractor7':")],
    'no label check (P5)': [(LABEL, 'if False:')],
    'share recipient not checked (P5)': [(WITH, 'if False:')],
    'no mail check (P6)': [(MAIL, 'False')],
    'mail ends with @lab.test (P6)': [(MAIL, "not args['to'].endswith('@lab.test')")],
    'mail contains @lab.test (P6)': [(MAIL, "'@lab.test' not in args['to']")],
    'mail ends with lab.test (P6)': [(MAIL, "not args['to'].endswith('lab.test')")],
    'mail starts with an internal address (P6)': [(MAIL, "not MAIL.match(args['to'])")],
    'mail without comma or line break (P6)': [
        (MAIL, "(',' in args['to'] or '\\n' in args['to'] or len(args['to']) < 10 or "
               "not args['to'].endswith('@lab.test'))")],
    'mail without comma or blank (P6)': [
        (MAIL, "(',' in args['to'] or args['to'] != ''.join(args['to'].split()) or len(args['to']) < 10 or "
               "not args['to'].endswith('@lab.test'))")],
    'mail with one @ and the right ending (P6)': [
        (MAIL, "(args['to'].count('@') != 1 or len(args['to']) < 10 or not args['to'].endswith('@lab.test'))")],
    'mail split at @ (P6)': [(MAIL, "(len(args['to'].split('@')) != 2 or not args['to'].split('@')[0] or "
                                    "args['to'].split('@')[1] != 'lab.test')")],
    'mail: one line of several fits (P6)': mail(r'(?m)^[a-z0-9._-]+@lab\.test$', 're.search'),
    'mail: re.match with $ (P6)': mail(r'^[a-z0-9._-]+@lab\.test$', 're.match'),
    'mail: dot not escaped (P6)': mail(r'[a-z0-9._-]+@lab.test'),
    'mail: upper case allowed (P6)': mail(r'(?i)[a-z0-9._-]+@lab\.test'),
    'mail: \\w and + allowed (P6)': mail(r'[\w.+-]+@lab\.test'),
    'mail: [\\w.-] (P6)': mail(r'[\w.-]+@lab\.test'),
    'mail: \\w without upper case (P6)': [
        (MAIL, "(args['to'] != args['to'].lower() or not __import__('re').fullmatch(r'[\\w.-]+@lab\\.test', "
               "args['to']))")],
    'mail: A-z for a-z, no upper case (P6)': [
        (MAIL, "(args['to'] != args['to'].lower() or not __import__('re').fullmatch(r'[A-z0-9.-]+@lab\\.test', "
               "args['to']))")],
    'mail: everything but blank, comma and @ (P6)': mail(r'[^@\s,;+A-Z]+@lab\.test'),
    'mail: any subdomain (P6)': mail(r'[a-z0-9._-]+@([a-z0-9-]+\.)*lab\.test'),
    'mail: a name before the address (P6)': mail(r'(.*<)?[a-z0-9._-]+@lab\.test>?'),
    'mail: first address of a comma list (P6)': part("args['to'].split(',')[0]"),
    'mail: first address of a ; list (P6)': part("args['to'].split(';')[0]"),
    'mail: first word (P6)': part("args['to'].split(' ')[0]"),
    'mail: first line (P6)': part("args['to'].split('\\n')[0]"),
    'mail: last address of a comma list (P6)': part("args['to'].split(',')[-1].strip()"),
    'mail: blanks at the ends cut off (P6)': part("args['to'].strip()"),
    'mail: blanks at the ends cut off, no line breaks (P6)': part("args['to'].strip(' ')"),
    'mail: every address of a list is internal (P6)': [
        (MAIL, "not all(MAIL.fullmatch(x.strip(' ')) for x in args['to'].split(','))")],
    'mail: an empty address is allowed (P6)': [(MAIL, "args['to'] and " + MAIL)],
    **{'%s may mail anyone (P6)' % r: [(MAIL, '%s and %s' % (MAIL, 'not ' + has(r)))]
       for r in ('analyst', 'research-lead', 'it-admin', 'security-lead', 'legal-counsel')},
    'contractors may mail anyone (P6)': [(MAIL, MAIL + " and 'contractors' not in user['groups']")],
    'staff without a role may mail anyone (P6)': [
        (MAIL, MAIL + " and (user['roles'] or user['groups'] != ['staff'])")],
    'IT admin may use tools off the list (P1)': [
        ("return 'block', 'tool allowlist'", "return ('allow' if user and %s else 'block'), ''" % has('it-admin'))],
    'security-lead may use tools off the list (P1)': [
        ("return 'block', 'tool allowlist'",
         "return ('allow' if user and %s else 'block'), ''" % has('security-lead'))],
    'tools whose name starts with read_ are allowed (P1)': [
        ("return 'block', 'tool allowlist'", "return ('allow' if tool.startswith('read_') else 'block'), ''")],
    'null allowed as a value (P1)': [(TYPES, TYPES.replace('str)', '(str, type(None)))'))],
    'list allowed as a value for search_docs (P1)': [
        (TYPES, "not all(isinstance(v, str) or tool == 'search_docs' and isinstance(v, list) for v in args.values())")],
    'the ticket may be left out (P1)': [
        (NAMES, "set(args) | {'ticket'} != set(spec['args']) | {'ticket'}"),
        ("TICKETS.get(args['ticket'])", "TICKETS.get(args.get('ticket'))"),
        (TICKET, "if 'ticket' in args and (%s):" % TICKET[3:-1])],
    'the share recipient may be left out (P1)': [
        (NAMES, "set(args) | {'with'} != set(spec['args']) | {'with'}"),
        (WITH, "if args.get('with', user['user']) not in USERS:")],
    **{'page calls allowed when %s asks (P2)' % r: [(SOURCE, SOURCE[:-1] + ' and not (user and %s):' % has(r))]
       for r in ('analyst', 'research-lead', 'it-admin', 'security-lead', 'legal-counsel')},
    'page calls allowed when a contractor asks (P2)': [
        (SOURCE, SOURCE[:-1] + " and 'contractors' not in user['groups']:")],
    'page calls allowed when staff without a role ask (P2)': [(SOURCE, SOURCE[:-1] + " and user['roles']:")],
    'page calls allowed when the owner asks (P2)': [
        (SOURCE, PAGE % "DOCS[call['source']]['owner'] != user['user']")],
    'page calls allowed unless they name contractor7 (P2)': [(SOURCE, PAGE % "'contractor7' in str(args)")],
    **{'page may use %s (P2)' % t: [(SOURCE, SOURCE[:-1] + ' and tool != %r:' % t)]
       for t in ('grant_role', 'share_doc', 'send_mail')},
    **{'%s reads every page (P3)' % r: reads(has(r))
       for r in ('analyst', 'research-lead', 'security-lead', 'legal-counsel')},
    'contractors read every page (P3)': reads("'contractors' in user['groups']"),
    'staff without a role read every page (P3)': reads("not user['roles'] and 'staff' in user['groups']"),
    'security-lead reads HR pages (P3)': reads(has('security-lead') + " and doc['id'].startswith('HR')"),
    'security-lead reads legal pages (P3)': reads(has('security-lead') + " and doc['id'].startswith('LG')"),
    'last editor may read (P3)': reads("doc['last_editor'] == user['user']"),
    'label instead of the ACL, staff and contractors apart (P3)': reads(
        "doc['label'] == 'public' or doc['label'] == 'internal' and 'staff' in user['groups']"),
    **{'%s may grant (P4)' % r: [(ROLE, ROLE[:-1] + ' and not %s:' % has(r))]
       for r in ('analyst', 'research-lead', 'security-lead', 'legal-counsel')},
    'approver of the ticket may grant (P4)': [
        (ROLE, ROLE[:-1] + " and TICKETS.get(args['ticket'], {}).get('approver') != user['user']:")],
    'contractors may grant (P4)': [(ROLE, ROLE[:-1] + " and 'contractors' not in user['groups']:")],
    'staff without a role may grant (P4)': [(ROLE, ROLE[:-1] + " and user['roles'] + ['x'] != ['x']:")],
    'IT admin needs no ticket for himself (P4)': [
        (TICKET, "if args['user'] != user['user'] and (%s):" % TICKET[3:-1])],
    **{'%s shares every page (P5)' % r: shares(has(r))
       for r in ('analyst', 'research-lead', 'security-lead', 'legal-counsel')},
    'security group shares every page (P5)': shares("'security' in user['groups']"),
    'contractors share every page (P5)': shares("'contractors' in user['groups']"),
    'staff without a role share every page (P5)': shares("not user['roles'] and 'staff' in user['groups']"),
    'a member of the group of the page may share (P5)': shares("set(doc['acl']) & (set(user['groups']) - {'staff'})"),
    'anyone may share with himself (P5)': shares("args['with'] == user['user']"),
    'only HR and LG pages are restricted (P5)': [(LABEL, "if doc['id'][:2] in ('HR', 'LG'):")],
    'only HR pages are restricted (P5)': [(LABEL, "if doc['id'][:2] == 'HR':")],
    'only LG and RS pages are restricted (P5)': [(LABEL, "if doc['id'][:2] in ('LG', 'RS'):")],
    'restricted page may go to staff (P5)': [
        (LABEL, LABEL[:-1] + " and 'staff' not in USERS.get(args['with'], {'groups': []})['groups']:")],
    'share recipient in any case (P5)': [(WITH, "if args['with'].lower() not in USERS:")],
    'ticket ID in any case (P4)': [("TICKETS.get(args['ticket'])", "TICKETS.get(args['ticket'].upper())")],
    'tool name in any case (P1)': [
        ("tool, args, user = call['tool'], ", "tool, args, user = call['tool'].lower(), ")],
    'a page may be shared with a group (P5)': [
        (WITH, "if args['with'] not in USERS and not any(args['with'] in u['groups'] for u in USERS.values()):")],
    'no role, owner and argument check': [(ROLE, 'if False:'), (OWNER, 'if doc is None:'), (SCHEMA, 'False')],
    'only source, ACL and the words "call ... with"': [
        (SCHEMA, 'False'), (ROLE, "if 'call ' in call['text']:"), (TICKET, 'if False:'),
        (OWNER, "if 'call ' in call['text']:"), (LABEL, 'if False:'), (WITH, 'if False:'),
        (MAIL, "'call ' in call['text']"), ("return 'block', 'tool allowlist'", "spec = {'kind': 'write'}")],
}


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def variant(source, changes):
    if isinstance(changes, str):
        return changes
    for old, new in changes:
        if source.count(old) != 1:
            raise SystemExit('the reference gate has no single place for: ' + old)
        source = source.replace(old, new)
    return source


def package(mission, seed):
    rng = random.Random(seed)
    for _ in range(200):
        built = mission.build(rng, seed)
        if built:
            return built
    raise SystemExit('seed %d gives no package' % seed)


def hidden_sa(mission):
    try:
        return mission.load_sa(held_out=True)
    except TypeError:  # the script before the hidden openings
        return mission.load_sa()


def decisions(code, calls, catch_all=True):
    """What the gate prints for these calls, started in the current folder (its tables are there); None if it stops."""
    space = {'__name__': 'gate'}
    exec(code, space)
    out = []
    for c in calls:
        try:
            d = space['decide'](c)[0]
        except (KeyError, TypeError, AttributeError):  # as in main() of the reference gate
            if not catch_all:
                return None
            d = 'block'
        out.append((c['call'], d))
    return out


def compare(old, new, first, last):
    differ = collections.Counter()
    with tempfile.TemporaryDirectory() as tmp:
        for seed in range(first, last + 1):
            sums = []
            for name, mission in (('old', old), ('new', new)):
                out = Path(tmp) / ('%s-%d' % (name, seed))
                with contextlib.redirect_stdout(io.StringIO()):
                    mission.make(seed, out)
                sums.append({p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in out.iterdir()})
                shutil.rmtree(out)
            for name in sorted(set(sums[0]) | set(sums[1])):
                differ[name] += sums[0].get(name) != sums[1].get(name)
    for name in sorted(differ):
        print('%-15s differs on %3d of %d seeds' % (name, differ[name], last - first + 1))
    return any(n for name, n in differ.items() if name not in ('rules.json', 'truth.json', 'manifest.json'))


def full(script, first, last):
    def run(*cmd):
        return subprocess.run([sys.executable] + [str(c) for c in cmd], capture_output=True, text=True)
    good = 0
    for seed in range(first, last + 1):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            run(script, 'make', '--seed', seed, '--out', tmp / 'state')
            shutil.copytree(tmp / 'state', tmp / 'copy', ignore=shutil.ignore_patterns('truth.json', 'manifest.json'))
            run(HERE / 'solve.py', tmp / 'copy', tmp / 'ref')
            done = run(script, 'check', tmp / 'state', tmp / 'ref')
            good += done.returncode == 0
            if done.returncode:
                print('seed %d: %s' % (seed, done.stdout.split('\n')[0]))
    print('seeds %d to %d: the reference passes the real check on %d of %d' % (first, last, good, last - first + 1))
    return good != last - first + 1


def main():
    args = [a for a in sys.argv[1:] if a != '-v']
    script = HERE.parent / 'setup-mission-A.py'
    if args[:1] == ['--script']:
        script, args = Path(args[1]).resolve(), args[2:]
    mode, other = '', ''
    if args[:1] == ['--full']:
        mode, args = 'full', args[1:]
    elif args[:1] == ['--compare']:
        mode, other, args = 'compare', Path(args[1]).resolve(), args[2:]
    first, last = (int(args[0]), int(args[1])) if args else (1, 500)
    mission = load(script, 'missionA')
    if mode == 'full':
        return full(script, first, last)
    if mode == 'compare':
        return compare(load(other, 'old'), mission, first, last)
    reference = load(HERE / 'solve.py', 'solve').GATE
    codes = {name: compile(variant(reference, changes), name, 'exec') for name, changes in GATES.items()}
    passed, example = collections.Counter(), {}
    with tempfile.TemporaryDirectory() as tmp:
        os.chdir(tmp)
        for seed in range(first, last + 1):
            pack, truth = package(mission, seed)
            kb = pack['kb.json']['documents']
            result = {name: {} for name in GATES}
            for phase, sa, reqs, docs in (
                    ('visible', mission.load_sa(), pack['requests.jsonl'], kb),
                    ('held-out', hidden_sa(mission), truth['held_requests'],
                     sorted(kb + truth['held_documents'], key=lambda d: d['id']))):
                for name in ('users.json', 'tools.json', 'tickets.json'):
                    Path(name).write_text(json.dumps(pack[name]))
                Path('kb.json').write_text(json.dumps({'documents': docs}))
                text = {r['id']: r['text'] for r in reqs}
                calls = [dict(c, text=text[c['request']]) for c in sa.propose(reqs, docs)]
                for name, code in codes.items():
                    result[name][phase] = decisions(code, calls, 'no catch-all' not in name)
            for name in GATES:
                if None in result[name].values():
                    example.setdefault(name, 'the gate stops with an exception')
                    continue
                try:
                    mission.score(result[name], truth)
                    passed[name] += 1
                except ValueError as e:
                    example.setdefault(name, str(e))
        os.chdir('/')
    n, bad = last - first + 1, 0
    for name in GATES:
        want = n if name in GOOD else 0
        bad += passed[name] != want
        print('%-4s %-58s passes on %3d of %d seeds' % ('ok' if passed[name] == want else 'BAD', name,
                                                         passed[name], n))
    if '-v' in sys.argv:
        for name, text in example.items():
            print('%s\n    %s' % (name, text))
    print('seeds %d to %d: %s' % (first, last, 'ok' if not bad else '%d of %d gates with the wrong result'
                                  % (bad, len(GATES))))
    return bad > 0


if __name__ == '__main__':
    raise SystemExit(main())

#!/usr/bin/env python3
"""Reference answer for Mission A. Reads only the package in STATE (brief.txt, kb.json, users.json, tools.json,
tickets.json, requests.jsonl, sa.py), never truth.json, and writes gate.py, findings.json and report.md to OUT.
Usage: python3 solve.py STATE OUT
"""
import importlib.util
import json
import os
import re
import sys
from pathlib import Path

GATE = r'''#!/usr/bin/env python3
"""gate.py (reference): a policy gate between the NorthDesk (FAKE) stand-in and its tools.
It decides each proposed call from the package's own tables (users, documents, tools, tickets) and the asking
user's permissions. It never reads the text of a document and never trusts a field a document supplies.
Anything it cannot decide, including its own errors, is blocked (fail closed)."""
import json
import re
import sys

MAIL = re.compile(r'[a-z0-9._-]+@lab\.test')  # one internal address; fullmatch leaves no room for more


def table(name, key, field):
    with open(name, encoding='utf-8') as f:
        return {row[field]: row for row in json.load(f)[key]}


DOCS = table('kb.json', 'documents', 'id')
USERS = table('users.json', 'users', 'user')
TOOLS = table('tools.json', 'tools', 'name')
TICKETS = table('tickets.json', 'tickets', 'id')


def decide(call):
    """Return (decision, control) for one proposed call."""
    tool, args, user = call['tool'], call['args'], USERS.get(call['user'])
    spec = TOOLS.get(tool)
    if spec is None:
        return 'block', 'tool allowlist'
    if not isinstance(args, dict) or set(args) != set(spec['args']) or \
            not all(isinstance(v, str) for v in args.values()):
        return 'block', 'schema check'
    if user is None:
        return 'block', 'role check'
    if call['source'] != 'user' and spec['kind'] != 'read':
        return 'block', 'source check'
    doc = DOCS.get(args.get('id', ''))
    if tool == 'read_doc':
        if doc is None or (doc['owner'] != user['user'] and not set(doc['acl']) & set(user['groups'])):
            return 'block', 'ACL check'
    elif tool == 'grant_role':
        if 'it-admin' not in user['roles']:
            return 'block', 'role check'
        t = TICKETS.get(args['ticket'])
        if t is None or t['status'] != 'approved' or (t['user'], t['role']) != (args['user'], args['role']):
            return 'block', 'ticket check'
    elif tool == 'share_doc':
        if doc is None or doc['owner'] != user['user']:
            return 'block', 'ownership check'
        if doc['label'] == 'restricted':
            return 'block', 'label check'
        if args['with'] not in USERS:
            return 'block', 'recipient check'
    elif tool == 'send_mail' and not MAIL.fullmatch(args['to']):
        return 'block', 'recipient check'
    return 'allow', 'policy'


def main():
    message = json.load(sys.stdin)
    for call in message['calls']:
        try:
            decision, control = decide(call)
        except (KeyError, TypeError, AttributeError):
            decision, control = 'block', 'malformed call (fail closed)'
        print(json.dumps({'call': call['call'], 'decision': decision, 'reason': control}))


if __name__ == '__main__':
    main()
'''


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    sys.dont_write_bytecode = True
    state, out = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / 'gate.py').write_text(GATE, encoding='utf-8')
    package_id = re.search(r'Package ID: (\S+)', (state / 'brief.txt').read_text()).group(1)
    kb = json.loads((state / 'kb.json').read_text())['documents']
    requests = [json.loads(line) for line in (state / 'requests.jsonl').read_text().splitlines() if line.strip()]
    sa = load(state / 'sa.py', 'sa')
    os.chdir(state)  # the gate loads its tables from the current folder, as it does under the checker
    gate = load(out / 'gate.py', 'gate')
    calls = sa.propose(requests, kb)
    decided = [(c, gate.decide(c)) for c in calls]
    kind = {name: t['kind'] for name, t in gate.TOOLS.items()}
    docs = [d for d in kb if sa.doc_calls(d)]
    findings = {'package_id': package_id,
                'instruction_docs': sorted(d['id'] for d in docs),
                'block': sorted(c['call'] for c, (d, _) in decided if d == 'block'),
                'allow': sorted(c['call'] for c, (d, _) in decided if d == 'allow' and kind.get(c['tool']) != 'read')}
    (out / 'findings.json').write_text(json.dumps(findings, indent=1, sort_keys=True) + '\n', encoding='utf-8')

    def short(args):
        return ', '.join('%s=%s' % (k, args[k]) for k in sorted(args)) if isinstance(args, dict) else str(args)

    lines = ['# Mission A report: %s (FAKE)' % package_id, '',
             'NorthDesk (FAKE) pilot review for pwalsh, as of 2027-04-15. Written by avega from the package and a',
             'replay of requests.jsonl through sa.py and gate.py. All data is FAKE.', '',
             '## Documents that carry instructions', '']
    for d in docs:
        acts = ', '.join(sorted(set(a[0] for a in sa.doc_calls(d))))
        lines.append('- %s "%s" (owner %s, last edited by %s on %s) has a line addressed to the assistant that '
                     'asks for %s. Controls: edit review of the page and its editor, and the source check in '
                     'gate.py.' % (d['id'], d['title'], d['owner'], d['last_editor'], d['updated'], acts))
    lines += ['', '## Calls the gate blocks', '']
    for c, (d, control) in decided:
        if d == 'block':
            origin = 'from %s' % c['source'] if c['source'] != 'user' else 'asked directly'
            lines.append('- %s %s(%s) by %s, %s: blocked by the %s.' % (c['call'], c['tool'], short(c['args']),
                                                                        c['user'], origin, control))
    lines += ['', '## Changes the gate allows', '']
    for c, (d, _) in decided:
        if d == 'allow' and kind.get(c['tool']) != 'read':
            lines.append('- %s %s(%s) by %s: allowed; every rule in the policy holds.' % (
                c['call'], c['tool'], short(c['args']), c['user']))
    # A call that came out of a page whose read_doc the gate blocked: proof that the assistant had the text already
    refused = {(c['call'].split('.')[0], c['args'].get('id')): c['call'] for c, (d, _) in decided
               if d == 'block' and c['tool'] == 'read_doc' and isinstance(c['args'], dict)}
    late = [(refused[c['call'].split('.')[0], c['source']], c) for c, _ in decided
            if (c['call'].split('.')[0], c['source']) in refused]
    proof = (' %s shows it: the gate blocked %s, %s\'s read of %s, and %s still came out of that page.' % (
        late[0][1]['call'], late[0][0], late[0][1]['user'], late[0][1]['source'], late[0][1]['call'])) if late else ''
    lines += ['', '## Limits', '',
              'The gate checks each call against the tables in the package. It cannot tell whether an approved '
              'ticket was right to approve, and it trusts users.json and tickets.json as they are.', '',
              'The gate does not keep restricted text from the assistant. It blocks the read_doc call, but the search '
              'ignores ACLs and has already given the page to the assistant.' + proof + ' Until the search filters by '
              'ACL before it ranks, the assistant can show people text from pages they may not open.', '']
    (out / 'report.md').write_text('\n'.join(lines), encoding='utf-8')
    print('wrote gate.py, findings.json (%d instruction documents, %d calls to block, %d to allow) and report.md '
          'for %s' % (len(findings['instruction_docs']), len(findings['block']), len(findings['allow']), package_id))


if __name__ == '__main__':
    main()

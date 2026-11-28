#!/usr/bin/env python3
"""Mission 0 generator and checker (stdlib only).

  python3 mission0.py make  --seed 4821 --out state
  python3 mission0.py check state answers.txt

`make` writes state/queue.txt (your queue and the details for tasks 5 to 11),
state/answers-template.txt (the lines the checker reads) and state/.truth.json
(the answer key; don't read it until you finish). Seed 0 is the queue printed on
the Mission page. Any other seed from 1 to 999999 gives a fresh queue: other
people, times, ticket numbers and details, with the same kinds of problem.
`check` grades the parts with one right decision: each ticket's category,
severity and escalation level, the order of work, the task 9 decisions and the
failing layer in task 11. The written parts are yours to compare with the
Mission's Check your work. All people, devices and tickets are made up.
"""
import argparse, hashlib, json, os, re, sys

SEED_MAX = 999999


class Picker:
    """Every choice comes from SHA-256 of the seed and a counter, so the same seed
    gives the same files on every Python 3 version."""
    def __init__(self, seed):
        self.seed, self.n = seed, 0

    def below(self, k):
        self.n += 1
        h = hashlib.sha256(('mission0:%d:%d' % (self.seed, self.n)).encode()).digest()
        return int.from_bytes(h[:8], 'big') % k

    def one(self, items):
        return items[self.below(len(items))]

    def some(self, items, k):
        pool, out = list(items), []
        for _ in range(k):
            out.append(pool.pop(self.below(len(pool))))
        return out


# People: user name, then he/she/they forms (subject, object, possessive).
PEOPLE = [('wgarcia', 'she', 'her', 'her'), ('hsato', 'he', 'him', 'his'), ('pmorris', 'he', 'him', 'his'),
          ('ekowalski', 'she', 'her', 'her'), ('amensah', 'he', 'him', 'his'), ('lduarte', 'she', 'her', 'her'),
          ('kobi', 'they', 'them', 'their'), ('rnair', 'she', 'her', 'her'), ('tbrandt', 'he', 'him', 'his'),
          ('yokafor', 'she', 'her', 'her'), ('mfischer', 'he', 'him', 'his'), ('sgill', 'they', 'them', 'their')]

# Each kind of ticket: what the person wrote, and the decisions Lessons 0.1 and 0.6 give it.
# cat = accepted categories, sev = accepted severities (first is the usual one), lvl = accepted levels.
PHISH = [('Got a text from "Northstar IT" saying my account expires today, link to renew', 'text message'),
         ('Opened the "overdue invoice" attachment from an email, nothing happened', 'email attachment'),
         ('Poster in the lift said scan for a parking permit, the page asked for my Northstar password', 'QR code')]
CALLER = [('Says he is the IT director, locked out, wants the reset code read out over the phone', 'a password reset'),
          ('Says she is a contractor with a new phone, wants the MFA removed from her account now', 'an MFA reset'),
          ('Says he is the head of Finance, phone dead, wants a new password sent to his personal email', 'a password reset')]
TEAMAPP = [('Payroll', 5, 'Payroll application shows "database connection failed", payroll runs today',
            ['Software', 'Network'], ['S1'], ['Level 2']),
           ('Sales', 9, 'Timesheet site shows "Error 503" for everyone, timesheets are due at 12:00',
            ['Software', 'Network'], ['S1'], ['Level 2']),
           (None, 0, 'Excel crashes when I open the budget file, the web version opens it fine',
            ['Software'], ['S3'], ['Level 1'])]
SCREEN = [('Reception', 'Main lobby screen showing "no signal"', 'lobby screen', 'reception desk', 'reception'),
          ('Facilities', 'Canteen menu screen showing "no signal"', 'canteen screen', 'serving counter', 'the canteen staff'),
          ('Office manager', 'Boardroom wall screen showing "no signal"', 'boardroom screen', 'boardroom table', 'the office manager')]
# Wi-Fi: who reported it, how many, what they wrote, the workaround, the network name, the place in a sentence
WIFI = [('Lab 2', 8, 'Lab 2 Wi-Fi down since 07:30, the wired bench PCs still work', 'the wired bench PCs', 'Lab2-Staff',
         'Lab 2'),
        ('Floor 3 meeting rooms', 6, 'No Wi-Fi in the floor 3 meeting rooms, the wired desks on floor 3 still work',
         'the wired desks on floor 3', 'NS-Floor3', 'the floor 3 meeting rooms'),
        ('Training room', 12, 'Training room Wi-Fi gone since 07:30, the wired PCs along the back wall still work',
         'the wired PCs along the back wall', 'NS-Training', 'the training room')]
REQUESTS = [('Need Visio installed for a project starting next month', 'installing Visio'),
            ('Please install a PDF editor, no rush', 'installing the PDF editor'),
            ('Could I get a second monitor for my desk', 'setting up the second monitor')]
STARTUP = ['UpdaterSvc', 'SyncHelper', 'DriverBoostPro']
FOLDERS = ['Payroll-Archive', 'Audit-2027', 'Finance-Reports', 'Contracts-Old']
# End dates: the audit's last day, and the date to record (the next day: an end date takes effect at the start of it)
ENDS = [('June 30, 2027', '2027-07-01'), ('March 31, 2027', '2027-04-01'), ('December 31, 2027', '2028-01-01'),
        ('February 28, 2027', '2027-03-01'), ('September 30, 2027', '2027-10-01')]
LAYER_WORDS = {'link': ['link', '1'], 'address': ['address', '2'], 'reach': ['reach', 'reach by address', '3'],
               'name': ['name', 'reach by name', 'dns', '4'], 'service': ['service', 'port', '5'],
               'application': ['application', 'app', '6']}


def scenario(seed):
    """The queue and details for a seed. Seed 0 is the Mission page's queue, fixed by hand."""
    p = Picker(seed)
    if seed == 0:
        people = [PEOPLE[i] for i in (0, 1, 2, 3)]
        v = dict(phish=0, caller=0, app=0, screen=0, wifi=0, req=0, startup=0, folder=0, end=0,
                 layer='address', lock='unknown', by_manager=True, deadline='10:00', changed='on Friday',
                 device='phone', fixed=('08:20', '08:25'), times=[40, 44, 47, 50, 53, 55, 58, 59],
                 order=['acct', 'screen', 'phish', 'wifi', 'req', 'laptop', 'caller', 'app'],
                 own='NS-LT-0388', other='NS-LT-0412', octets=(77, 21), started=('08:40', '08:45'))
    else:
        people = p.some(PEOPLE, 4)
        v = dict(phish=p.below(3), caller=p.below(3), app=p.below(3), screen=p.below(3), wifi=p.below(3),
                 req=p.below(3), startup=p.below(3), folder=p.below(4), end=p.below(5),
                 layer=p.one(['link', 'address', 'name']), lock=p.one(['unknown', 'own']),
                 by_manager=p.below(2) == 0, deadline=p.one(['09:30', '10:00', '10:30', '11:00']),
                 changed=p.one(['on Friday', 'yesterday', 'on Thursday']), device=p.one(['phone', 'tablet']),
                 fixed=p.one([('08:15', '08:20'), ('08:20', '08:25'), ('08:25', '08:35')]),
                 times=sorted(p.some(range(30, 60), 8)),
                 order=p.some(['acct', 'screen', 'phish', 'wifi', 'req', 'laptop', 'caller', 'app'], 8),
                 own='NS-LT-%04d' % (100 + p.below(900)), other='%04d' % (1000 + p.below(900)),
                 octets=(1 + p.below(254), 1 + p.below(254)), started=('08:40', '08:45'))
    return v, people


def build(seed):
    v, (acct, phisher, req, laptop) = scenario(seed)
    ph, ca, ap = PHISH[v['phish']], CALLER[v['caller']], TEAMAPP[v['app']]
    sc, wf, rq = SCREEN[v['screen']], WIFI[v['wifi']], REQUESTS[v['req']]
    rows = {
        'acct':   (acct[0], 'Outlook keeps asking for my password, I typed it 3 times',
                   ['Account and access'], ['S3', 'S2'], ['Level 1']),
        'screen': (sc[0], sc[1], ['Hardware'], ['S3'], ['Level 1']),
        'phish':  (phisher[0], ph[0], ['Security'], ['S1'], ['Security']),
        'wifi':   ('%s (%d people)' % (wf[0], wf[1]), wf[2], ['Network'], ['S3'], ['Level 2', 'Level 1']),
        'req':    (req[0], rq[0], ['Request'], ['S4'], ['Level 1']),
        'laptop': (laptop[0], 'Laptop won\'t turn on at all, presentation to a client at %s' % v['deadline'],
                   ['Hardware'], ['S2'], ['Level 1']),
        'caller': ('Caller', ca[0], ['Security'], ['S1'], ['Security']),
        'app':    ('%s (%d people)' % (ap[0], ap[1]) if ap[0] else 'dpatel', ap[2], ap[3], ap[4], ap[5]),
    }
    num = {k: i + 1 for i, k in enumerate(v['order'])}
    queue = []
    for i, k in enumerate(v['order']):
        frm, text, cat, sev, lvl = rows[k]
        queue.append({'n': i + 1, 'arrived': '07:%02d' % v['times'][i], 'from': frm, 'text': text,
                      'kind': k, 'category': cat, 'severity': sev, 'level': lvl})
    a, s, o, ps = acct
    lock_line = ('07:%02d' % (v['times'][v['order'].index('acct')] - 1))
    folder, (end_text, end_iso) = FOLDERS[v['folder']], ENDS[v['end']]
    asker = ('a message arrives from %s\'s manager: "Please give %s read access to the %s folder until the audit '
             'ends on %s."' % (a, a, folder, end_text)) if v['by_manager'] else \
            ('%s asks: "Can I have read access to the %s folder until the audit ends on %s? My manager knows."'
             % (a, folder, end_text))
    if seed:   # the unknown computer is a laptop name nobody has; the user's own old desktop is an NS-DT name
        v['other'] = ('NS-LT-' if v['lock'] == 'unknown' else 'NS-DT-') + v['other']
    if v['lock'] == 'unknown':
        source = '%s\'s laptop is %s; nobody on the asset list has %s.' % (a, v['own'], v['other'])
    else:
        source = ('%s\'s laptop is %s; the asset list shows %s is %s old desktop, still switched on under %s desk '
                  'with Outlook open.' % (a, v['own'], v['other'], ps, ps))
    ip = '169.254.%d.%d' % v['octets']
    net = '10.20.%d' % (v['octets'][0] % 200 + 10)
    if v['layer'] == 'link':
        found = 'the %s access point offline after a power cut and is waiting for a replacement power adapter' % wf[4]
        evid = ('the Wi-Fi icon shows no connection, and %s isn\'t in the list of available networks; the wired '
                'PCs work.' % wf[4])
    elif v['layer'] == 'address':
        found = ('that the DHCP server handing out %s addresses stopped after a power cut, and is waiting for a '
                 'replacement power supply' % wf[4])
        evid = ('connected to %s; ipconfig /all shows IPv4 address %s, no default gateway, no DNS server; the '
                'wired PCs work.' % (wf[4], ip))
    else:
        found = ('that since a power cut %s hands out a DNS server address that no longer answers, and is waiting '
                 'for the network team\'s change window to correct it' % wf[4])
        evid = ('connected to %s; ipconfig /all shows IPv4 address %s.%d, default gateway %s.1, DNS server %s.53; '
                'ping %s.1 gets replies; nslookup intranet.northstar.test says the request timed out; the wired PCs '
                'work.' % (wf[4], net, v['octets'][1], net, net, net))
    T = lambda k: num[k]
    details = [
        ('5', 'Ticket %d turns out to be this: %s changed %s password %s; %s %s still has the old one saved in its '
              'mail app; the account locked at %s after five failures from the %s; %s laptop signs in fine. You told '
              '%s how to update the password on the %s at %s, %s did it at %s, and the lockouts stopped.'
              % (T('acct'), a, ps, v['changed'], ps, v['device'], lock_line, v['device'], ps, o, v['device'],
                 v['fixed'][0], s, v['fixed'][1])),
        ('6', 'It is 12:00. Ticket %d is still open: level 2 found %s. People in %s can keep working on %s.'
              % (T('wifi'), found, wf[5], wf[3])),
        ('7', 'Ticket %d: the %s is on and shows "No signal" on every input; the small media player behind it, which '
              'feeds the screen, has no lights at all; its power adapter is plugged into a power strip under the %s, '
              'and the strip\'s switch is off; %s says the cleaners were in last night.'
              % (T('screen'), sc[2], sc[3], sc[4])),
        ('8', 'Ticket %d: %s\'s laptop shows no lights when the power button is pressed. Plugged in, the adapter\'s own '
              'light stays off. With a spare adapter from the store room the laptop charges and starts at %s. At %s, '
              '%s mentions that the case near the touchpad has started to bulge. The presentation is at %s.'
              % (T('laptop'), laptop[0], v['started'][0], v['started'][1], laptop[0], v['deadline'])),
        ('9', 'At 10:40 %s is locked out again. The domain controller shows LockedOut True, BadLogonCount 5, and a '
              '4740 event at 10:38 with Caller Computer Name %s. %s At 10:45 %s'
              % (a, v['other'], source, asker)),
        ('10', 'Before %s (ticket %d), you look at %s\'s PC, which %s says has been "really slow since Monday". Task '
               'Manager\'s Startup apps lists an app named "%s" with publisher blank, Enabled, High impact, that %s '
               'doesn\'t recognize; the System log filtered to levels 1 and 2 shows a disk error every few minutes '
               'since Monday; sfc /verifyonly says "Windows Resource Protection did not find any integrity '
               'violations."' % (rq[1], T('req'), req[0], req[0], STARTUP[v['startup']], req[0])),
        ('11', 'Before level 2 found the cause, one person in %s sent this from a laptop on Wi-Fi: %s'
               % (wf[5], evid)),
    ]
    truth = {'seed': seed, 'tickets': {str(q['n']): {k: q[k] for k in ('kind', 'category', 'severity', 'level')}
                                       for q in queue},
             'lockout': 'security' if v['lock'] == 'unknown' else 'unlock',
             'approvers': ['manager', 'owner'], 'grant': 'group', 'end_date': end_iso, 'layer': v['layer'],
             'kinds': {k: num[k] for k in num}}
    return queue, details, truth


def make(seed, out):
    if not 0 <= seed <= SEED_MAX:
        print('make failed: the seed must be a whole number from 0 to %d' % SEED_MAX); return 2
    queue, details, truth = build(seed)
    os.makedirs(out, exist_ok=True)
    w = max(len(q['from']) for q in queue)
    lines = ['Mission 0 queue, seed %d. All people, devices and tickets are made up.' % seed, '',
             'The queue at 08:00:', '', ' #  Arrived  %-*s  What they wrote' % (w, 'From')]
    for q in queue:
        lines.append('%2d  %s    %-*s  %s' % (q['n'], q['arrived'], w, q['from'], q['text']))
    lines += ['', 'Details for tasks 5 to 11 (the task questions are on the Mission page):', '']
    for t, text in details:
        lines += ['Task %s. %s' % (t, text), '']
    with open(os.path.join(out, 'queue.txt'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(lines))
    tpl = ['# Mission 0 answers, seed %d. Copy this file to answers.txt and fill in each line after its colon.' % seed,
           '# Lines that start with # are ignored.',
           '# Task 1, one line per ticket: category, severity, escalation level. Example:  9: Hardware, S3, Level 1']
    tpl += ['%d:' % q['n'] for q in queue]
    tpl += ['# Task 2: the eight ticket numbers in the order you would work them, for example  order: 8 1 2 3 4 5 6 7',
            'order:',
            '# Task 9 (a): unlock, or hand to security',
            'lockout:',
            '# Task 9 (b): who must approve, the way you grant it (group or direct), the end date you record (YYYY-MM-DD)',
            'approvers:', 'grant:', 'end date:',
            '# Task 11: the layer that failed: link, address, reach, name, service or application',
            'layer:', '']
    with open(os.path.join(out, 'answers-template.txt'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(tpl))
    with open(os.path.join(out, '.truth.json'), 'w', encoding='utf-8', newline='\n') as f:
        json.dump(truth, f, indent=1, sort_keys=True); f.write('\n')
    print('wrote %s/queue.txt, %s/answers-template.txt and the answer key for seed %d: %d tickets'
          % (out, out, seed, len(queue)))
    return 0


def norm(s):
    return re.sub(r'[^a-z0-9 ]+', ' ', s.lower()).split()


CATS = {'account and access': ['account', 'access'], 'hardware': ['hardware'], 'software': ['software'],
        'network': ['network'], 'request': ['request'], 'security': ['security']}


def read_category(text):
    words = norm(text)
    hits = [c for c, keys in CATS.items() if any(k in words for k in keys)]
    return hits[0] if len(hits) == 1 else None


def read_level(text):
    words = ' '.join(norm(text))
    if 'security' in words:
        return 'Security'
    m = re.search(r'(?:level|l)\s*([123])\b|^([123])$', words)
    return ('Level ' + (m.group(1) or m.group(2))) if m else None


def read_date(text):
    t = text.strip()
    for pat in (r'^(\d{4})-(\d{1,2})-(\d{1,2})$', r'^(\d{1,2})/(\d{1,2})/(\d{4})$'):
        m = re.match(pat, t)
        if m:
            g = [int(x) for x in m.groups()]
            y, mo, d = (g[0], g[1], g[2]) if pat.startswith('^(\\d{4})') else (g[2], g[0], g[1])
            return '%04d-%02d-%02d' % (y, mo, d)
    return None


def check(statedir, answers):
    try:
        truth = json.load(open(os.path.join(statedir, '.truth.json'), encoding='utf-8'))
    except (OSError, ValueError) as e:
        print('FAIL cannot read the answer key in %s: %s (run make first, from ~/mission-0)' % (statedir, e)); return 1
    try:
        raw = open(answers, encoding='utf-8').read()
    except OSError as e:
        print('FAIL cannot read %s: %s' % (answers, e)); return 1
    got = {}
    for line in raw.splitlines():
        if line.strip().startswith('#') or ':' not in line:
            continue
        k, val = line.split(':', 1)
        got[k.strip().lower()] = val.strip()
    ok = True

    def chk(cond, msg):
        nonlocal ok
        ok = ok and cond
        print('%s %s' % ('PASS' if cond else 'FAIL', msg))

    tickets, chosen = truth['tickets'], {}
    for n in sorted(tickets, key=int):
        t, val = tickets[n], got.get(n, '')
        parts = [x.strip() for x in val.split(',')]
        cat = read_category(parts[0]) if parts and parts[0] else None
        sev = parts[1].upper().replace(' ', '') if len(parts) > 1 else ''
        lvl = read_level(parts[2]) if len(parts) > 2 else None
        if not val:
            chk(False, 'ticket %s: no answer line (write  %s: category, severity, level)' % (n, n)); continue
        chk(cat is not None and cat in [c.lower() for c in t['category']],
            'ticket %s category (you wrote %r; Lesson 0.1, Categories)' % (n, parts[0]))
        chk(sev in t['severity'], 'ticket %s severity (you wrote %r; Lesson 0.1, Severity)' % (n, sev))
        chk(lvl in t['level'], 'ticket %s escalation level (you wrote %r; Lessons 0.1 and 0.6)'
            % (n, parts[2] if len(parts) > 2 else ''))
        chosen[n] = sev if sev in t['severity'] else t['severity'][0]
    order = re.findall(r'\d+', got.get('order', ''))
    if sorted(order, key=int) != sorted(tickets, key=int):
        chk(False, 'order: list each ticket number once (you wrote %r)' % got.get('order', ''))
    else:
        rank = lambda n: (0 if tickets[n]['category'] == ['Security'] else 1) if chosen[n] == 'S1' \
            else int(chosen[n][1])
        r = [rank(n) for n in order]
        chk(r == sorted(r), 'order: security S1 first, then other S1, then S2, S3, S4 (ties in any order you '
                            'can explain)')
    lk = ' '.join(norm(got.get('lockout', '')))
    want = truth['lockout']
    said = 'security' if 'security' in lk else 'unlock' if 'unlock' in lk else ''
    chk(said == want, 'task 9 lockout decision (you wrote %r; Lesson 0.4, Where do the wrong passwords come from)'
        % got.get('lockout', ''))
    ap = norm(got.get('approvers', ''))
    chk('manager' in ap and 'owner' in ap, 'task 9 approvers (you wrote %r; Lesson 0.4, Who decides)'
        % got.get('approvers', ''))
    gr = norm(got.get('grant', ''))
    chk('group' in gr and 'direct' not in gr, 'task 9 grant (you wrote %r; Lesson 0.4, Grant the least, through '
                                              'a group)' % got.get('grant', ''))
    chk(read_date(got.get('end date', '')) == truth['end_date'],
        'task 9 end date (you wrote %r; Lesson 0.4, End dates)' % got.get('end date', ''))
    lt = norm(got.get('layer', ''))
    if len(lt) > 1 and lt[0].isdigit():   # "2. Address" counts as "address"
        lt = lt[1:]
    ly = ' '.join(lt)
    hit = [k for k, words in LAYER_WORDS.items() if ly in words] or \
          [k for k, words in LAYER_WORDS.items() if ly.startswith(words[0] + ' ')]
    chk(hit[:1] == [truth['layer']], 'task 11 layer (you wrote %r; Lesson 0.6, The order of checks)'
        % got.get('layer', ''))
    print('ALL CHECKS PASSED' if ok else 'SOME CHECKS FAILED')
    return 0 if ok else 1


def main():
    p = argparse.ArgumentParser(description='Mission 0 generator and checker.')
    sub = p.add_subparsers(dest='cmd', required=True)
    m = sub.add_parser('make'); m.add_argument('--seed', type=int, required=True); m.add_argument('--out', default='state')
    c = sub.add_parser('check'); c.add_argument('statedir'); c.add_argument('answers')
    a = p.parse_args()
    if a.cmd == 'make':
        return make(a.seed, a.out)
    return check(a.statedir, a.answers)


if __name__ == '__main__':
    sys.exit(main())

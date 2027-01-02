# Mission 0: Work a help desk queue: sort it, fix what level 1 can and hand the rest on with notes the next technician can use

Module 0: IT support fundamentals

## Briefing

It is your first full shift on Northstar Research's help desk. Ana Vega (`avega`) is on leave, and the queue below is yours from 08:00 to 12:00. Your team lead wants three things by the end of the shift: every ticket sorted with a category, a severity and an escalation level; the tickets worked in the right order; and notes good enough that the afternoon technician can pick up anything still open without calling anyone.

The skill is judgment and writing, and it is the work a level 1 technician does every day. A small script makes the queue: give it a seed and it writes a queue of eight tickets and the details for tasks 5 to 11. Seed 0 gives the queue printed on this page. Any other seed from 1 to 999999 changes the people, the times, the ticket numbers and some details, with the same kinds of problem, so the app gives each new attempt its own seed. The same script then checks the parts that have one right decision; you compare the written parts with Check your work yourself. Plan for three to five hours.

## Before you start

This Mission applies [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1): Northstar's categories, severity table, escalation levels, the ticket fields from CompTIA's A+ objective 4.1, and the password reset rule. Tasks 7 and 8 apply [A troubleshooting method](00-02_troubleshooting-method.md) (Lesson 0.2) (the six steps, the time box and when to escalate) and [Inside a PC: hardware and safe handling](00-03_pc-hardware-handling.md) (Lesson 0.3) (the symptoms table and the safety rules). Tasks 9 to 11 apply [Accounts, passwords and access requests](00-04_account-support.md) (Lesson 0.4) (verify first, read the account, the 4740 event, approvals and end dates), [Windows support tools](00-05_windows-support-tools.md) (Lesson 0.5) (the System log, Task Manager, and checks before repairs) and [Network problems from the help desk chair](00-06_help-desk-network.md) (Lesson 0.6) (scope first and the order of checks).

Keep [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1)'s three tables open beside you. Write your answers in a text file named `mission0.txt`. When you finish, put it in this Mission's hand-in folder, `My_Work\00_IT_support_fundamentals`.

All people, devices and tickets are made up.

**Set up the queue.** The script needs `python3` in a Linux terminal: the WSL2 Ubuntu terminal you set up in *Building a safe practice lab*. Nothing here needs `sudo`, and everything stays inside `~/mission-0`. If you're reading Module 0 before that lab exists, work seed 0 from this page in `mission0.txt`, compare it with Check your work, and run the checker on it once the lab is up.

First make the folder and move into it:

**Linux**

```bash
# Make the mission folder and move into it
mkdir -p ~/mission-0 && cd ~/mission-0
```

Next, save the script below as `~/mission-0/mission0.py`. In the terminal, type `cat > mission0.py <<'PY'` and press Enter, paste the whole script, then type `PY` on a line of its own and press Enter. Read the script before you run it: it's the only code you're given, it reads and writes only the files it names, and it uses nothing outside Python's standard library.

**Linux**

```python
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
```

Now make your queue. Use the seed the app shows for your attempt (Start a new attempt on this Mission's page); to work the queue printed below, use 0:

**Linux**

```bash
# Work in the mission folder
cd ~/mission-0
# Make the queue for your seed into the state folder (replace 0 with your attempt's seed)
python3 mission0.py make --seed 0 --out state
# Show your queue and the details for tasks 5 to 11
cat state/queue.txt
```

Expected: the first line is `wrote state/queue.txt, state/answers-template.txt and the answer key for seed 0: 8 tickets`, then the queue. With seed 0 it is the table below, and the details say the same as the tasks below. `state/.truth.json` is the answer key the checker uses; don't open it until you have finished. The script picks its values from SHA-256 of the seed, not from Python's random module, so a seed gives the same queue on anyone's PC; it was tested on Python 3.10 and 3.13. If you see `No such file or directory`, you aren't in `~/mission-0` or the script wasn't saved there: `ls` should list `mission0.py`. A `SyntaxError` or `IndentationError` means the paste was cut short or changed, so save the script again. A seed outside 0 to 999999 prints `make failed:` and writes nothing.

## Your tasks

The queue and the details below are seed 0's. With another seed, `state/queue.txt` holds your queue and your details for tasks 5 to 11, and the questions are the same. Your ticket numbers will differ: where a task below names a ticket, use the ticket of the same kind in your queue (task 4 is the caller's ticket, task 5 the Outlook password ticket, task 6 the Wi-Fi ticket, task 7 the screen, task 8 the laptop and task 10 the request).

The queue at 08:00:

| # | Arrived | From | What they wrote |
|---|---|---|---|
| 1 | 07:40 | wgarcia | Outlook keeps asking for my password, I typed it 3 times |
| 2 | 07:44 | Reception | Main lobby screen showing "no signal" |
| 3 | 07:47 | hsato | Got a text from "Northstar IT" saying my account expires today, link to renew |
| 4 | 07:50 | Lab 2 (8 people) | Lab 2 Wi-Fi down since 07:30, the wired bench PCs still work |
| 5 | 07:53 | pmorris | Need Visio installed for a project starting next month |
| 6 | 07:55 | ekowalski | Laptop won't turn on at all, presentation to a client at 10:00 |
| 7 | 07:58 | Caller | Says he is the IT director, locked out, wants the reset code read out over the phone |
| 8 | 07:59 | Payroll (5 people) | Payroll application shows "database connection failed", payroll runs today |

1. **Sort the queue.** For each ticket, write its category, severity and escalation level, using Northstar's tables from [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1). Give a one-line reason for each severity.
2. **Order the work.** List the eight tickets in the order you would work them. Where two tickets share a severity, say how you broke the tie.
3. **Handle the security tickets.** For each ticket you put in the Security category, write the first steps you give the person (if any) and what you hand to the security team.
4. **Apply the reset rule.** For ticket 7, write exactly what you do and don't do, and why.
5. **Write one full ticket.** Ticket 1 turns out to be this: `wgarcia` changed her password on Friday; her phone still has the old one saved in its mail app; the account locked at 07:39 after five failures from the phone; her laptop signs in fine. You told her how to update the password on the phone at 08:20, she did it at 08:25, and the lockouts stopped. Write ticket 1 in full, with every field from the lesson, two or more dated progress notes and a resolution.
6. **Hand over.** It is 12:00. Ticket 4 is still open: level 2 found that the DHCP server handing out Lab2-Staff addresses stopped after a power cut. Level 2 is waiting for a replacement power supply. People in Lab 2 can keep working on the wired bench PCs. Write the handover note the afternoon technician needs.
7. **Work ticket 2 with the method.** Here is what you find, in the order you find it: the lobby screen is on and shows "No signal" on every input; the small media player behind it, which feeds the screen, has no lights at all; its power adapter is plugged into a power strip under the reception desk, and the strip's switch is off; reception says the cleaners were in last night. Write ticket 2's notes as the six steps: what you identified, at least two theories with the most obvious first, the test that confirmed one, the fix, what you checked to verify it, one preventive measure, and the resolution.
8. **Work ticket 6, then stop.** The laptop of `ekowalski` shows no lights when the power button is pressed. Plugged in, the adapter's own light stays off. With a spare adapter from the store room the laptop charges and starts at 08:40. Write (a) the level 1 checks you made, in order, with the lesson rule behind each, and what happens to the old adapter. Then, at 08:45, `ekowalski` mentions that the case near the touchpad has started to bulge. Write (b) what you tell `ekowalski` to do right now, what you do and don't do, the category, severity and escalation level, and how the 10:00 presentation still goes ahead.
9. **Ticket 1's lockout comes back.** At 10:40 `wgarcia` is locked out again. The domain controller shows LockedOut True, BadLogonCount 5, and a 4740 event at 10:38 with Caller Computer Name NS-LT-0412. The laptop `wgarcia` uses is NS-LT-0388; nobody on the asset list has NS-LT-0412. At 10:45 a message arrives from `wgarcia`'s manager: "Please give wgarcia read access to the Payroll-Archive folder until the audit ends on June 30, 2027." Write (a) what you do about the lockout and why, with the category and severity, and (b) how you handle the access request: who must approve, how you grant it, and the end date you would record.
10. **Work ticket 5's PC.** Before installing Visio, you look at `pmorris`'s PC, which `pmorris` says has been "really slow since Monday". You find: Task Manager's Startup apps lists an app named "UpdaterSvc" with publisher blank, Enabled, High impact, that `pmorris` doesn't recognize; the System log filtered to levels 1 and 2 shows a disk error every few minutes since Monday; `sfc /verifyonly` says "Windows Resource Protection did not find any integrity violations." Write your progress notes in order: what each finding rules in or out, what you do and don't do about UpdaterSvc, and who gets the ticket next.
11. **Work ticket 4's evidence.** Before level 2 found the cause, one person in Lab 2 sent this from a laptop on Wi-Fi: connected to Lab2-Staff; `ipconfig /all` shows IPv4 address 169.254.77.21, no default gateway, no DNS server; the wired PCs work. Write which layer failed, what it means, and the evidence line for the handover note in task 6.
12. **Check the decisions.** `state/answers-template.txt` has one line for each decision the script can check: each ticket's category, severity and escalation level (task 1), the order (task 2), the lockout decision, the approvers, how you grant and the end date (task 9), and the layer (task 11). Fill it in from your answers in `mission0.txt`, keeping each line's label and colon; lines starting with `#` are ignored. Then save it as `~/mission-0/answers.txt` the way you saved the script: type `cat > answers.txt <<'END'`, press Enter, paste the filled-in lines, then type `END` on a line of its own and press Enter. Run the checker:

    **Linux**

    ```bash
    # Work in the mission folder
    cd ~/mission-0
    # Grade your decisions against your seed's answer key
    python3 mission0.py check state answers.txt
    ```

    Expected: one `PASS` or `FAIL` line per decision, each naming the lesson section that decides it, and a last line of `ALL CHECKS PASSED` when every decision is right. A `FAIL` line shows what you wrote: go back to that lesson section, change the decision in `mission0.txt` and in `answers.txt`, and run the checker again. If it says `cannot read the answer key`, run `make` first; if it says `cannot read answers.txt`, the file isn't in `~/mission-0`. If nearly everything fails, check that `make` used the seed you worked from: run `make` again with that seed. The checker grades decisions only; it can't tell whether your ticket notes, handover or six steps are any good.

## What to hand in

One file, `mission0.txt`, in `My_Work\00_IT_support_fundamentals`, with:

- At the top: your seed, and the last line the checker printed (or "seed 0, worked on paper, not checked yet" if you have no lab yet).
- Task 1: eight lines, each with the ticket number, category, severity, escalation level and reason.
- Task 2: the eight ticket numbers in order, with your tie-break rule.
- Tasks 3 and 4: a short paragraph for each ticket they cover.
- Task 5: ticket 1 (your Outlook password ticket) written out in full.
- Task 6: the handover note.
- Task 7: the screen ticket's notes as the six steps.
- Task 8: parts (a) and (b).
- Tasks 9 to 11: a short paragraph or set of notes for each.
- Task 12: your `answers.txt` lines.

## Check your work

- `python3 mission0.py check state answers.txt` ends with `ALL CHECKS PASSED` for your seed. That covers task 1's categories, severities and levels, task 2's order, task 9's decisions and task 11's layer. The points below are for seed 0 and for the written parts, which no script can grade. Your wording will differ; the decisions should not.

- Tickets 3 and 7 are Security, S1, straight to the security team. Ticket 3 is a phishing attempt by text message (Module 12 names the kinds): tell `hsato` not to tap the link, and to tell the help desk at once if they already did. Ticket 7 is the password reset rule: no code read out over the phone, call back on the director's number in the staff directory, and record the number the caller used.
- Ticket 8 is S1 (five people blocked, and payroll is due today), Software, level 2. The checker also accepts Network for it: a connection error is a first guess either way, and the category can change. Ticket 4 is Network and S3, because the wired bench PCs are a workaround. It goes to level 2: [Network problems from the help desk chair](00-06_help-desk-network.md) (Lesson 0.6)'s rule sends any network ticket affecting more than one desk to the network team. The checker also accepts level 1 for it, for a technician who checks first and then escalates.
- Ticket 6 is Hardware, S2 (one person fully blocked, a deadline at 10:00), level 1: the usual first step is a loan laptop so the presentation can go ahead while the broken one is fixed.
- Ticket 1 is Account and access, S2 if she can't work, S3 if the laptop signs in (it does), level 1; the checker accepts either severity. Ticket 2 is Hardware, S3, level 1. Ticket 5 is a Request, S4, level 1.
- A reasonable order: 3 and 7 (Security, S1), then 8 (S1), then 6 (S2), then 1 (it turned out to have a workaround), 2 and 4 (S3), then 5 (S4). A tie between same-severity tickets goes to the one that arrived first unless one has a deadline or is a security issue. The checker accepts any order within a severity, because the tie-break is yours to explain.
- Ticket 1 has user and device fields, Account and access, a severity with its reason, an issue description that says what happened, the exact message, when it started and what changed (the Friday password change), dated notes at 08:20 and 08:25, and a resolution naming the cause (old password saved on the phone) and the fix.
- The handover note says what is open, what level 2 found, what it is waiting for, who to contact and what Lab 2 can do in the meantime (the wired PCs).
- Task 7 follows the six steps in order. Identify: "No signal" on every input, player has no lights, since the cleaners' visit. Theories, obvious first: the player has no power (strip switched off, adapter unplugged), then a loose video cable, then a failed player. The test: the strip's switch is off, so the player's lights are the check; switch the strip on and change nothing else. Fix: strip on (a one-device change level 1 may make). Verify: the player boots, the screen shows the lobby content on the right input, and nothing else on that strip (for example a reception phone charger) lost power. Preventive measure: label or cover the strip's switch, or ask facilities to tell the cleaners. Resolution: cause (strip switched off overnight), fix and the lesson learned.
- Task 8 (a): the outlet and cable checked, the adapter's light checked (off), a known-good adapter tried as a one-change test, and the laptop started. The outlet, cable and adapter light come from the "No power at all" row in [Inside a PC: hardware and safe handling](00-03_pc-hardware-handling.md) (Lesson 0.3), and the spare adapter is a one-change test, step 3 of [A troubleshooting method](00-02_troubleshooting-method.md) (Lesson 0.2). The old adapter is labeled faulty and goes to level 2 for replacement or recycling, not back into the store room.
- Task 8 (b): a swollen battery is a stop-now symptom. The user, `ekowalski`, stops using the laptop and unplugs it; nobody presses, punctures, pries or charges it. Hardware, S2 (one person fully blocked, a deadline at 10:00), level 2 at once. The presentation goes ahead on a loan laptop, as in task 1's sort; whether anything is copied off the damaged laptop is level 2's decision.
- Task 9 (a): don't just unlock. The lockout came from a computer that isn't `wgarcia`'s and isn't on the asset list: a possible attack. Security, S1, to the security team with the 4740 details (time, account, Caller Computer Name); `wgarcia` stays locked until the security team says otherwise, and you tell `wgarcia` what happens next. (b): the manager's message isn't enough on its own: Northstar needs the manager and the owner of Payroll-Archive to approve in the ticket. Grant read through the folder's read group, not directly, and record the end date as July 1, 2027 (in the lab an end date took effect at the start of the given day), with a follow-up to remove the membership.
- Task 10: UpdaterSvc in Startup apps is one theory for "slow", but an unknown startup item with no publisher is a possible security issue: write down its name, status and impact, don't disable or delete it, and hand it to the security team. The repeated disk errors point at the disk ([Inside a PC: hardware and safe handling](00-03_pc-hardware-handling.md) (Lesson 0.3)'s symptoms; `chkdsk /scan` or the drive's health is level 2's), and sfc's clean result makes damaged protected system files unlikely. It says nothing about `UpdaterSvc`, which isn't one of Windows' own files. Visio waits until the PC is cleared.
- Task 11: the address layer failed. The laptop joined Lab2-Staff, so the link works, but a 169.254 address is APIPA: the PC asked for an address by DHCP and nobody answered, which fits level 2's finding that the DHCP server was down. Evidence line: "Laptop on Lab2-Staff: IPv4 169.254.77.21, no gateway, no DNS (APIPA, no DHCP answer); wired PCs fine."
- Other seeds use the same rules with other details. A lockout whose 4740 Caller Computer Name is on the asset list as the user's own old desktop, still signed in, isn't an attack: it is Account and access, unlock, and stop the source (sign that desktop out or update its saved password), as [Accounts, passwords and access requests](00-04_account-support.md) (Lesson 0.4)'s "Where do the wrong passwords come from?" describes. A request that comes from the user, not the manager, still needs the manager and the owner. The end date is always the day after the last day of access. On Wi-Fi, a network missing from the list of available networks is the link layer; an APIPA address is the address layer; a gateway that answers ping while nslookup times out is the name layer. One person's application that crashes while its web version works is Software, S3, level 1.

## If your computer can't run a VM

Nothing in this Mission needs a VM you build yourself. The script needs Python 3, which your WSL2 Ubuntu terminal from *Building a safe practice lab* has. WSL2 itself runs inside a small virtual machine that Windows manages, so a PC with no virtualization can't run it. If you can't run the script, work seed 0 from this page on paper, compare every task with Check your work by hand, and write "seed 0, checked by hand against Check your work" at the top of `mission0.txt`.

---

[Module 0 overview](00_Module_overview.md)

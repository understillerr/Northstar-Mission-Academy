#!/usr/bin/env python3
"""Northstar range, build B2 (RANGE-DESIGN.txt R3): synthetic, labelled lab history. Knows no fault.

Run as root in the throwaway distro, after range-up.sh and before any fault is seeded:
    python3 range-history.py --seed N [--anchor YYYY-MM-DD] [--days 21]
Same seed and anchor give the same history, byte for byte (the router's MACs are fixed by range-up.sh).

What it writes (all of it invented lab data, labelled as such):
1. adm's config repo /srv/northstar-config: rebuilt as about ten weeks of commits by three admins, each naming a
   CHG ticket (Lesson 13.6's habit), ending in exactly the files range-up.sh put there, plus README.txt and
   CHANGES.jsonl, an export of the change register (id, opened, requester, approver, risk, summary, rollback,
   status). The register also holds tickets that changed no config (laptops, visits), as a real one does.
2. logs: /var/log/remote/archive/10.20.40.1-YYYYMMDD.log, one file per day before the anchor day, with the router's
   "northstar-new" and "northstar-drop" lines in the live format (ulogd2 through rsyslog): staff to the portal and
   the internet, adm's SSH and its visits to the instrument panel, the instrument's collector traffic every ten
   minutes, guests browsing, and the drops any network has (internet scanners, a guest poking at servers, the
   instrument's firmware calling home, a researcher trying the instrument panel). Each file's first line says it
   is synthetic.
Where it is thin, said plainly: TCP SYN lines only (no ping or syslog UDP lines in the past); the same daily shape
every weekday (working hours, a ten-minute collector beat); no history for the anchor day before range-up; other
hosts' own logs (auth, DNS, DHCP, web) have no past at all; the repo's files keep their build-B1 header comments.

Build B3 (S1, S2 and S4 need it; still no fault) added:
3. Other hosts' past on logs, each derived from the router's own invented lines so the hosts agree with each other:
   portal (10.20.40.10): an access line for every staff visit to the portal on 80 or 443, an sshd session for every
   adm SSH connection, the nightly automation login at 02:30 with its own key, the Mission 3 report job's three
   systemd lines every two to two and a half minutes, and the collector's heartbeat every minute (its connection
   count follows the instrument's ten-minute beat); ns1 (10.20.30.65): A and AAAA queries before most portal visits;
   rtr: udhcpd's OFFER and ACK lines for each active workstation (renewal every half hour) and the automation's
   nightly connection; adm (10.20.30.5): the drift check's systemd and result lines. portal's report.log gets the same
   runs' lines (root until the config repo's report commit, the report account after it).
4. The config repo gains commits for the collector's heartbeat, the www canonical header and the nightly drift check
   with its restricted key, and the README documents all three.
Still thin: the same shape every weekday; no browser asset requests (one request per connection); no internet
names in DNS; one portal boot for all 21 days (pids never change). range-up makes fresh SSH keys, so the history's
key fingerprints differ between runs: the HISTORY FINGERPRINT replaces them with placeholders (HISTORY RAW keeps the
unreplaced hashes).
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import bisect
import random
import re
import shutil
import subprocess
import sys

N = '/var/lib/northstar'
H = N + '/hosts'
ADM = H + '/adm/root'
REPO_IN = '/srv/northstar-config'
G = ADM + REPO_IN
LOGS = H + '/logs/root'
ARCH_IN = '/var/log/remote/archive'
RTR = '10.20.40.1'


def mac(name):
    h = hashlib.sha256(name.encode()).hexdigest()[:6]
    return '02:4e:53:' + ':'.join(h[i:i + 2] for i in (0, 2, 4))


def die(msg):
    print('STOP: ' + msg)
    sys.exit(1)


# ---------------------------------------------------------------- 1. config repo
ADMINS = [('Dana Whitfield', 'dwhitfield@lab.test'), ('Sam Okafor', 'sokafor@lab.test'),
          ('Priya Raman', 'praman@lab.test')]
NFT_FEATURES = {  # a line containing the key is kept only once the feature is in
    'policy line 4"': 'collector', 'policy line 5"': 'ping', 'range: staff hosts send syslog': 'syslog',
    'log every new connection': 'logging', 'range: policy line 1 over HTTPS': 'https'}
ZONE_FEATURES = {'"rtr.lab.test."': 'dns-rtr-adm', '"adm.lab.test."': 'dns-rtr-adm', '"logs.lab.test."': 'syslog'}
PLAN = [  # (day offset before anchor, features added, summary, risk, rollback)
    (-70, set(), 'Router: baseline zone policy from the written policy (lines 1, 2, 3 and 6); staff DHCP; lab DNS zone; portal web and collector units', 'medium', 'restore the previous router image'),
    (-63, {'collector'}, 'Router: let the lab instrument send data to the portal collector, TCP 9100 (policy line 4)', 'low', 'remove the rule and reload nftables'),
    (-58, {'ping'}, 'Router: staff may ping other zones for troubleshooting (policy line 5)', 'low', 'remove the rule and reload nftables'),
    (-51, {'dns-rtr-adm'}, 'DNS: add rtr and adm records to lab.test', 'low', 'revert the zone file'),
    (-44, {'syslog'}, 'Logging: new central log host logs 10.20.40.30; DNS record; staff hosts may send syslog to it (UDP 514)', 'medium', 'revert the zone and the rule'),
    (-41, {'logging'}, 'Router: log new and dropped connections to logs through ulogd2', 'low', 'remove the log rules and stop ulogd2'),
    (-37, {'heartbeat'}, 'Monitoring: portal collector sends a heartbeat to logs every minute over TCP 514 (README, Monitoring)', 'low', 'restore the previous collector unit'),
    (-33, {'https'}, 'Portal: serve HTTPS with the lab CA certificate; staff may reach the portal on TCP 443', 'medium', 'stop portal-tls and remove the 443 rule'),
    (-30, {'canonical'}, 'Portal: one web program for 80 and 443; www.lab.test gets a canonical Link header to portal.lab.test (README, Web)', 'low', 'restore the previous portal-web and portal-tls units'),
    (-27, {'lease'}, 'DHCP: shorten the staff lease from 2 hours to 1 hour', 'low', 'set the lease back to 7200'),
    (-24, {'drift'}, 'Automation: nightly config drift check from adm; its own key for itadmin on portal, only from adm, restricted (README, Automation)', 'low', 'disable config-drift.timer and remove the key line'),
    (-19, {'report'}, 'Portal: nightly report job runs as the report account, script owned by root (audit finding)', 'medium', 'restore the previous unit files'),
    (-12, {'readme'}, 'Config repo: README with the change rules (standard change)', 'low', 'revert the commit'),
]
NOISE = ['New laptop for a researcher (asset NS-L-%03d)', 'Guest Wi-Fi password rotation (monthly)',
         'Escorted vendor visit to the instrument room', 'Add a researcher to the portal readers group',
         'Replace the staff printer toner contract', 'Instrument room badge reader battery swap',
         'Onboard a new research assistant (accounts per checklist)', 'Retire laptop NS-L-%03d (wiped, receipt filed)']
README = """Northstar config repo (lab)
==========================
This repository holds the approved configuration of the lab network: the router ruleset, staff DHCP, the lab DNS
zone and the portal's units. The live hosts must match main.

Rules (IT policy, change control):
- Every change has an approved ticket in the change register before it is made. CHANGES.jsonl is the register's
  export: one line per ticket, with requester, approver (never the same person), risk, summary and rollback.
- Every commit message starts with its ticket number (CHG-....). Standard changes still get a ticket.
- Nobody edits a live host without committing the same change here.

Automation: adm runs a nightly config drift check (adm/config-drift.timer, 02:30). It logs in to portal as itadmin with
  its own key (~itadmin/.ssh/config_drift on adm, comment config-drift@adm) and compares portal's unit files with this
  repo. portal accepts that key only from adm's address and with "restrict" (portal/authorized_keys.itadmin, second
  line). It is not a person's key; do not remove it: the drift check is how edits made outside this repo get noticed.
Monitoring: portal's collector sends a heartbeat to logs (TCP 514) every minute. A missing minute means a stalled
  collector. Regular minute traffic from portal to logs is this heartbeat.
Web: www.lab.test is a CNAME of portal.lab.test. The portal answers requests that name www.lab.test with one extra
  header, Link: <https://portal.lab.test/>; rel="canonical". That difference is intended.

Lab note: this repository's history and register are synthetic lab data written by the range's history script.
"""


def drop_lines(text, needles, have):
    out = []
    for line in text.splitlines(True):
        if any(k in line and needles[k] not in have for k in needles):
            continue
        out.append(line)
    return ''.join(out)


def nft_for(final, have):
    t = drop_lines(final, NFT_FEATURES, have)
    if 'logging' not in have:
        t = t.replace('    log group 1 prefix "northstar-drop " counter comment "default drop, logged"\n',
                      '    counter comment "default drop"\n')
    return t


def repo_states(final):
    """Yield (plan entry, files dict) for each commit, cumulative."""
    have = set()
    for entry in PLAN:
        have |= entry[1]
        files = {}
        files['rtr/nftables.conf'] = nft_for(final['rtr/nftables.conf'], have)
        d = final['rtr/udhcpd.conf']
        files['rtr/udhcpd.conf'] = d if 'lease' in have else d.replace('option lease 3600', 'option lease 7200')
        if 'logging' in have:
            files['rtr/ulogd.conf'] = final['rtr/ulogd.conf']
        z = drop_lines(final['ns1/lab-zone.json'], ZONE_FEATURES, have)
        json.loads(z)
        files['ns1/lab-zone.json'] = z
        for rel, text in final.items():
            if rel.startswith('adm/'):
                if 'drift' in have:
                    files[rel] = text
                continue
            if not rel.startswith('portal/'):
                continue
            name = rel.split('/')[1]
            if name.startswith('northstar-report') and 'report' not in have:
                continue
            if name == 'portal-tls.service' and 'https' not in have:
                continue
            if name == 'northstar-collector.service' and 'heartbeat' not in have:
                text = text.replace('Description=Northstar data collector on 9100 (as Mission 6); heartbeat to logs every minute (README, Monitoring)',
                                    'Description=Northstar data collector on 9100 (as Mission 6)').replace(
                    'ExecStart=/usr/bin/python3 /usr/local/lib/northstar/collector.py',
                    'ExecStart=/usr/bin/python3 /usr/local/lib/northstar/listen.py 10.20.40.10 9100 "collector ready"')
            if name == 'portal-web.service' and 'canonical' not in have:
                text = text.replace('ExecStart=/usr/bin/python3 /usr/local/lib/northstar/web.py 80',
                                    'ExecStart=/usr/bin/python3 -m http.server 80 --bind 10.20.40.10 --directory /srv/www')
            if name == 'portal-tls.service' and 'canonical' not in have:
                text = text.replace('ExecStart=/usr/bin/python3 /usr/local/lib/northstar/web.py 443',
                                    'ExecStart=/usr/bin/python3 /usr/local/lib/northstar/tls-web.py')
            if name == 'authorized_keys.itadmin' and 'drift' not in have:
                text = text.splitlines(True)[0]
            files[rel] = text
        if 'readme' in have:
            files['README.txt'] = README
        yield entry, files


def build_repo(rng, anchor, tz):
    final = {}
    for d, _dirs, fs in os.walk(G):
        if '/.git' in d + '/':
            continue
        for f in fs:
            p = os.path.join(d, f)
            final[os.path.relpath(p, G)] = open(p, encoding='utf-8').read()
    for need in ('rtr/nftables.conf', 'rtr/udhcpd.conf', 'rtr/ulogd.conf', 'ns1/lab-zone.json', 'portal/authorized_keys.itadmin', 'adm/config-drift'):
        if need not in final:
            die('config repo lacks ' + need + ' (run range-up.sh first)')
    # tickets: config changes and noise, numbered in time order
    events = []
    for i, entry in enumerate(PLAN):
        day = anchor + dt.timedelta(days=entry[0] + rng.randint(-2, 1))
        while day.weekday() > 4:
            day += dt.timedelta(days=1)
        when = dt.datetime(day.year, day.month, day.day, rng.randint(9, 16), rng.randint(0, 59), rng.randint(0, 59), tzinfo=tz)
        events.append((when, 'config', i))
    for k in range(rng.randint(7, 10)):
        day = anchor + dt.timedelta(days=-rng.randint(13, 72))
        while day.weekday() > 4:
            day += dt.timedelta(days=1)
        when = dt.datetime(day.year, day.month, day.day, rng.randint(8, 16), rng.randint(0, 59), 0, tzinfo=tz)
        events.append((when, 'noise', k))
    events.sort()
    n = 1100 + rng.randint(0, 9)
    register, commits, ftimes = [], [], {}
    states = list(repo_states(final))
    for when, kind, i in events:
        n += rng.randint(1, 4)
        req, appr = rng.sample(ADMINS, 2)
        if kind == 'config':
            entry = states[i][0]
            summary, risk, rollback = entry[2], entry[3], entry[4]
        else:
            s = NOISE[rng.randrange(len(NOISE))]
            summary = s % rng.randint(10, 99) if '%' in s else s
            risk, rollback = 'low', 'n/a'
        opened = (when - dt.timedelta(days=rng.randint(1, 3))).date()
        t = {'id': 'CHG-%d' % n, 'opened': opened.isoformat(), 'requester': req[0], 'approver': appr[0],
             'risk': risk, 'summary': summary, 'rollback': rollback, 'status': 'closed'}
        register.append(t)
        if kind == 'config':
            commits.append((when, req, appr, t, states[i][1], list(register)))
            for feat in states[i][0][1]:
                ftimes[feat] = when
    if os.path.isdir(G + '/.git'):
        shutil.rmtree(G + '/.git')

    def git(*a, env=None):
        r = subprocess.run(['chroot', ADM, 'git', '-c', 'safe.directory=*', '-C', REPO_IN] + list(a), capture_output=True, text=True, env=env)
        if r.returncode:
            die('git %s: %s' % (a[0], r.stderr.strip()))
        return r.stdout

    git('-c', 'init.defaultBranch=main', 'init', '-q', '-b', 'main')
    git('config', 'core.fileMode', 'true')
    for when, req, appr, t, files, reg in commits:
        for d, _dirs, fs in os.walk(G):
            if '/.git' in d + '/':
                continue
            for f in fs:
                os.remove(os.path.join(d, f))
        for rel, text in files.items():
            p = os.path.join(G, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, 'w', encoding='utf-8', newline='') as f:
                f.write(text)
        with open(os.path.join(G, 'CHANGES.jsonl'), 'w', encoding='utf-8', newline='') as f:
            for x in reg:
                f.write(json.dumps(x, sort_keys=True) + '\n')
        stamp = when.isoformat()
        env = dict(os.environ, GIT_AUTHOR_NAME=req[0], GIT_AUTHOR_EMAIL=req[1], GIT_AUTHOR_DATE=stamp,
                   GIT_COMMITTER_NAME=req[0], GIT_COMMITTER_EMAIL=req[1], GIT_COMMITTER_DATE=stamp)
        git('add', '-A')
        git('commit', '-q', '-m', '%s: %s\n\nApproved by %s. Risk: %s. Rollback: %s.' % (t['id'], t['summary'], appr[0], t['risk'], t['rollback']), env=env)
    # the register keeps the noise tickets opened after the last config commit too
    with open(os.path.join(G, 'CHANGES.jsonl'), 'w', encoding='utf-8', newline='') as f:
        for x in register:
            f.write(json.dumps(x, sort_keys=True) + '\n')
    last = commits[-1]
    if len(register) > len(last[5]):
        when = max(e[0] for e in events) + dt.timedelta(hours=1)
        req = ADMINS[0]
        env = dict(os.environ, GIT_AUTHOR_NAME=req[0], GIT_AUTHOR_EMAIL=req[1], GIT_AUTHOR_DATE=when.isoformat(),
                   GIT_COMMITTER_NAME=req[0], GIT_COMMITTER_EMAIL=req[1], GIT_COMMITTER_DATE=when.isoformat())
        git('add', '-A')
        git('commit', '-q', '-m', 'Register export: tickets up to %s' % register[-1]['id'], env=env)
    for rel, text in final.items():
        got = open(os.path.join(G, rel), encoding='utf-8').read()
        if got != text:
            die('history does not end in the live file ' + rel)
    subprocess.run(['chroot', ADM, 'chown', '-R', 'itadmin:itadmin', REPO_IN], check=True)
    log = git('log', '--format=%h %ad %an %s', '--date=short')
    return register, log, ftimes


# ---------------------------------------------------------------- 2. router log history
class Rtr:
    IFMAC = {'br30': mac('rtr-br30'), 'br40': mac('rtr-br40'), 'guest0': mac('rtr-guest0'),
             'instr0': mac('rtr-instr0'), 'wan0': mac('rtr-wan0')}

    def __init__(self, rng):
        self.rng = rng
        self.lines = []

    def syn(self, when, pid, kind, src, smac, iif, dst, oif, dport, ttl=63, ipid=None, sport=None, seq=None):
        ts = when.isoformat()
        self.lines.append((when, '%s rtr ulogd[%d]: northstar-%s  IN=%s OUT=%s MAC=%s:%s:08:00 SRC=%s DST=%s LEN=60 TOS=00 '
                           'PREC=0x00 TTL=%d ID=%d DF PROTO=TCP SPT=%d DPT=%d SEQ=%d ACK=0 WINDOW=64240 SYN URGP=0 MARK=0x0 '
                           % (ts, pid, kind, iif, oif, self.IFMAC[iif], smac, src, dst, ttl, ipid, sport, dport, seq)))

    def flow(self, when, pid, src, smac, iif, dst, oif, dport, allowed, tries=1, ttl=63):
        r = self.rng
        ipid, sport, seq = r.randint(1, 65000), r.randint(32768, 60999), r.randint(1, 4294967295)
        if allowed:
            self.syn(when, pid, 'new', src, smac, iif, dst, oif, dport, ttl, ipid, sport, seq)
            return
        for k, gap in zip(range(tries), (0, 1, 3, 7)):
            t = when + dt.timedelta(seconds=gap)
            self.syn(t, pid, 'new', src, smac, iif, dst, oif, dport, ttl, ipid + k, sport, seq)
            self.syn(t, pid, 'drop', src, smac, iif, dst, oif, dport, ttl, ipid + k, sport, seq)


def zone_of(addr):
    return {'10.20.30': ('br30', 'staff'), '10.20.40': ('br40', 'servers'), '10.20.50': ('guest0', 'guest'),
            '10.20.60': ('instr0', 'instr')}.get(addr.rsplit('.', 1)[0], ('wan0', 'inet'))


def build_logs(rng, anchor, days, tz):
    R = Rtr(rng)
    stations = [('ws', mac('ws'))] + [('pc%d' % i, '02:4e:53:%02x:%02x:%02x' % (rng.randint(0, 255), rng.randint(0, 255), rng.randint(0, 255))) for i in range(7)]
    lease = {name: '10.20.30.%d' % a for (name, _m), a in zip(stations, rng.sample(range(100, 200), len(stations)))}
    sites = ['198.51.100.25'] + ['198.51.100.%d' % rng.randint(30, 99) for _ in range(5)]
    first = anchor - dt.timedelta(days=days)
    pid = rng.randint(40, 99)
    info = []

    def at(day, h0, h1):
        s = rng.randint(int(h0 * 3600), int(h1 * 3600) - 1)
        return dt.datetime(day.year, day.month, day.day, s // 3600, s % 3600 // 60, s % 60, tzinfo=tz)

    for i in range(days):
        day = first + dt.timedelta(days=i)
        work = day.weekday() < 5
        if day.weekday() == 0 or rng.random() < 0.05:
            pid = rng.randint(40, 99)           # ulogd restarted (router maintenance)
        if rng.random() < 0.15:                 # a lease moved
            name = rng.choice(stations)[0]
            lease[name] = '10.20.30.%d' % rng.randint(100, 199)
        active = rng.sample(stations, rng.randint(4, 6)) if work else rng.sample(stations, rng.randint(0, 1))
        info.append({'day': day, 'pid': pid, 'lease': dict(lease), 'active': [n for n, _m in active]})   # B3: recorded, no draw
        for name, m in active:
            src = lease[name]
            for _ in range(rng.randint(2, 8)):
                R.flow(at(day, 8, 17.5), pid, src, m, 'br30', '10.20.40.10', 'br40', rng.choice((80, 443, 443)), True)
            for _ in range(rng.randint(5, 25)):
                R.flow(at(day, 7.5, 18), pid, src, m, 'br30', rng.choice(sites), 'wan0', rng.choice((80, 443, 443, 443)), True)
        for _ in range(rng.randint(1, 4) if work else (1 if rng.random() < 0.2 else 0)):
            R.flow(at(day, 7, 19), pid, '10.20.30.5', mac('adm'), 'br30', '10.20.40.10', 'br40', 22, True)
        if work and rng.random() < 0.3:
            R.flow(at(day, 9, 16), pid, '10.20.30.5', mac('adm'), 'br30', '10.20.60.15', 'instr0', 80, True)
        t = dt.datetime(day.year, day.month, day.day, 0, rng.randint(0, 9), rng.randint(0, 59), tzinfo=tz)
        while t.date() == day:
            R.flow(t, pid, '10.20.60.15', mac('instr'), 'instr0', '10.20.40.10', 'br40', 9100, True)
            t += dt.timedelta(seconds=600 + rng.randint(-20, 20))
        for _ in range(rng.randint(1, 3)):
            R.flow(at(day, 0, 24), pid, '10.20.60.15', mac('instr'), 'instr0', '198.51.100.%d' % rng.choice((131, 132)), 'wan0', 80, False, tries=3)
        if work and rng.random() < 0.5:
            for _ in range(rng.randint(10, 40)):
                R.flow(at(day, 9, 16), pid, '10.20.50.20', mac('guest'), 'guest0', rng.choice(sites), 'wan0', rng.choice((80, 443, 443)), True)
            if rng.random() < 0.3:
                dst, port = rng.choice((('10.20.40.50', 5432), ('10.20.40.10', 22), ('10.20.60.15', 80), ('10.20.30.5', 445), ('10.20.40.10', 9100)))
                R.flow(at(day, 9, 16), pid, '10.20.50.20', mac('guest'), 'guest0', dst, zone_of(dst)[0], port, False, tries=rng.randint(2, 4))
        for _ in range(rng.randint(2, 8)):
            dst, port = rng.choice((('10.20.40.10', 22), ('10.20.40.10', 23), ('10.20.40.10', 3389), ('10.20.40.10', 80), ('10.20.40.50', 5432), ('10.20.40.10', 443)))
            R.flow(at(day, 0, 24), pid, '198.51.100.%d' % rng.randint(100, 250), mac('inet'), 'wan0', dst, zone_of(dst)[0], port, False, tries=rng.randint(1, 2), ttl=rng.randint(44, 56))
        if work and rng.random() < 0.15:
            name, m = rng.choice(stations[1:] + stations[:1])
            R.flow(at(day, 9, 17), pid, lease[name], m, 'br30', '10.20.60.15', 'instr0', 80, False, tries=3)
    R.lines.sort(key=lambda x: (x[0], x[1]))
    return R, info, stations


def write_archives(hosts, anchor, days):
    """Write one file per sending host per day (B2 wrote the router's only; same name pattern)."""
    out = os.path.join(LOGS, ARCH_IN.lstrip('/'))
    os.makedirs(out, exist_ok=True)
    first = anchor - dt.timedelta(days=days)
    written = []
    for host, lines in sorted(hosts.items()):
        files = {}
        for when, line in lines:
            files.setdefault(when.strftime('%Y%m%d'), []).append(line)
        for i in range(days):
            key = (first + dt.timedelta(days=i)).strftime('%Y%m%d')
            p = os.path.join(out, '%s-%s.log' % (host, key))
            with open(p, 'w', encoding='utf-8', newline='') as f:
                f.write('# Northstar range: synthetic lab history (range-history.py), not real traffic.\n')
                for line in files.get(key, []):
                    f.write(line + '\n')
            written.append(p)
    subprocess.run(['chroot', LOGS, 'sh', '-c', 'chown -R syslog:adm %s && chmod 750 %s && chmod 640 %s/*' % (ARCH_IN, ARCH_IN, ARCH_IN)], check=True)
    return written


# ---------------------------------------------------------------- 3. other hosts' past (build B3)
PORTAL, NS1, ADMIP = '10.20.40.10', '10.20.30.65', '10.20.30.5'
LINE_RE = re.compile(r'^(\S+) rtr ulogd\[(\d+)\]: northstar-(new|drop)  IN=(\S+) OUT=(\S+) MAC=(\S+) SRC=(\S+) DST=(\S+) .* DPT=(\d+) ')
REPORT_LOG = H + '/portal/root/var/lib/northstar-report/report.log'
DRIFT_DESC = 'config-drift.service - Nightly config drift check of portal (automation, config repo README)'
REPORT_DESC = 'northstar-report.service - Northstar research report'


def keyfp(path):
    r = subprocess.run(['ssh-keygen', '-lf', path], capture_output=True, text=True)
    if r.returncode:
        die('cannot read key ' + path)
    return r.stdout.split()[1]


class Sshd:
    """portal's sshd lines for one key login (the format of a live login, b3 dev0 sample)."""

    def __init__(self, rng):
        self.rng = rng
        self.pid = rng.randint(900, 2400)

    def session(self, out, t, user, src, fp, length):
        r = self.rng
        self.pid += r.randint(3, 40)
        p = self.pid
        c = p + r.randint(5, 12)
        port = r.randint(32768, 60999)
        uid = 0 if user == 'root' else 1000
        s = t.isoformat()
        out.append((t, '%s portal sshd[%d]: Accepted publickey for %s from %s port %d ssh2: ED25519 %s' % (s, p, user, src, port, fp)))
        out.append((t, '%s portal sshd[%d]: pam_unix(sshd:session): session opened for user %s(uid=%d) by %s(uid=0)' % (s, p, user, uid, user)))
        out.append((t, '%s portal sshd[%d]: pam_env(sshd:session): Unable to open env file: /etc/default/locale' % (s, p)))
        e = t + dt.timedelta(seconds=length)
        s = e.isoformat()
        out.append((e, '%s portal sshd[%d]: Received disconnect from %s port %d:11: disconnected by user' % (s, c, src, port)))
        out.append((e, '%s portal sshd[%d]: Disconnected from user %s %s port %d' % (s, c, user, src, port)))
        out.append((e, '%s portal sshd[%d]: pam_unix(sshd:session): session closed for user %s' % (s, p, user)))
        self.pid = c


def build_hosts(rng, R, info, ftimes, anchor, days, tz, fp_adm, fp_drift):
    first = anchor - dt.timedelta(days=days)
    start = dt.datetime(first.year, first.month, first.day, tzinfo=tz)
    end = dt.datetime(anchor.year, anchor.month, anchor.day, tzinfo=tz)
    rtr, portal, ns1, adm, report = [], [], [], [], []
    web80 = rng.randint(48, 60)
    web443, coll = web80 - 1, web80 + rng.randint(1, 4)
    sshd = Sshd(rng)
    beats, by_src, sess = [], {}, []
    for when, line in R.lines:
        m = LINE_RE.match(line)
        if not m or m.group(3) != 'new':
            continue
        src, dst, port, iif = m.group(7), m.group(8), int(m.group(9)), m.group(4)
        if iif == 'br30':
            by_src.setdefault((when.date(), src), []).append(when)
        if dst != PORTAL:
            continue
        if iif == 'br30' and port in (80, 443):
            tw = when + dt.timedelta(seconds=rng.randint(0, 1))
            stamp = tw.strftime('%d/%b/%Y %H:%M:%S')
            k = rng.random()
            path, code = ('/', 200) if k < 0.7 else (('/index.html', 200) if k < 0.95 else ('/favicon.ico', 404))
            pid = web80 if port == 80 else web443
            if code == 404:
                portal.append((tw, '%s portal python3[%d]: %s - - [%s] code 404, message File not found' % (tw.isoformat(), pid, src, stamp)))
            portal.append((tw, '%s portal python3[%d]: %s - - [%s] "GET %s HTTP/1.1" %d -' % (tw.isoformat(), pid, src, stamp, path, code)))
            if rng.random() < 0.6:
                q = 'www.lab.test.' if rng.random() < 0.3 else 'portal.lab.test.'
                tq = when - dt.timedelta(seconds=rng.randint(1, 2))
                for qt in ('A', 'AAAA'):
                    ns1.append((tq, '%s ns1 dnsd: %s query %s %s from %s rcode=0' % (tq.isoformat(), tq.strftime('%Y-%m-%dT%H:%M:%S%z'), q, qt, src)))
        elif port == 22 and src == ADMIP:
            sess.append((when + dt.timedelta(seconds=1), fp_adm, rng.randint(60, 3600)))
        elif port == 9100:
            beats.append(when)
    # the nightly drift check (adm 02:30): adm's systemd and result lines, the router's new line, portal's login
    R2 = Rtr(rng)
    pid_of = {x['day']: x['pid'] for x in info}
    for x in info:
        d = x['day']
        t = dt.datetime(d.year, d.month, d.day, 2, 30, rng.randint(0, 1), tzinfo=tz)
        if 'drift' not in ftimes or t < ftimes['drift']:
            continue
        adm.append((t, '%s adm systemd[1]: Starting %s...' % (t.isoformat(), DRIFT_DESC)))
        R2.flow(t, pid_of[d], ADMIP, mac('adm'), 'br30', PORTAL, 'br40', 22, True)
        sess.append((t, fp_drift, 1))
        e = t + dt.timedelta(seconds=1)
        adm.append((e, '%s adm config-drift: portal: unit files match the config repo' % e.isoformat()))
        adm.append((e, '%s adm systemd[1]: config-drift.service: Deactivated successfully.' % e.isoformat()))
        adm.append((e, '%s adm systemd[1]: Finished %s.' % (e.isoformat(), DRIFT_DESC)))
    rtr += R2.lines
    for t, fp, length in sorted(sess):   # in time order, so sshd's pids only grow
        sshd.session(portal, t, 'itadmin', ADMIP, fp, length)
    # DHCP: each active workstation gets OFFER and ACK before its first connection, then ACK every half hour
    for x in info:
        dpid = max(2, x['pid'] - rng.randint(3, 6))
        for name in x['active']:
            ip = x['lease'][name]
            times = sorted(by_src.get((x['day'], ip), []))
            if not times:
                continue
            t = times[0] - dt.timedelta(seconds=rng.randint(30, 300))
            for ev in ('OFFER', 'ACK'):
                for fmt in ('%s rtr busybox[%d]: udhcpd: sending %s to %s', '%s rtr udhcpd[%d]: sending %s to %s'):
                    rtr.append((t, fmt % (t.isoformat(), dpid, ev, ip)))
                t += dt.timedelta(seconds=1)
            while True:
                t += dt.timedelta(seconds=1800 + rng.randint(-60, 60))
                if t > times[-1]:
                    break
                for fmt in ('%s rtr busybox[%d]: udhcpd: sending %s to %s', '%s rtr udhcpd[%d]: sending %s to %s'):
                    rtr.append((t, fmt % (t.isoformat(), dpid, 'ACK', ip)))
    # the collector's heartbeat every minute; its count follows the instrument's connections
    beats.sort()
    base = rng.randint(1500, 4000)
    t = start + dt.timedelta(seconds=rng.randint(0, 59))
    while t < end:
        n = base + bisect.bisect_right(beats, t)
        portal.append((t, '%s portal northstar-collector[%d]: heartbeat interval=60s connections=%d' % (t.isoformat(), coll, n)))
        t += dt.timedelta(seconds=60 + (1 if rng.random() < 0.03 else 0))
    # Mission 3's report job (every two to two and a half minutes): portal's systemd lines and its report.log lines
    fix = ftimes.get('report')
    t = start + dt.timedelta(seconds=rng.randint(0, 119))
    while t < end:
        s = t.isoformat()
        portal.append((t, '%s portal systemd[1]: Starting %s...' % (s, REPORT_DESC)))
        portal.append((t, '%s portal systemd[1]: northstar-report.service: Deactivated successfully.' % s))
        portal.append((t, '%s portal systemd[1]: Finished %s.' % (s, REPORT_DESC)))
        who = 'root' if fix and t < fix else 'northstar-report'
        report.append('%s report generated by %s' % (t.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'), who))
        t += dt.timedelta(seconds=120 + rng.randint(0, 30))
    for lst in (rtr, portal, ns1, adm):
        lst.sort(key=lambda z: z[0])
    return {'rtr': rtr, PORTAL: portal, NS1: ns1, ADMIP: adm}, report


def prepend_report(lines):
    if not os.path.isfile(REPORT_LOG):
        die('no report.log on portal (range-up runs Mission 3 there)')
    now = open(REPORT_LOG, encoding='utf-8').read()
    with open(REPORT_LOG, 'r+', encoding='utf-8', newline='') as f:   # in place: owner and mode stay the report account's
        f.seek(0)
        f.write(''.join(x + '\n' for x in lines) + now)
        f.truncate()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--seed', type=int, required=True)
    ap.add_argument('--anchor', help='YYYY-MM-DD, the range day (default: today in the distro)')
    ap.add_argument('--days', type=int, default=21)
    a = ap.parse_args()
    if os.geteuid() != 0:
        die('run as root')
    if not os.path.exists('/etc/northstar-throwaway'):
        die('not the throwaway distro')
    if not os.path.isdir(G) or not os.path.isdir(LOGS + '/var/log/remote'):
        die('range not up (run range-up.sh first)')
    off = dt.datetime.now().astimezone().utcoffset()
    tz = dt.timezone(off)
    anchor = dt.date.fromisoformat(a.anchor) if a.anchor else dt.date.today()
    print('history: anchor %s, %d days of logs, UTC offset %s' % (anchor, a.days, dt.datetime.now(tz).strftime('%z')))
    register, log, ftimes = build_repo(random.Random('repo-%d' % a.seed), anchor, tz)
    print('config repo: %d commits, %d tickets in CHANGES.jsonl (%s to %s)' % (len(log.splitlines()), len(register), register[0]['id'], register[-1]['id']))
    print(log.rstrip())
    R, info, _stations = build_logs(random.Random('logs-%d' % a.seed), anchor, a.days, tz)
    kdir = ADM + '/home/itadmin/.ssh/'
    fp_adm, fp_drift = keyfp(kdir + 'id_ed25519.pub'), keyfp(kdir + 'config_drift.pub')
    hosts, report = build_hosts(random.Random('hosts-%d' % a.seed), R, info, ftimes, anchor, a.days, tz, fp_adm, fp_drift)
    rtr = sorted(R.lines + hosts.pop('rtr'), key=lambda x: (x[0], x[1]))   # B2's sort, so B2's router lines keep their order
    hosts[RTR] = rtr
    files = write_archives(hosts, anchor, a.days)
    prepend_report(report)
    n = len(R.lines)
    print('logs: %d archive files for %d hosts; router: %d firewall lines (as B2) and %d DHCP and automation lines; %s'
          % (len(files), len(hosts), n, len(rtr) - n, ', '.join('%s %d lines' % (k, len(v)) for k, v in sorted(hosts.items()) if k != RTR)))
    print('portal report.log: %d past lines prepended (root until %s, then the report account)' % (len(report), ftimes.get('report')))
    pubs = [open(kdir + f, encoding='utf-8').read().split()[1] for f in ('id_ed25519.pub', 'config_drift.pub')]
    fresh = [(fp_adm, '<FP-ITADMIN>'), (fp_drift, '<FP-AUTOMATION>'), (pubs[0], '<KEY-ITADMIN>'), (pubs[1], '<KEY-AUTOMATION>')]

    def norm(b):
        s = b.decode('utf-8')
        for raw, ph in fresh:
            s = s.replace(raw, ph)
        return s.encode('utf-8')
    h, hr = hashlib.sha256(), hashlib.sha256()
    for p in sorted(files):
        b = open(p, 'rb').read()
        hr.update(b)
        h.update(norm(b))
    rep_hist = ''.join(x + '\n' for x in report).encode()
    h.update(rep_hist)
    hr.update(rep_hist)
    git = ['chroot', ADM, 'git', '-c', 'safe.directory=*', '-C', REPO_IN]
    head = subprocess.run(git + ['rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
    patch = subprocess.run(git + ['log', '-p', '--format=%an %ae %ad %s%n%b', '--date=iso'], capture_output=True).stdout
    patch = b''.join(x for x in patch.splitlines(True) if not x.startswith(b'index '))   # blob hashes: they follow the fresh keys
    print('HISTORY FINGERPRINT: repo %s, archives %s' % (hashlib.sha256(norm(patch)).hexdigest()[:16], h.hexdigest()[:16]))
    print('HISTORY RAW (fresh keys of this range-up in place): repo HEAD %s, archives %s' % (head[:16], hr.hexdigest()[:16]))

if __name__ == '__main__':
    main()

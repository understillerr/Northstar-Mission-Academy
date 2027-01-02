#!/usr/bin/env python3
"""Northstar Mission 18. Made-up findings, assets, controls and update bundles; no real CVEs.
Python standard library only. Everything happens in files under the --out directory.
  make  --seed N --out state        generate a case
  apply HOSTDIR BUNDLE              install a bundle on one fleet host (no digest check)
  health HOSTDIR                    run the host's health check
  probe STATE HOSTDIR               local version check for the advisory's vulnerability
  rollback HOSTDIR                  restore the host's backup
  check STATE ANSWER                grade answer.json, the fleet state and fleet/actions.log
make also writes the rollout host's web log, so that you can check whether the flaw was used.
apply, health and rollback append one numbered line each to STATE/fleet/actions.log.
"""
import argparse
import hashlib
import json
from datetime import date, datetime, timedelta
from pathlib import Path
import random
import sys

AS_OF = date(2026, 11, 20)
POLICY = {
    'as_of': AS_OF.isoformat(),
    'exploited': 'catalog listed or exploitation is active',
    'exposure': 'breadth-first search from "internet" over edges.json; an asset with no edges at all is unknown and treated as exposed',
    'controls': 'count a control only if verified is non-empty and expires on or after as_of',
    'tiers': ['P1: exploited, exposed, total impact',
              'P2: exposed and (exploited or automatable yes)',
              'P2: exposed, total impact, high mission',
              'P3: exploited or total impact',
              'P4: everything else'],
    'order': 'priority, then higher CVSS first',
    'days': {'P1': 2, 'P2': 7, 'P3': 30, 'P4': 90},
}
NAMES = ['portal01', 'wiki01', 'lims01', 'files02', 'db01', 'archive01', 'report02', 'build01']
COMPONENTS = ['portal-app', 'wiki-engine', 'lims-web']


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def load(path):
    return json.loads(Path(path).read_text())


def stamp(when):
    return when.strftime('%Y-%m-%dT%H:%M:%SZ')


def web_log(seed, host):
    """The rollout host's made-up web log and exposure record. It has its own random generator, so the
    rest of a seed's case is the same as before this log was added."""
    rng = random.Random('use-%d' % seed)
    wanted = ['no trace found', 'not knowable', 'used'][seed // 4 % 3]
    since = datetime(2026, 10, 26, 9) + timedelta(hours=rng.randrange(72))     # the vulnerable version goes live
    end = datetime(2026, 11, 20)
    start = since + timedelta(days=rng.randrange(8, 13)) if wanted == 'not knowable' else since - timedelta(hours=20)
    rows, when = [], start
    while when < end:
        path = rng.choice(['/', '/help', '/static/app.css', '/render?page=home', '/render?page=news'])
        rows.append((when, '10.20.30.%d' % rng.randrange(11, 60), 'GET ' + path, 200))
        when += timedelta(minutes=rng.randrange(150, 420), seconds=rng.randrange(60))
    window = int((end - max(start, since)).total_seconds()) - 90000
    first = max(start, since) + timedelta(seconds=rng.randrange(7200, window // 2))
    attack = 'GET /render?page=%24%7Brun%3A' + rng.choice(['id', 'whoami', 'hostname']) + '%7D'
    rows.append((first, '203.0.113.%d' % rng.randrange(150, 170), attack, 403))     # refused by a filter
    if wanted == 'used':
        for hours in (rng.randrange(5, 20), rng.randrange(20, 24)):
            rows.append((first + timedelta(hours=hours, seconds=rng.randrange(60)), '198.51.100.%d' % rng.randrange(150, 170),
                         attack.replace('run', 'RUN'), 200))
    text = ''.join('%s %s "%s" %d\n' % (stamp(w), ip, req, code) for w, ip, req, code in sorted(rows))
    return text, dict(asset=host, vulnerable_since=stamp(since), exposed_until=stamp(end), log='logs/%s-web.log' % host,
                      sign='a request for /render whose page value, once decoded, starts with ${run: in upper or lower case',
                      success='the flaw was used if such a request was answered 200; a 403 means the filter refused it')


def make(seed, out):
    out = out.resolve()
    if out.exists():
        sys.exit('%s already exists: move it aside or choose another --out folder' % out.name)
    out.mkdir(parents=True, exist_ok=False)
    rng = random.Random(seed)
    front, behind, inner = rng.sample(NAMES, 3)
    outcome = ['ok', 'bad-digest', 'ok', 'health-fail'][seed % 4]
    unknown = seed % 3 == 0
    control_valid = seed % 2 == 1
    ids = ['F1', 'F2', 'F3']
    rng.shuffle(ids)
    vulns = ['NSV-2026-%04d' % rng.randrange(1000, 9999) for _ in range(3)]
    findings = [
        dict(id=ids[0], asset=front, vuln=vulns[0], exploitation='active', automatable='yes',
             impact='total', cvss=round(rng.uniform(7.0, 8.4), 1), catalog=True),
        dict(id=ids[1], asset=behind, vuln=vulns[1], exploitation='none', automatable='no',
             impact='total', cvss=round(rng.uniform(5.5, 6.9), 1), catalog=False),
        dict(id=ids[2], asset=inner, vuln=vulns[2], exploitation='poc' if unknown else 'active',
             automatable='yes' if unknown else 'no', impact='total',
             cvss=round(rng.uniform(8.6, 9.8), 1), catalog=not unknown),
    ]
    findings.sort(key=lambda f: f['id'])
    assets = {front: dict(owner='jdoe', mission='high'), behind: dict(owner='jdoe', mission='high'),
              inner: dict(owner='jdoe', mission='low')}
    edges = [dict(id='E1', frm='internet', to=front, basis='external probe'),
             dict(id='E2', frm=front, to=behind, basis='application connection'),
             dict(id='E3', frm='bastion', to=behind, basis='admin path')]
    if not unknown:
        edges.append(dict(id='E4', frm='corp-lan', to=inner, basis='internal probe'))
    edges = [{'id': e['id'], 'from': e['frm'], 'to': e['to'], 'basis': e['basis']} for e in edges]
    expiry = AS_OF + timedelta(days=10) if control_valid else AS_OF - timedelta(days=3)
    controls = [
        dict(id='C1', finding=ids[0], action='%s reachable only through the VPN' % front,
             removes='E1', owner='jdoe', verified='', expires=(AS_OF + timedelta(days=14)).isoformat()),
        dict(id='C2', finding=ids[1], action='block %s to %s' % (front, behind), removes='E2',
             owner='jdoe', verified='%s internal probe: port filtered' % (AS_OF - timedelta(days=5)),
             expires=expiry.isoformat()),
    ]
    rng.shuffle(controls)
    component = rng.choice(COMPONENTS)
    old = '4.%d.%d' % (rng.randrange(1, 6), rng.randrange(0, 5))
    new = old[:-1] + str(int(old[-1]) + 1)
    bundle = dict(component=component, version=new, requires_config=2, fixes=[vulns[0]])
    good = (json.dumps(bundle, sort_keys=True) + '\n').encode()
    (out / 'updates').mkdir()
    name = '%s-%s.json' % (component, new)
    data = good
    if outcome == 'bad-digest':
        bundle['note'] = 'repacked by mirror'
        data = (json.dumps(bundle, sort_keys=True) + '\n').encode()
    (out / 'updates' / name).write_bytes(data)
    write_json(out / 'advisory.json', dict(vuln=vulns[0], component=component, fixed_in=new,
                                           bundle=name, sha256=sha(good)))
    config = 1 if outcome == 'health-fail' else 2
    for ring, host in (('staging', front + '-stg'), ('prod', front)):
        (out / 'fleet' / ring / host).mkdir(parents=True)
        write_json(out / 'fleet' / ring / host / 'component.json',
                   dict(component=component, version=old, config_version=config, requires_config=1))
    write_json(out / 'findings.json', findings)
    write_json(out / 'assets.json', assets)
    write_json(out / 'edges.json', edges)
    write_json(out / 'controls.json', controls)
    write_json(out / 'policy.json', POLICY)
    text, exposed = web_log(seed, front)
    (out / 'logs').mkdir()
    (out / exposed['log']).write_text(text)
    write_json(out / 'exposure.json', exposed)
    fixed = ['advisory.json', 'assets.json', 'controls.json', 'edges.json', 'findings.json',
             'policy.json', 'updates/' + name, 'exposure.json', exposed['log']]
    fleet = sorted(p.relative_to(out).as_posix() for p in out.glob('fleet/*/*/component.json'))
    write_json(out / 'manifest.json', dict(files={f: sha((out / f).read_bytes()) for f in fixed},
                                           fleet_baseline={f: sha((out / f).read_bytes()) for f in fleet}))
    print('Generated seed %d case in %s' % (seed, out.name))
    print('Findings: %s | rollout hosts: %s-stg, %s' % (', '.join(f['id'] for f in findings), front, front))


def record(hostdir, action, result):
    """Append one line to fleet/actions.log: step number, action, ring, host, result."""
    host = Path(hostdir).resolve()
    log = host.parent.parent / 'actions.log'
    step = len(log.read_text().splitlines()) + 1 if log.exists() else 1
    with log.open('a') as f:
        f.write('%d %s %s %s %s\n' % (step, action, host.parent.name, host.name, result))


def host_file(hostdir):
    path = Path(hostdir) / 'component.json'
    if 'fleet' not in Path(hostdir).resolve().parts or not path.exists():
        sys.exit('not a fleet host directory: %s' % hostdir)
    return path


def apply(hostdir, bundle_path):
    path = host_file(hostdir)
    bundle, host = load(bundle_path), load(path)
    if bundle['component'] != host['component']:
        sys.exit('bundle is for %s, host runs %s' % (bundle['component'], host['component']))
    backup = path.with_name('component.json.bak')
    if not backup.exists():
        backup.write_bytes(path.read_bytes())
    host.update(version=bundle['version'], requires_config=bundle['requires_config'])
    write_json(path, host)
    record(hostdir, 'apply', 'sha256=' + sha(Path(bundle_path).read_bytes()))
    print('Installed %s %s on %s (backup kept)' % (bundle['component'], bundle['version'], Path(hostdir).name))


def health(hostdir):
    host = load(host_file(hostdir))
    if host['config_version'] < host['requires_config']:
        print('HEALTH FAIL %s: version %s requires config v%d, host has v%d' % (
            Path(hostdir).name, host['version'], host['requires_config'], host['config_version']))
        record(hostdir, 'health', 'fail')
        return 1
    record(hostdir, 'health', 'ok')
    print('HEALTH OK %s: %s %s' % (Path(hostdir).name, host['component'], host['version']))
    return 0


def vkey(v):
    return tuple(int(x) for x in v.split('.'))


def probe(state, hostdir):
    advisory, host = load(Path(state) / 'advisory.json'), load(host_file(hostdir))
    found = vkey(host['version']) < vkey(advisory['fixed_in'])
    print('%s %s on %s (local version check, coverage ok, version %s)' % (
        advisory['vuln'], 'DETECTED' if found else 'not detected', Path(hostdir).name, host['version']))


def rollback(hostdir):
    path = host_file(hostdir)
    backup = path.with_name('component.json.bak')
    if not backup.exists():
        sys.exit('no backup on %s' % hostdir)
    path.write_bytes(backup.read_bytes())
    record(hostdir, 'rollback', 'restored')
    print('Restored backup on %s' % Path(hostdir).name)


def use_expected(state):
    """What the web log says about use of the flaw: used, no trace found, or not knowable."""
    record = load(Path(state) / 'exposure.json')
    rows = [line.split() for line in (Path(state) / record['log']).read_text().splitlines()]
    hits = [r[0] for r in rows if r[-1] == '200' and '?page=%24%7brun%3a' in r[3].lower() and r[0] >= record['vulnerable_since']]
    result = 'used' if hits else 'no trace found' if rows[0][0] <= record['vulnerable_since'] else 'not knowable'
    return dict(result=result, first_use=hits[0] if hits else None, log_from=rows[0][0])


def expected(state):
    state = Path(state)
    findings, assets = load(state / 'findings.json'), load(state / 'assets.json')
    edges, controls = load(state / 'edges.json'), load(state / 'controls.json')
    counted = sorted(c['id'] for c in controls if c['verified'] and date.fromisoformat(c['expires']) >= AS_OF)
    removed = {c['removes'] for c in controls if c['id'] in counted}
    live = [e for e in edges if e['id'] not in removed]
    reach, queue = {'internet'}, ['internet']
    while queue:
        node = queue.pop(0)
        for e in live:
            if e['from'] == node and e['to'] not in reach:
                reach.add(e['to'])
                queue.append(e['to'])
    exposure, priority = {}, {}
    for f in findings:
        a = f['asset']
        if a in reach:
            exposure[f['id']] = 'public' if any(e['from'] == 'internet' and e['to'] == a for e in live) else 'path'
        elif any(e['to'] == a for e in live):
            exposure[f['id']] = 'internal'
        else:
            exposure[f['id']] = 'unknown'
        exposed = exposure[f['id']] != 'internal'
        exploited = f['catalog'] or f['exploitation'] == 'active'
        if exploited and exposed and f['impact'] == 'total':
            p = 'P1'
        elif exposed and (exploited or f['automatable'] == 'yes'):
            p = 'P2'
        elif exposed and f['impact'] == 'total' and assets[a]['mission'] == 'high':
            p = 'P2'
        elif exploited or f['impact'] == 'total':
            p = 'P3'
        else:
            p = 'P4'
        priority[f['id']] = p
    order = sorted(priority, key=lambda k: (priority[k], -next(f['cvss'] for f in findings if f['id'] == k)))
    advisory = load(state / 'advisory.json')
    digest = sha((state / 'updates' / advisory['bundle']).read_bytes())
    target = next(f['id'] for f in findings if f['vuln'] == advisory['vuln'])
    host = load(next((state / 'fleet' / 'prod').iterdir()) / 'component.json.bak'
                if list((state / 'fleet' / 'prod').glob('*/component.json.bak'))
                else next((state / 'fleet' / 'prod').iterdir()) / 'component.json')
    matches = digest == advisory['sha256']
    if not matches:
        rollout = {'staging': 'not run', 'prod': 'not run'}
    elif host['config_version'] < 2:
        rollout = {'staging': 'fail', 'prod': 'not run'}
    else:
        rollout = {'staging': 'pass', 'prod': 'pass'}
    closure = {target: 'closed' if rollout['prod'] == 'pass' else 'not closed'}
    return dict(priorities=priority, exposure=exposure, order=order, controls_counted=counted,
                bundle={'sha256': digest, 'matches_advisory': matches}, rollout=rollout,
                closure=closure), advisory


def check(state, answer_path):
    state = Path(state)
    manifest = load(state / 'manifest.json')
    for name, digest in manifest['files'].items():
        if sha((state / name).read_bytes()) != digest:
            sys.exit('FAIL: supplied file changed: ' + name)
    want, advisory = expected(state)
    got = load(answer_path)
    problems = []
    for key in ('priorities', 'exposure', 'order', 'controls_counted', 'bundle', 'rollout', 'closure'):
        if got.get(key) != want[key]:
            problems.append(key)
    if 'exposure.json' in manifest['files'] and got.get('use_check') != use_expected(state):     # a case made before the log existed has none
        problems.append('use_check')
    for rel, base in manifest['fleet_baseline'].items():
        path = state / rel
        ring = rel.split('/')[1]
        changed = sha(path.read_bytes()) != base
        installed = load(path)['version'] == advisory['fixed_in']
        if want['rollout'][ring] == 'not run' and changed:
            problems.append('fleet: %s changed but its ring should not have run' % rel)
        if want['rollout'][ring] == 'fail' and changed:
            problems.append('fleet: %s failed its gate and was not rolled back' % rel)
        if want['rollout'][ring] == 'pass' and not (installed and path.with_name('component.json.bak').exists()):
            problems.append('fleet: %s is not on %s with a backup' % (rel, advisory['fixed_in']))
    log = state / 'fleet' / 'actions.log'
    actions = [line.split() for line in log.read_text().splitlines()] if log.exists() else []
    staging = None
    for parts in actions:
        if len(parts) != 5:
            problems.append('actions.log: unreadable line')
            continue
        step, action, ring, host, result = parts
        if action == 'apply' and result != 'sha256=' + advisory['sha256']:
            problems.append('actions.log: step %s installed a bundle that does not match the advisory' % step)
        if ring == 'staging':
            if action == 'apply':
                staging = 'installed'
            elif action == 'health' and staging == 'installed':
                staging = 'passed' if result == 'ok' else 'failed'
            elif action == 'rollback':
                staging = None
        elif action == 'apply' and staging != 'passed':
            problems.append('actions.log: step %s installed on production before staging passed its health check' % step)
    for ring, result in want['rollout'].items():
        if result != 'not run' and not any(p[1:3] == ['apply', ring] for p in actions if len(p) == 5):
            problems.append('actions.log: no apply recorded on %s' % ring)
    if problems:
        print('FAIL: ' + '; '.join(problems))
        sys.exit(1)
    print('PASS: priorities, exposure, order, controls, bundle digest, rollout, fleet state and closure'
          + (', use check' if 'exposure.json' in manifest['files'] else ''))
    print('Manual review still required: report reasoning, exception or escalation note, and limits')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='cmd', required=True)
    m = sub.add_parser('make')
    m.add_argument('--seed', type=int, required=True)
    m.add_argument('--out', type=Path, required=True)
    a = sub.add_parser('apply')
    a.add_argument('hostdir')
    a.add_argument('bundle')
    for name in ('health', 'rollback'):
        sub.add_parser(name).add_argument('hostdir')
    p = sub.add_parser('probe')
    p.add_argument('state')
    p.add_argument('hostdir')
    c = sub.add_parser('check')
    c.add_argument('state')
    c.add_argument('answer')
    args = parser.parse_args()
    if args.cmd == 'make':
        make(args.seed, args.out)
    elif args.cmd == 'apply':
        apply(args.hostdir, args.bundle)
    elif args.cmd == 'health':
        sys.exit(health(args.hostdir))
    elif args.cmd == 'probe':
        probe(args.state, args.hostdir)
    elif args.cmd == 'rollback':
        rollback(args.hostdir)
    else:
        try:
            check(args.state, args.answer)
        except (OSError, ValueError, LookupError, TypeError, AttributeError, StopIteration) as err:
            sys.exit('FAIL: cannot grade (%s: %s). answer.json must be one JSON object shaped like the '
                     'schema, and the state folder must hold every file make wrote' % (type(err).__name__, err))


if __name__ == '__main__':
    main()

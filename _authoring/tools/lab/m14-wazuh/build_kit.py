#!/usr/bin/env python3
"""Builds Lab_Toolkit/Module14/14-07-wazuh-data.zip for Lessons 14.7 and 14.8 and Mission 14.

The files come from a run of docker/all.sh; nothing is generated here. The same run folder always gives the same
ZIP bytes. Stops when a file holds something that must not be published.
Usage: build_kit.py RUN_FOLDER COURSE_FOLDER
"""
import hashlib, json, os, re, sys, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
STAMP = (2027, 1, 1, 12, 0, 0)
NETS = re.compile(r'127\.|192\.168\.56\.|10\.|198\.51\.100\.|203\.0\.113\.|192\.0\.2\.|0\.0\.0\.0|255\.255\.255\.255')
SECRET = re.compile(r'PRIVATE KEY|BEGIN CERTIFICATE|<api_key>|<key>|authd\.pass|client\.keys\b.*[0-9a-f]{40}|Bearer |eyJ[A-Za-z0-9_-]{20}'
                    r'|(?<![\w/-])\d\d\d nslab-wsl any [0-9a-f]{64}|-fc-v\d|agent.?proxy|https?_proxy|[\w.]+@(?!example)[\w-]+\.(?:com|net|org)\b', re.I)
# version numbers that look like addresses: in paths that Nmap's http-enum asks for, and a CIS section number
VERSIONS = {'2.8.0.1', '2.8.0.2', '2.8.0.3', '2.8.0.4', '8.1.375.2', '2.4.1.2'}


def problems(name, text):
    """What must not be published in one file of the pack."""
    bad = {m.group(0)[:60] for m in SECRET.finditer(text)}
    bad |= {ip for ip in re.findall(r'(?<![\d.\w])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.\w])', text) if not NETS.match(ip) and ip not in VERSIONS}
    return ['%s: %s' % (name, b) for b in sorted(bad)]


def collect(run):
    def read(*parts):
        with open(os.path.join(run, *parts), 'rb') as f:
            return f.read()
    def mine(name):
        with open(os.path.join(HERE, 'files', name), 'rb') as f:
            return f.read()
    files = {'README.txt': mine('README.txt'), '14-07/try_rules.py': mine('try_rules.py')}
    for n in ('alerts.json', 'T0', 'T1', 'T2', 'T3', 'T4', 'test.log', 'spray.log', 'nsportal_decoders.xml', 'suricata_rules.xml', 'suri/eve.json'):
        files['14-07/' + n] = read('out', 'm14depth', *n.split('/'))
    files['14-07/nsportal_rules.xml'] = read('cmp', 'rules-broken.xml')
    for name, src in (('logtest-test-before.txt', 'real-rules-broken.xml-test.log.txt'), ('logtest-test-after.txt', 'real-nsportal_rules.xml-test.log.txt'),
                      ('logtest-spray.txt', 'real-nsportal_rules.xml-spray.log.txt'), ('logtest-spray-by-user.txt', 'real-rules-by-user.xml-spray.log.txt')):
        files['14-07/' + name] = read('cmp', src)
    log = read('out', 'agent-ossec.log').decode().splitlines(True)
    files['14-07/agent-ossec.log'] = ''.join(l for l in log if 'Version detected' not in l).encode()
    files['14-07/access.log'] = read('out', 'access.log')
    files['14-07/sca.json'] = read('out', 'sca', 'before-sca.json')
    files['14-07/sca-failed.json'] = read('out', 'sca', 'before-failed.json')
    changed = [l for l in read('out', 'sca', 'after-alerts.json').decode().splitlines(True) if json.loads(l)['rule']['id'] in ('19010', '19011')]
    files['14-07/sca-alerts.json'] = ''.join(changed).encode()
    for n in ('alerts.json', 'T0', 'T4', 'T5', 'hook.log'):
        files['14-08/' + n] = read('out', 'm14resp', n)
    files['14-08/active-responses.log'] = read('out', 'active-responses.log')
    files['14-08/remove-threat.sh'] = read('out', 'remove-threat.sh')
    for seed in range(100, 110):
        # the agent's reports on responses from the 14.8 blocks, run just before, came in during these runs: not the Mission's
        files['mission-14/alerts-%d.json' % seed] = ''.join(
            l for l in read('out', 'm14', str(seed), 'alerts.json').decode().splitlines(True)
            if json.loads(l)['location'] != '/var/ossec/logs/active-responses.log').encode()
    files['SHA256SUMS'] = ''.join('%s  %s\n' % (hashlib.sha256(files[n]).hexdigest(), n) for n in sorted(files)).encode()
    return files


def main(run, course):
    files = collect(run)
    bad = [p for n in sorted(files) for p in problems(n, files[n].decode('utf-8'))]
    if bad:
        sys.exit('not published:\n' + '\n'.join(bad))
    out = os.path.join(course, 'Lab_Toolkit', 'Module14', '14-07-wazuh-data.zip')
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name in sorted(files):
            info = zipfile.ZipInfo(name, STAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o755 if name.endswith('.sh') else 0o644) << 16
            z.writestr(info, files[name])
    with open(out, 'rb') as f:
        print('%s  %s (%d files, %d bytes)' % (hashlib.sha256(f.read()).hexdigest(), out, len(files), os.path.getsize(out)))


if __name__ == '__main__':
    main(*sys.argv[1:])

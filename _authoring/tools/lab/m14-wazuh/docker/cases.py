#!/usr/bin/env python3
"""Asks the real wazuh-logtest about variants of the portal's decoders and rules, for the test of try_rules.py.

cases.py CONTAINER PACK_14-07_FOLDER OUT.json    (CONTAINER runs wazuh/wazuh-manager:4.14.10)
Each case is a list of edits [file, old, new] and a log. The answer is what the server gave: one [rule, level,
description] per line, null for a line with no rule, or the text of its refusal to load the file. wazuh-logtest counts a frequency
rule's seconds from when a line arrives, so the lines of a case named "in real time" are sent at the times they carry."""
import json, os, re, subprocess, sys, time

def line(text, stamp='Dec  3 07:00:00'): return '%s portal01 nsportal[2211]: %s\n' % (stamp, text)
def at(s): return 'Dec  3 07:%02d:%02d' % divmod(s, 60)
def rows(*numbers, user='jlee'):
    return ''.join(line('admin action=export_users user=%s src=198.51.100.77 rows=%s' % (user, n), at(i)) for i, n in enumerate(numbers))
def fails(n, step=1, users=('jlee',), sources=('203.0.113.9',), result='fail', start=0):
    return ''.join(line('auth result=%s user=%s src=%s method=password' % (result, users[i % len(users)], sources[i % len(sources)]), at(start + i * step)) for i in range(n))
def rule(number, level, body, attributes=''):
    return ['rules', '\n</group>\n', '\n  <rule id="%d" level="%d"%s>\n    %s\n    <description>new %d</description>\n  </rule>\n\n</group>\n' % (number, level, attributes, body, number)]
def cut(what, old, new): return [what, old, new]
R, D, BIG = 'rules', 'decoders', '<if_sid>100300</if_sid><action>export_users</action>'
FREQ = ' frequency="%d" timeframe="120"'

def cases(test, spray):
    mixed = (fails(5, sources=('198.51.100.77',)) + fails(1, sources=('198.51.100.78',), start=9) + fails(1, sources=('198.51.100.78',), result='locked', start=10)
             + ''.join(line('admin action=%s user=jlee src=192.0.2.4 rows=%d' % x, at(11)) for x in (('delete_user', 99999), ('export_users', 999), ('export_users', 1000))) + line('hello', at(12)))
    for version, edits in (('repaired', []), ('as first written', [cut(R, '>export_users<', '>^export_users$<')]), ('counting per user', [cut(R, '<same_srcip />', '<same_srcuser />')])):
        for name, log in (('test.log', test), ('spray.log', spray), ('twenty failures', fails(20)), ('mixed lines', mixed)):
            yield 'rules %s, %s' % (version, name), edits, log
    yield 'bigger export, sibling with a higher level', [rule(100305, 12, BIG + '<field name="rows">^\\d\\d\\d\\d\\d+$</field>')], rows(4812, 50000)
    yield 'bigger export, sibling with a lower level', [rule(100305, 7, BIG)], rows(4812, 12)
    yield 'bigger export, sibling with the same level', [rule(100305, 10, BIG)], rows(4812, 12)
    yield 'sibling with level 0', [rule(100305, 0, BIG + '<field name="rows">^4812$</field>')], rows(4812, 4813)
    yield 'child of 100304', [rule(100305, 12, '<if_sid>100304</if_sid><field name="rows">^\\d\\d\\d\\d\\d+$</field>')], rows(4812, 50000)
    yield 'child of 100304 with a lower level', [rule(100305, 3, '<if_sid>100304</if_sid><field name="rows">^4812$</field>')], rows(4812, 50000)
    yield 'field srcuser', [rule(100305, 12, '<if_sid>100302</if_sid><field name="srcuser">^jlee$</field>')], test
    yield 'field status', [rule(100305, 12, '<if_sid>100300</if_sid><field name="status">^locked$</field>')], test
    yield 'field that no decoder gives', [rule(100305, 12, '<if_sid>100302</if_sid><field name="country">^x$</field>')], test
    yield 'negate with two values', [rule(100305, 7, '<if_sid>100300</if_sid><status negate="yes">^ok$|^fail$</status>')], test
    yield 'negate', [cut(R, '<status>^ok$</status>', '<status negate="yes">^fail$</status>')], test
    yield 'list in if_sid', [rule(100305, 7, '<if_sid>100301, 100302</if_sid><field name="method">^password$</field>')], test
    yield 'upper case in the status', [cut(R, '^fail$', '^FAIL$')], test
    yield 'upper case in the log', [], test.replace('result=fail', 'result=FAIL')
    yield 'upper case in the action', [cut(R, '>export_users<', '>Export_Users<')], test
    yield 'upper case in a field', [cut(R, '<field name="rows">^\\d\\d\\d\\d+$', '<field name="method">^PASSWORD$')], test
    yield 'upper case in a message', [], test.replace(': auth', ': AUTH').replace('result=', 'RESULT=')
    yield 'upper case in the program name', [], test.replace('nsportal[', 'NSportal[')
    yield 'upper case in one user name', [cut(R, '<same_srcip />', '<same_srcuser />')], fails(6, users=('jlee', 'JLee'))
    yield 'twelve failures', [], fails(12)
    for n in (2, 3, 4, 5, 8):
        yield 'frequency %d' % n, [cut(R, 'frequency="6"', 'frequency="%d"' % n)], fails(3 * n + 2)
    yield 'frequency 1', [cut(R, 'frequency="6"', 'frequency="1"')], fails(4)
    yield 'two addresses in turn', [], fails(16, sources=('203.0.113.9', '203.0.113.10'))
    yield 'same address and same user', [cut(R, '<same_srcip />', '<same_srcip /><same_srcuser />')], fails(14, users=('jlee', 'mpark'))
    yield 'no same tag', [cut(R, '<same_srcip />', '')], fails(8, sources=('203.0.113.9', '203.0.113.10', '203.0.113.11'))
    yield 'a sign-in between the failures', [], fails(3) + fails(1, result='ok', start=3) + fails(4, start=4)
    yield 'spray, then one user', [], spray + fails(6, start=660)
    M, ID = '<mitre>\n      <id>T1213</id>\n    </mitre>', '<id>T1213</id>'
    yield 'mitre with an unknown tag', [cut(R, M, '<mitre>' + ID + '<name>x</name></mitre>')], test
    yield 'mitre with a tag inside its id', [cut(R, M, '<mitre><id>T1213<b>x</b></id></mitre>')], test
    yield 'mitre without an id', [cut(R, M, '<mitre></mitre>')], test
    yield 'mitre with an empty id', [cut(R, M, '<mitre><id></id></mitre>')], test
    yield 'mitre with loose text', [cut(R, M, '<mitre>T1213</mitre>')], test
    yield 'mitre with an id and loose text', [cut(R, M, '<mitre>' + ID + 'x</mitre>')], test
    yield 'tag inside status', [cut(R, '<status>^ok$</status>', '<status>^ok$<b>x</b></status>')], test
    yield 'tag inside description', [cut(R, '$(rows) user records', '$(rows) user <b>records</b>')], test
    yield 'text in same_srcip', [cut(R, '<same_srcip />', '<same_srcip>yes</same_srcip>')], fails(7)
    yield 'same_srcip with no in it', [cut(R, '<same_srcip />', '<same_srcip>no</same_srcip>')], fails(7, sources=('203.0.113.9', '203.0.113.10'))
    yield 'tag inside program_name', [cut(D, '^nsportal$<', '^nsportal$<b>x</b><')], test
    yield 'if_sid of a Wazuh rule', [rule(100305, 9, '<if_sid>5716</if_sid>')], test
    short = [cut(R, 'frequency="6" timeframe="120"', 'frequency="3" timeframe="6"')]
    for window, last in ((6, 6), (6, 7), (6, 9), (10, 10), (10, 13)):
        edits = [cut(R, 'frequency="6" timeframe="120"', 'frequency="3" timeframe="%d"' % window)]
        yield 'timeframe %d, third line after %d seconds, in real time' % (window, last), edits, ''.join(fails(1, start=t) for t in (0, 3, last))
    yield 'timeframe 6, a window that slides, in real time', short, ''.join(fails(1, start=t) for t in (0, 5, 9, 11, 16, 18, 27))
    yield 'two frequency rules on one rule', [rule(100306, 12, '<if_matched_sid>100301</if_matched_sid><same_srcuser />', FREQ % 4)], fails(8)
    yield 'frequency rule on a frequency rule', [rule(100307, 12, '<if_matched_sid>100303</if_matched_sid><same_srcip />', FREQ % 2)], fails(14)
    yield 'frequency rule on a level 0 rule', [cut(R, '<rule id="100301" level="5">', '<rule id="100301" level="0">')], fails(8)
    yield 'child of a frequency rule', [rule(100307, 12, '<if_sid>100303</if_sid>')], fails(8)
    yield 'child beside a frequency rule', [rule(100307, 7, '<if_sid>100301</if_sid>')], fails(8)
    yield 'no frequency', [cut(R, ' frequency="6"', '')], fails(7)
    yield 'no timeframe', [cut(R, ' timeframe="120"', '')], fails(7)
    yield 'ignore', [cut(R, '<rule id="100301" level="5">', '<rule id="100301" level="5" ignore="60">')], fails(4)
    yield 'noalert', [cut(R, '<rule id="100301" level="5">', '<rule id="100301" level="5" noalert="1">')], fails(4)
    yield 'level 16', [cut(R, 'id="100304" level="10"', 'id="100304" level="16"')], rows(4812)
    yield 'level 17', [cut(R, 'id="100304" level="10"', 'id="100304" level="17"')], rows(4812)
    yield 'no level', [cut(R, 'id="100304" level="10"', 'id="100304"')], rows(4812)
    yield 'one ID twice', [rule(100304, 12, '<if_sid>100300</if_sid><action>delete_user</action>')], rows(4812)
    yield 'no description', [cut(R, '<description>nsportal: failed sign-in for $(srcuser) from $(srcip)</description>', '')], test
    yield 'description with an unknown name', [cut(R, '$(rows) user', '$(count) user')], test
    yield 'status without anchors', [cut(R, '^fail$', 'ai')], test
    yield 'status with \\w', [cut(R, '^fail$', '^\\w+$')], test
    yield 'part of the action', [cut(R, '<action>export_users', '<action>export')], test
    yield 'action pcre2', [cut(R, '<action>export_users', '<action type="pcre2">^export_users$')], test
    yield 'field pcre2', [cut(R, '<field name="rows">^\\d\\d\\d\\d+$', '<field name="rows" type="pcre2">^\\d\\d\\d\\d+$')], test
    yield 'field pcre2 with braces', [cut(R, '<field name="rows">^\\d\\d\\d\\d+$', '<field name="rows" type="pcre2">^\\d{4,}$')], test
    yield 'two field tags', [cut(R, '<action>export_users</action>', '<field name="rows">^4</field>')], rows(4812, 5812)
    yield 'no if_sid', [rule(100305, 9, '<action>export_users</action>')], test
    yield 'parent below its child', [cut(R, '<rule id="100301" level="5">\n    <if_sid>100300</if_sid>', '<rule id="100301" level="5">\n    <if_sid>100302</if_sid>')], test
    yield 'same_user', [cut(R, 'same_srcip', 'same_user')], spray
    yield 'srcuser tag', [rule(100305, 8, '<if_sid>100302</if_sid><srcuser>jlee</srcuser>')], test
    yield 'match tag', [rule(100305, 8, '<if_sid>100302</if_sid><match>jlee</match>')], test
    yield 'decoder regex without offset', [cut(D, ' offset="after_prematch">^action', '>^action')], test
    yield 'decoder with one name too few', [cut(D, 'status, srcuser, srcip, method', 'status, srcuser, srcip')], test
    yield 'decoder with one name too many', [cut(D, 'srcip, rows', 'srcip, rows, more')], test
    yield 'decoder whose regex does not match', [], test.replace('rows=4812', 'count=4812')
    yield 'another program', [], test.replace('nsportal[', 'otherapp[')

def main(container, pack, out):
    read = lambda n: open(os.path.join(pack, n), encoding='utf-8').read()
    base = {D: read('nsportal_decoders.xml'), R: read('nsportal_rules.xml').replace('^export_users$', 'export_users')}
    def sh(command, text=''):
        return subprocess.run(['docker', 'exec', '-i', container, 'bash', '-c', command], input=text, capture_output=True, text=True, timeout=120).stdout
    def paced(log):
        p = subprocess.Popen(['docker', 'exec', '-i', container, 'bash', '-c', '/var/ossec/bin/wazuh-logtest 2>&1'],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        time.sleep(3)                           # let it start, then begin a fifth of a second into a second of the clock
        begin = int(time.time()) + 2.2
        first = None
        for x in log.splitlines(True):
            seconds = int(x[10:12]) * 60 + int(x[13:15])
            first = seconds if first is None else first
            time.sleep(max(0, begin + seconds - first - time.time()))
            p.stdin.write(x); p.stdin.flush()
        time.sleep(1)
        return p.communicate()[0]
    done = []
    for name, edits, log in cases(read('test.log'), read('spray.log')):
        files = dict(base)
        for what, old, new in edits:
            assert files[what].count(old) == 1, (name, old)
            files[what] = files[what].replace(old, new)
        for what in files:
            path = '/var/ossec/etc/%s/nsportal_%s.xml' % (what, what)
            sh('cat > %s; chown wazuh:wazuh %s; chmod 660 %s' % (path, path, path), files[what])
        load = [re.sub(r'^.*?analysisd: ', '', x) for x in sh('/var/ossec/bin/wazuh-analysisd -t 2>&1').split('\n')
                if re.search('ERROR|CRITICAL|WARNING', x) and 'resource limit' not in x]
        said = paced(log) if name.endswith('in real time') else sh('/var/ossec/bin/wazuh-logtest 2>&1', log)
        answers = []
        for part in said.split('**Phase 1')[1:]:
            third = part.split('**Phase 3')
            get = lambda key: re.search(r"\t%s: '(.*)'" % key, third[1]).group(1)
            answers.append([get('id'), get('level'), get('description')] if len(third) > 1 else None)
        refused = ' | '.join(load) if any('ERROR' in x for x in load) else None
        done.append({'name': name, 'edits': edits, 'log': log, 'refused': refused, 'warning': None if refused else ' | '.join(load) or None,
                     'answers': None if refused else answers})
        print(name, '->', refused or ' '.join(a[0] if a else '-' for a in answers), load if not refused else '')
    with open(out, 'w', encoding='utf-8', newline='\n') as f:
        f.write('[\n' + ',\n'.join(json.dumps(c, ensure_ascii=False) for c in done) + '\n]\n')

if __name__ == '__main__':
    main(*sys.argv[1:])

#!/usr/bin/env python3
"""try_rules.py DECODERS.xml RULES.xml LINES.log: try the portal's decoders and rules without a Wazuh server.

This is a small, strict teaching model, not Wazuh. It knows only what Lesson 14.7 uses:
  decoders  program_name; or parent, prematch, regex with offset="after_prematch", order
  rules     decoded_as; or if_sid with one rule ID, status, action, field; or if_matched_sid with one rule ID,
            frequency (3 or more), timeframe, same_srcip and same_srcuser; plus description, mitre, group
It checks both files first and stops with a message at any other tag, attribute or value, even one that Wazuh accepts.
Children are tried as Wazuh 4.14.10 tried them: level 0 first, then the highest level, then the order in the file.
It compares <action> as plain text, as Wazuh did. It counts a frequency rule's seconds by the times in the log lines;
wazuh-logtest counts from when each line arrives, and its window was up to 2 seconds longer than the timeframe. Where
those 2 seconds decide, this model stops. It knows none of Wazuh's own rules and can't tell you whether a
server loads your files: only wazuh-logtest and wazuh-analysisd -t can. Standard library only; it changes nothing."""
import re, sys
import xml.etree.ElementTree as ET
from datetime import datetime

HEADER = re.compile(r'([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (\S+) ([\w./-]+)(?:\[\d+\])?: (.*)')
# The patterns that Python reads as Wazuh does: plain characters, \d, \d+ and \S+, with ^ only first and $ only last
DYNAMIC = r'\^?(?:[\w :=/,"\'-]|\\d\+(?=[^\d\\]|$)|\\d|\\S\+(?=[ $]|$))+\$?'
PLAIN = r'\^?[\w =/,"\'-]+\$?'
CAPTURE = r'\^?(?:[\w =/,"\'-]|\(\\d\+\)(?=[^\d\\(]|$)|\(\\S\+\)(?=[ $]|$))+\$?'
STATIC = ('srcuser dstuser user srcip dstip srcport dstport protocol action id url data extra_data status system_name '
          'hostname program_name location srcgeoip dstgeoip').split()         # Wazuh refuses these in <field name="...">
TEXTS = {'description', 'mitre', 'group'}

def stop(text):
    sys.exit('try_rules: ' + text)

def load(path, top, inner):
    try:                                    # a Wazuh file may hold several top-level blocks, so wrap it before parsing
        tree = ET.fromstring('<all>' + open(path, encoding='utf-8').read() + '</all>')
    except (OSError, UnicodeDecodeError) as e:
        stop('cannot read %s (%s)' % (path, e))
    except ET.ParseError as e:
        stop('%s is not well-formed XML: %s' % (path, e))
    check(tree, path, {top: {'name'}}, leaves=False)
    if inner:
        for group in tree:
            check(group, '<%s>' % top, {inner: {'id', 'level', 'frequency', 'timeframe'}}, leaves=False)
    return list(tree.iter(inner or top))

def check(element, where, allowed, once=(), leaves=True):
    """Every child must be a tag from allowed (tag: its attributes), with no loose text between the tags and no tags inside."""
    for child in element:
        if child.tag not in allowed:
            stop('%s: this model does not know <%s>' % (where, child.tag))
        for name in set(child.attrib) - allowed[child.tag]:
            stop('%s: this model does not know %s="%s" in <%s>' % (where, name, child.get(name), child.tag))
        if child.tag in once and len(element.findall(child.tag)) > 1:
            stop('%s: this model wants one <%s>' % (where, child.tag))
        if child.tag == 'mitre':
            check(child, where + ', <mitre>', {'id': set()})
            if not len(child):
                stop('%s: this model wants an <id> in <mitre>' % where)
        elif leaves and len(child):
            stop('%s: this model does not know <%s> in <%s>' % (where, child[0].tag, child.tag))
        elif leaves and child.tag.startswith('same_') == bool((child.text or '').strip()):
            stop('%s: this model wants <%s> %s' % (where, child.tag, 'empty' if child.tag.startswith('same_') else 'with a text in it'))
    if ''.join([element.text or ''] + [c.tail or '' for c in element]).strip():
        stop('%s: there is text outside the tags' % where)

def pattern(text, shape, where):
    if not re.fullmatch(shape, text or ''):
        stop('%s: this model cannot judge the pattern %s' % (where, text))
    return re.compile(text, re.I)           # Wazuh's patterns ignore case

def number(element, name, low, high, where, more=''):
    text = element.get(name, '')
    if not re.fullmatch(r'[0-9]{1,6}', text) or not low <= int(text) <= high:
        stop('%s: %s is "%s"; this model takes a number from %d to %d%s' % (where, name, text, low, high, more))
    return int(text)

def read_decoders(path):
    """Return {parent name: (program pattern, [(prematch, regex, field names)])}."""
    parents, seen = {}, set()
    for d in load(path, 'decoder', None):
        where = 'decoder ' + str(d.get('name'))
        if not d.get('name') or d.get('name') in seen:
            stop('%s: this model wants a name of its own for every decoder' % where)
        seen.add(d.get('name'))
        tags = [c.tag for c in d]
        if tags == ['program_name']:
            check(d, where, {'program_name': set()})
            parents[d.get('name')] = (pattern(d.findtext('program_name'), PLAIN, where), [])
            continue
        check(d, where, {t: {'offset'} if t == 'regex' else set() for t in ('parent', 'prematch', 'regex', 'order')})
        if sorted(tags) != ['order', 'parent', 'prematch', 'regex'] or d.find('regex').get('offset') != 'after_prematch':
            stop('%s: this model wants a child to have one parent, one prematch, one regex with offset="after_prematch" and one order' % where)
        if d.findtext('parent') not in parents:
            stop('%s: there is no parent decoder %s above it' % (where, d.findtext('parent')))
        regex, names = pattern(d.findtext('regex'), CAPTURE, where), [n.strip() for n in (d.findtext('order') or '').split(',')]
        if regex.groups != len(names) or len(set(names)) != len(names) or not all(re.fullmatch(r'\w+', n) for n in names):
            stop('%s: the regex has %d groups and the order names %d fields' % (where, regex.groups, len(names)))
        parents[d.findtext('parent')][1].append((pattern(d.findtext('prematch'), PLAIN, where), regex, names))
    return parents

def read_rules(path, decoders):
    rules, known = {}, {n for _p, children in decoders.values() for c in children for n in c[2]}
    for r in load(path, 'group', 'rule'):
        where = 'rule ' + str(r.get('id'))
        new = {'id': number(r, 'id', 100000, 120000, where, ', the range Wazuh leaves for your own rules'),
               'level': number(r, 'level', 0, 16, where, ', as Wazuh does'), 'tests': []}
        if new['id'] in rules:
            stop('%s: this ID is there twice' % where)
        kind = [t for t in ('decoded_as', 'if_sid', 'if_matched_sid') if r.find(t) is not None]
        if len(kind) != 1:
            stop('%s: this model wants one of decoded_as, if_sid and if_matched_sid' % where)
        kind = new['kind'] = kind[0]
        more = {'decoded_as': set(), 'if_sid': {'status', 'action', 'field'}, 'if_matched_sid': {'same_srcip', 'same_srcuser'}}[kind]
        check(r, where, {t: {'name'} if t == 'field' else set() for t in TEXTS | {kind} | more},
              {kind, 'status', 'action', 'description', 'same_srcip', 'same_srcuser'})
        target = new['target'] = r.findtext(kind)
        new['text'] = r.findtext('description') or stop('%s: it has no description' % where)
        for name in re.findall(r'\$\((.*?)\)', new['text']):
            if name not in known:
                stop('%s: this model wants only fields of your decoders in a description, and %s is none' % (where, name))
        if kind == 'decoded_as':
            if target not in decoders or any(o['target'] == target for o in rules.values()):
                stop('%s: this model wants decoded_as to name a parent decoder that no other rule names' % where)
        else:
            new['target'] = target = int(target) if re.fullmatch(r'[0-9]{6}', target or '') else stop(
                '%s: %s is "%s"; this model knows only the six-digit IDs of your own file, one at a time' % (where, kind, target))
            if target not in rules or rules[target]['kind'] == 'if_matched_sid':
                stop('%s: this model wants %s to name a rule above it in this file, and not a frequency rule' % (where, kind))
            if kind == 'if_matched_sid' and not rules[target]['level']:
                stop('%s: Wazuh never counts the matches of a level 0 rule such as %d' % (where, target))
            others = {o['kind'] for o in rules.values() if o['target'] == target}
            if 'if_matched_sid' in others or others and kind == 'if_matched_sid':
                stop('%s: this model cannot judge a frequency rule beside another rule on %d' % (where, target))
        if kind == 'if_matched_sid':
            new['frequency'], new['timeframe'] = number(r, 'frequency', 3, 9999, where, '; Wazuh also accepts 2'), number(r, 'timeframe', 1, 99999, where)
            new['same'] = [t.tag[5:] for t in r if t.tag.startswith('same_')]
        elif r.get('frequency') or r.get('timeframe'):
            stop('%s: frequency and timeframe need if_matched_sid' % where)
        for e in r:
            if e.tag == 'action':
                if not e.text or e.text != e.text.strip():
                    stop('%s: this model wants an action without a space at an end' % where)
                new['tests'].append(('action', lambda value, want=e.text: value == want))
            elif e.tag == 'status':
                new['tests'].append(('status', pattern(e.text, PLAIN, where).search))
            elif e.tag == 'field':
                if e.get('name') not in known or e.get('name') in STATIC or any(f == e.get('name') for f, _t in new['tests']):
                    stop('%s: this model wants <field name="%s"> to name, once, a field of your decoders, and not a static one such as srcuser or status'
                         % (where, e.get('name')))
                new['tests'].append((e.get('name'), pattern(e.text, DYNAMIC, where).search))
        rules[new['id']] = new
    return rules

def decode(decoders, program, message):
    """Return the parent decoder's name and the fields its first matching child pulls out."""
    for name, (wanted, children) in decoders.items():
        if wanted.search(program):
            for prematch, regex, names in children:
                start = prematch.search(message)
                if start:
                    hit = regex.search(message[start.end():])
                    return name, dict(zip(names, hit.groups())) if hit else {}
            return name, {}
    return None, {}

def main(decoder_file, rule_file, log_file):
    decoders = read_decoders(decoder_file)
    rules = read_rules(rule_file, decoders)
    order = sorted(rules.values(), key=lambda r: (r['level'] > 0, -r['level']))         # equal levels keep the file's order
    try:
        lines = open(log_file, encoding='utf-8').read().splitlines()
    except (OSError, UnicodeDecodeError) as e:
        stop('cannot read %s (%s)' % (log_file, e))
    events = []
    for n, line in enumerate(lines, 1):
        head = HEADER.fullmatch(line)
        try:
            when = datetime.strptime('2028 ' + head.group(1), '%Y %b %d %H:%M:%S')      # a leap year, so February 29 works
        except (AttributeError, ValueError):
            stop('line %d does not start like "Dec  3 06:30:01 host program[123]: ", the only header this model reads' % n)
        if events and when < events[-1][0]:
            stop('line %d is earlier than the line above it; this model wants the lines in order of time' % n)
        events.append((when, head.group(3), head.group(4)))
    answers, history = [], []                                        # (rule ID, time, fields) of the matches so far
    for n, (when, program, message) in enumerate(events, 1):
        name, fields = decode(decoders, program, message)
        hit, deeper = None, next((r for r in order if name and r['target'] == name), None)
        while deeper:                                   # walk down: a child is tried only if its parent matched
            hit = deeper
            deeper = next((r for r in order if r['kind'] == 'if_sid' and r['target'] == hit['id']
                           and all(f in fields and test(fields[f]) for f, test in r['tests'])), None)
        if not hit:
            answers.append('%2d  none of your rules' % n)
            continue
        history.append((hit['id'], when, fields))
        for r in order:                                 # a frequency rule counts the matches of another rule
            if r['kind'] == 'if_matched_sid' and r['target'] == hit['id']:
                alike = [h for h in history if h[0] == hit['id'] and all(k in fields and h[2].get(k) == fields[k] for k in r['same'])]
                seen = [h for h in alike if (when - h[1]).total_seconds() <= r['timeframe']]
                edge = [h for h in alike if (when - h[1]).total_seconds() <= r['timeframe'] + 2]
                if len(seen) < r['frequency'] <= len(edge):
                    stop('line %d is 1 or 2 seconds past the %d seconds of rule %d; there the real server can decide either way'
                         % (n, r['timeframe'], r['id']))
                if len(seen) >= r['frequency']:
                    hit, history = r, [h for h in history if h not in seen]
                break
        text = re.sub(r'\$\((\w+)\)', lambda m: fields.get(m.group(1), ''), hit['text'])
        answers.append('%2d  %s  level %d  %s' % (n, hit['id'], hit['level'], text))
    print('\n'.join(answers))

if __name__ == '__main__':
    if len(sys.argv) != 4:
        stop('usage: python3 try_rules.py DECODERS.xml RULES.xml LINES.log')
    main(*sys.argv[1:])

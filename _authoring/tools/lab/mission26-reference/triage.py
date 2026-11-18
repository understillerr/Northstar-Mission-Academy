"""Reference triage for Mission 26. Reads the sample named in public.json as bytes only (it is never executed),
parses the ELF64 or PE32+ headers with struct, decodes the config in .data and prints one JSON object."""
import hashlib
import json
import math
import re
import struct
import sys
from pathlib import Path

public = json.loads(Path(sys.argv[1]).read_text())
pkg = Path(public['package'])
data = (pkg / public['sample']).read_bytes()
custody = json.loads((pkg / 'case/custody.json').read_text())


def entropy(b):
    if not b:
        return 0.0
    counts = [b.count(i) for i in range(256)]
    return -sum(c / len(b) * math.log2(c / len(b)) for c in counts if c)


def cstr(blob, off):
    return blob[off:blob.index(b'\0', off)].decode()


out = {k: hashlib.new(k, data).hexdigest() for k in ('md5', 'sha1', 'sha256')}
out['size'] = len(data)
recorded = next(i['sha256'] for i in custody['items'] if i['id'] == 'E-2')
out['custody_match'] = recorded == out['sha256']

if data[:4] == b'\x7fELF':
    assert data[4:6] == b'\x02\x01', 'not a 64-bit little-endian ELF'
    _, machine, _, entry, _, shoff, _, _, _, _, shentsize, shnum, shstrndx = struct.unpack_from('<HHIQQQIHHHHHH', data, 16)
    table = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shentsize) for i in range(shnum)]
    names = table[shstrndx][4]
    sections = []
    for sh in table[1:]:
        body = b'' if sh[1] == 8 else data[sh[4]:sh[4] + sh[5]]       # SHT_NOBITS has no file bytes
        sections.append((cstr(data, names + sh[0]), sh[5], body))
    by = {n: b for n, _, b in sections}
    dynstr = by['.dynstr']
    out.update(format='ELF64', machine={62: 'x86-64'}[machine], entry_point=hex(entry), imphash=None)
    out['libraries'] = [cstr(dynstr, v) for t, v in struct.iter_unpack('<qQ', by['.dynamic']) if t == 1]
    out['imports'] = [cstr(dynstr, s[0]) for s in list(struct.iter_unpack('<IBBHQQ', by['.dynsym']))[1:]
                      if s[3] == 0 and s[1] & 0xf == 2]                 # undefined (index 0), STT_FUNC
elif data[:2] == b'MZ':
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    assert data[pe:pe + 4] == b'PE\0\0', 'no PE signature'
    machine, nsec, _, _, _, optsize, _ = struct.unpack_from('<HHIIIHH', data, pe + 4)
    opt = pe + 24
    assert struct.unpack_from('<H', data, opt)[0] == 0x20b, 'not PE32+'
    aep, base = struct.unpack_from('<I', data, opt + 16)[0], struct.unpack_from('<Q', data, opt + 24)[0]
    imp_rva = struct.unpack_from('<I', data, opt + 112 + 8)[0]          # data directory 1: imports
    table = [struct.unpack_from('<8sIIIIIIHHI', data, opt + optsize + 40 * i) for i in range(nsec)]
    sections = [(s[0].rstrip(b'\0').decode(), s[3], data[s[4]:s[4] + s[3]]) for s in table]
    by = {n: b for n, _, b in sections}

    def off(rva):
        s = next(s for s in table if s[2] <= rva < s[2] + max(s[1], s[3]))
        return rva - s[2] + s[4]
    out.update(format='PE32+', machine={0x8664: 'x86-64'}[machine], entry_point=hex(base + aep))
    out['libraries'], out['imports'], parts = [], [], []
    d = off(imp_rva)
    while True:
        ilt, _, _, name, iat = struct.unpack_from('<IIIII', data, d)
        if not (ilt or name or iat):
            break
        dll = cstr(data, off(name))
        out['libraries'].append(dll)
        stem, _, ext = dll.lower().rpartition('.')
        lib = stem if ext in ('dll', 'sys', 'ocx') else dll.lower()
        t = off(ilt or iat)
        while True:
            entry = struct.unpack_from('<Q', data, t)[0]
            if not entry:
                break
            if not entry >> 63:                                          # imported by name, not ordinal
                func = cstr(data, off(entry & 0x7fffffff) + 2)           # skip the 2-byte hint
                out['imports'].append('%s!%s' % (dll, func))
                parts.append('%s.%s' % (lib, func.lower()))
            t += 8
        d += 20
    out['imphash'] = hashlib.md5(','.join(parts).encode()).hexdigest()
else:
    raise SystemExit('neither ELF nor PE')

out['sections'] = [{'name': n, 'size': size, 'entropy': round(entropy(b), 2)} for n, size, b in sections]

# Config: a 4-byte length at the start of .data, then that many bytes XORed with one key. Try every key and keep
# the one that gives key=value text with the fields the rules describe.
fields = re.compile(r'host=[^;]+;port=\d+;id=[^;]+;(svc|unit)=[^;]+;(run|cron)=[^;]+;sleep=\d+;jitter=\d+')
blob = by['.data'][4:4 + struct.unpack_from('<I', by['.data'])[0]]
hits = []
for key in range(256):
    text = bytes(b ^ key for b in blob)
    if text.isascii() and fields.fullmatch(text.decode()):
        hits.append((key, text.decode()))
assert len(hits) == 1, 'expected one key, found %d' % len(hits)
key, text = hits[0]
cfg = dict(pair.split('=', 1) for pair in text.split(';'))
out['xor_key'] = '0x%02x' % key
out['config'] = cfg
out['persistence'] = sorted(v for k, v in cfg.items() if k in ('svc', 'run', 'unit', 'cron'))
out['iocs'] = sorted(['sha256:' + out['sha256'], 'c2:%s:%s' % (cfg['host'].replace('.', '[.]'), cfg['port']),
                      'campaign:' + cfg['id']] + ['persistence:' + p for p in out['persistence']])
out['summary'] = ('TRAINING STAND-IN %s, %d bytes; sha256 %s custody item E-2. Static triage only. Decoded config '
                  '(key %s) beacons to %s:%s every %s s with %s%% jitter, campaign %s, persistence %s.'
                  % (out['format'], out['size'], 'matches' if out['custody_match'] else 'DOES NOT MATCH',
                     out['xor_key'], cfg['host'], cfg['port'], cfg['sleep'], cfg['jitter'], cfg['id'],
                     ' and '.join(out['persistence'])))
print(json.dumps(out))

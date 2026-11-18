#!/usr/bin/env python3
"""Static triage exercise on a TRAINING STAND-IN. Synthetic data only; no network.
make --seed N --out state writes one harmless sample (ELF64 or PE32+, built byte by byte by this script), a FAKE
case note, a FAKE custody record and rules.json; check state submission runs submission/triage.py once and grades it.
Never execute the sample. Trusted local learner code only: -I, a timeout and CPU limits are not an OS sandbox.
"""
import argparse
import hashlib
import json
import math
import os
import random
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

CASE = 'NS-IR-2026-1103'
CANARY = 'ns-canary-'
KEYS = ('md5', 'sha1', 'sha256', 'size', 'custody_match', 'format', 'machine', 'entry_point', 'imphash',
        'sections', 'libraries', 'imports', 'xor_key', 'config', 'persistence', 'iocs', 'summary')
RULES = {
    'case': CASE + ' (FAKE teaching case). The file in sample/ is a TRAINING STAND-IN built by this exercise, not '
            'the updater.exe collected from portal01.',
    'handling': 'Static analysis only: read the bytes, never execute, load or emulate the sample, on Linux or '
                'Windows. An ELF sample carries an execution canary: if it is ever run, it writes a file whose name '
                'starts with ns-canary- in its working folder, and check fails when it finds one.',
    'hashes': 'md5, sha1 and sha256 of the sample file as lowercase hex, and size in bytes. custody_match is true '
              'only if your sha256 equals the sha256 that case/custody.json records for item E-2.',
    'format': 'format is ELF64 or PE32+, from the magic bytes and headers, never from the file name. machine is '
              'x86-64. entry_point is the virtual address where execution starts, lowercase hex with 0x: ELF '
              'e_entry; PE ImageBase plus AddressOfEntryPoint. imphash is the PE import hash as pefile computes it '
              '(DLL name lowercased without a .dll, .sys or .ocx ending, a dot, the function name lowercased; '
              'joined with commas in import table order; md5 of that text) and null for ELF.',
    'sections': 'One object {"name", "size", "entropy"} per section, in section header table order (ELF: skip the '
                'empty entry at index 0). ELF: size is sh_size and the bytes are sh_size bytes at sh_offset. PE: '
                'size is SizeOfRawData and the bytes are SizeOfRawData bytes at PointerToRawData. entropy is the '
                'Shannon entropy of those bytes in bits per byte (0 for no bytes), rounded to 2 decimals; a value '
                'within 0.01 of the exact entropy is accepted.',
    'imports': 'libraries: ELF DT_NEEDED names, PE DLL names as written. imports: ELF undefined function symbols '
               'in .dynsym; PE DLL!function for every function imported by name. Order does not matter.',
    'config': 'The decoder reads a 4-byte little-endian length at the start of the .data section and XORs that '
              'many following bytes with a one-byte key that the code sets; the key is not stored with the data. '
              'The plain text is key=value pairs separated by semicolons. Report xor_key as lowercase hex with 0x '
              'and config as an object of those pairs, values as strings, exactly as decoded.',
    'persistence': 'The persistence names in the decoded config: svc (Windows service name) and run (Run key '
                   'value name) in a PE, unit (systemd user unit) and cron (crontab marker) in an ELF.',
    'iocs': 'Exactly these strings, in any order: sha256:<sha256>, c2:<host>:<port> with every dot in the host '
            'written as [.], campaign:<id>, and persistence:<name> for each persistence name.',
    'output': 'Print one JSON object with exactly the keys ' + ', '.join(KEYS) + '. summary is 20 to 600 '
              'characters for jlee.',
}
GRAMMAR = re.compile(rb'host=[a-z0-9.-]+;port=[0-9]{1,5};id=FAKE-[A-Z0-9-]+;(svc|unit)=[A-Za-z0-9._-]+;'
                     rb'(run|cron)=[A-Za-z0-9._-]+;sleep=[0-9]+;jitter=[0-9]+')
HOSTS = ('203.0.113.77', '203.0.113.%d', '198.51.100.%d', 'sync-cdn.example.net', 'portal-update.example.com',
         'cdn.portalsync.example')
OLD_HOSTS = ('192.0.2.%d', 'old-sync.example.org', 'legacy-mirror.example.net')
URLS = ('https://updates.lab.test/portalsync/latest.json', 'https://updates.lab.test/portalsync/check?v=2',
        'https://downloads.lab.test/portalsync/stable/manifest.json')
COMMENTS = ('// CFG_KEY 0x%02x (old key, rotated 2026-12-02)', '# cfg key=0x%02x retired',
            '/* key 0x%02x was used by build 2026.11 */')
PERSIST = {'ELF64': (('unit', ('portal-updater.service', 'portalsync-agent.service', 'updater-train.service')),
                     ('cron', ('portalsync-hourly', 'updater-check', 'psync-refresh'))),
           'PE32+': (('svc', ('PortalUpdater', 'PortalSyncSvc', 'PortalSyncHelper')),
                     ('run', ('PortalSyncTray', 'PortalSyncCheck', 'UpdaterTray')))}
OLD_PERSIST = {'ELF64': (('unit', ('legacy-sync.service', 'oldsync-agent.service')),
                         ('cron', ('oldsync-daily', 'legacy-check'))),
               'PE32+': (('svc', ('LegacySyncSvc', 'OldUpdaterSvc')), ('run', ('LegacyTray', 'OldSyncCheck')))}
ELF_ALWAYS = ('socket', 'connect', 'sleep', 'fopen', 'fputs', 'mkdir')
ELF_EXTRA = ('send', 'recv', 'write', 'close', 'fclose', 'getenv', 'getpid', 'time', 'srand', 'rand', 'snprintf',
             'strlen', 'memcpy', 'unlink', 'readlink', 'setsid', 'fork')
PE_DLLS = {'KERNEL32.dll': (('ExitProcess', 'Sleep', 'CreateFileA', 'WriteFile', 'CloseHandle'),
                            ('GetModuleFileNameA', 'GetTickCount', 'CreateMutexA', 'GetLastError', 'GetComputerNameA')),
           'ADVAPI32.dll': (('RegOpenKeyExA', 'RegSetValueExA', 'OpenSCManagerA', 'CreateServiceA'),
                            ('RegCloseKey', 'StartServiceA', 'CloseServiceHandle')),
           'WS2_32.dll': (('WSAStartup', 'socket', 'connect'), ('send', 'recv', 'closesocket', 'htons', 'inet_addr')),
           'WININET.dll': (('InternetOpenA', 'InternetConnectA'), ('HttpOpenRequestA', 'HttpSendRequestA'))}


def digest(data, name='sha256'):
    return hashlib.new(name, data).hexdigest()


def dump_json(path, obj):
    path.write_text(json.dumps(obj, indent=1, sort_keys=True) + '\n', encoding='utf-8')


def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    return -sum(c / len(data) * math.log2(c / len(data)) for c in counts if c)


def xor(data, key):
    return bytes(b ^ key for b in data)


def printable(data):
    return all(0x21 <= b <= 0x7e and b not in b'"\\' for b in data)


def align(n, a):
    return (n + a - 1) // a * a


def defang(host):
    return host.replace('.', '[.]')


def elf_code(text_va, name_va, token_va, token_len):
    """x86-64 Linux, no libc calls: open(name, O_WRONLY|O_CREAT|O_TRUNC, 0644) in the working folder, write the
    token, exit_group(0). This is the execution canary; it touches nothing else."""
    c = b'\x48\x8d\x3d' + struct.pack('<i', name_va - (text_va + 7))        # lea rdi, [rip+name]
    c += b'\xbe\x41\x02\x00\x00\xba\xa4\x01\x00\x00\xb8\x02\x00\x00\x00\x0f\x05'  # esi, edx, eax=2; syscall
    c += b'\x85\xc0\x78\x15\x89\xc7'                                        # test eax; js done; mov edi, eax
    c += b'\x48\x8d\x35' + struct.pack('<i', token_va - (text_va + 37))     # lea rsi, [rip+token]
    c += b'\xba' + struct.pack('<I', token_len) + b'\xb8\x01\x00\x00\x00\x0f\x05'  # edx=len, eax=1; syscall
    c += b'\x31\xff\xb8\xe7\x00\x00\x00\x0f\x05'                            # done: exit_group(0)
    assert len(c) == 58
    return c


def build_elf(rodata, refs, data, libs, funcs, pad):
    base = 0x400000
    interp = b'/lib64/ld-linux-x86-64.so.2\0'
    dynstr, stroff = b'\0', {}
    for s in libs + funcs:
        stroff[s] = len(dynstr)
        dynstr += s.encode() + b'\0'
    nsym = len(funcs) + 1
    dynsym = bytes(24) + b''.join(struct.pack('<IBBHQQ', stroff[f], 0x12, 0, 0, 0, 0) for f in funcs)
    hash_ = struct.pack('<III', 1, nsym, 1) + b''.join(struct.pack('<I', i + 1 if 0 < i < nsym - 1 else 0)
                                                     for i in range(nsym))
    names = ('.interp', '.hash', '.dynsym', '.dynstr', '.text', '.rodata', '.data', '.dynamic', '.shstrtab')
    shstr, shname = b'\0', {}
    for n in names:
        shname[n] = len(shstr)
        shstr += n.encode() + b'\0'
    # name: (type, flags, align, entsize, link, info, size)
    spec = {'.interp': (1, 2, 1, 0, 0, 0, len(interp)), '.hash': (5, 2, 8, 4, 3, 0, len(hash_)),
            '.dynsym': (11, 2, 8, 24, 4, 1, len(dynsym)), '.dynstr': (3, 2, 1, 0, 0, 0, len(dynstr)),
            '.text': (1, 6, 16, 0, 0, 0, 58 + pad), '.rodata': (1, 2, 16, 0, 0, 0, len(rodata)),
            '.data': (1, 3, 16, 0, 0, 0, len(data)), '.dynamic': (6, 3, 8, 16, 4, 0, 16 * (len(libs) + 6)),
            '.shstrtab': (3, 0, 1, 0, 0, 0, len(shstr))}
    off, place = 64 + 56 * 6, {}
    for n in names:
        off = align(off, spec[n][2])
        va = 0 if n == '.shstrtab' else base + off + (0x1000 if n in ('.data', '.dynamic') else 0)
        place[n] = (off, va)
        off += spec[n][6]
    shoff = align(off, 8)
    va = {n: place[n][1] for n in names}
    text = elf_code(va['.text'], va['.rodata'] + refs['name'], va['.rodata'] + refs['token'][0],
                    refs['token'][1]) + b'\xcc' * pad
    dyn = b''.join(struct.pack('<qQ', 1, stroff[l]) for l in libs)
    dyn += struct.pack('<qQqQqQqQqQqQ', 4, va['.hash'], 5, va['.dynstr'], 6, va['.dynsym'], 10, len(dynstr),
                       11, 24, 0, 0)
    body = {'.interp': interp, '.hash': hash_, '.dynsym': dynsym, '.dynstr': dynstr, '.text': text,
            '.rodata': rodata, '.data': data, '.dynamic': dyn, '.shstrtab': shstr}
    blob = bytearray(shoff + 64 * (len(names) + 1))
    for n in names:
        assert len(body[n]) == spec[n][6], n
        blob[place[n][0]:place[n][0] + len(body[n])] = body[n]
    end1 = place['.rodata'][0] + len(rodata)
    d0, dend = place['.data'][0], place['.dynamic'][0] + len(dyn)
    ph = [(6, 4, 64, base + 64, 56 * 6, 8), (3, 4, place['.interp'][0], va['.interp'], len(interp), 1),
          (1, 5, 0, base, end1, 0x1000), (1, 6, d0, va['.data'], dend - d0, 0x1000),
          (2, 6, place['.dynamic'][0], va['.dynamic'], len(dyn), 8), (0x6474e551, 6, 0, 0, 0, 16)]
    for i, (t, f, o, v, s, a) in enumerate(ph):
        struct.pack_into('<IIQQQQQQ', blob, 64 + 56 * i, t, f, o, v, v, s, s, a)
    struct.pack_into('<16sHHIQQQIHHHHHH', blob, 0, b'\x7fELF\x02\x01\x01' + bytes(9), 2, 62, 1, va['.text'], 64,
                     shoff, 0, 64, 56, 6, 64, len(names) + 1, len(names))
    for i, n in enumerate(names, 1):
        t, f, a, es, link, info, size = spec[n]
        struct.pack_into('<IIQQQQIIQQ', blob, shoff + 64 * i, shname[n], t, f, va[n], place[n][0], size, link, info,
                         a, es)
    sections = [(n, place[n][0], spec[n][6]) for n in names]
    return bytes(blob), va['.text'], sections


def build_pe(rdata, data, imports, pad, stamp):
    fa, sa, base = 0x200, 0x1000, 0x140000000
    text = b'\x31\xc0\xc3' + b'\xcc' * pad        # xor eax, eax; ret: returns 0 at once, calls nothing
    rvas, rva = [], 0x1000
    for size in (len(text), len(rdata), len(data)):
        rvas.append(rva)
        rva = align(rva + size, sa)
    idata_rva = rva
    desc_size = 20 * (len(imports) + 1)
    thunks = 8 * sum(len(f) + 1 for _, f in imports)
    hn, hn_rva = b'', {}
    for dll, funcs in imports:
        for f in funcs:
            hn_rva[dll, f] = idata_rva + desc_size + 2 * thunks + len(hn)
            e = b'\0\0' + f.encode() + b'\0'
            hn += e + b'\0' * (len(e) % 2)
    dn, dn_rva = b'', {}
    for dll, _ in imports:
        dn_rva[dll] = idata_rva + desc_size + 2 * thunks + len(hn) + len(dn)
        dn += dll.encode() + b'\0'
    desc, ilt, iat = b'', b'', b''
    for dll, funcs in imports:
        t = b''.join(struct.pack('<Q', hn_rva[dll, f]) for f in funcs) + bytes(8)
        desc += struct.pack('<IIIII', idata_rva + desc_size + len(ilt), 0, 0, dn_rva[dll],
                            idata_rva + desc_size + thunks + len(iat))
        ilt += t
        iat += t
    idata = desc + bytes(20) + ilt + iat + hn + dn
    secs = [(b'.text', text, rvas[0], 0x60000020), (b'.rdata', rdata, rvas[1], 0x40000040),
            (b'.data', data, rvas[2], 0xC0000040), (b'.idata', idata, idata_rva, 0xC0000040)]
    headers = 0x400
    raw, ptr, table, sections = b'', headers, b'', []
    for name, body, r, ch in secs:
        size = align(len(body), fa)
        table += struct.pack('<8sIIIIIIHHI', name, len(body), r, size, ptr, 0, 0, 0, 0, ch)
        sections.append((name.decode(), ptr, size))
        raw += body + bytes(size - len(body))
        ptr += size
    image = align(idata_rva + len(idata), sa)
    dirs = [(0, 0)] * 16
    dirs[1] = (idata_rva, desc_size)
    dirs[12] = (idata_rva + desc_size + thunks, thunks)
    opt = struct.pack('<HBBIIIIIQIIHHHHHHIIIIHHQQQQII', 0x20b, 2, 42, sections[0][2], sum(s[2] for s in sections[1:]),
                      0, 0x1000, 0x1000, base, sa, fa, 6, 0, 0, 0, 6, 0, 0, image, headers, 0, 3, 0x0100,
                      0x200000, 0x1000, 0x100000, 0x1000, 0, 16)
    opt += b''.join(struct.pack('<II', *d) for d in dirs)
    assert len(opt) == 240
    dos = b'MZ' + struct.pack('<13H', 0x90, 3, 0, 4, 0, 0xffff, 0, 0xb8, 0, 0, 0, 0x40, 0) + bytes(32)
    dos += struct.pack('<I', 0x80)
    stub = bytes.fromhex('0e1fba0e00b409cd21b8014ccd21') + b'This program cannot be run in DOS mode.\r\r\n$'
    head = dos + stub + bytes(0x80 - 64 - len(stub)) + b'PE\0\0'
    head += struct.pack('<HHIIIHH', 0x8664, len(secs), stamp, 0, 0, 240, 0x0023) + opt + table
    assert len(head) <= headers
    blob = head + bytes(headers - len(head)) + raw
    return blob, base + 0x1000, sections


def imphash(imports):
    parts = []
    for dll, funcs in imports:
        lib = dll.lower()
        if lib.rsplit('.', 1)[-1] in ('dll', 'sys', 'ocx'):
            lib = lib.rsplit('.', 1)[0]
        parts += ['%s.%s' % (lib, f.lower()) for f in funcs]
    return digest(','.join(parts).encode(), 'md5')


def config(rng, fmt, hosts, persist, camp):
    host = rng.choice(hosts)
    if '%d' in host:
        host %= rng.randint(10, 250)
    pairs = [('host', host), ('port', str(rng.choice((443, 8443, 8080, 4443) if camp == 'PS' else (80, 8000, 8888)))),
             ('id', 'FAKE-%s-%04X' % (camp, rng.randrange(0x10000)))]
    pairs += [(k, rng.choice(v)) for k, v in persist[fmt]]
    pairs += [('sleep', str(rng.randrange(60, 901, 30))), ('jitter', str(rng.randrange(0, 41, 5)))]
    return dict(pairs), ';'.join('%s=%s' % kv for kv in pairs).encode()


def strings_blob(rng, items):
    rng.shuffle(items)
    blob, offs = b'', {}
    for name, s in items:
        offs[name] = len(blob)
        blob += s + b'\0'
    return blob + bytes(align(len(blob), 16) - len(blob)), offs


def build(rng, seed):
    fmt = rng.choice(('ELF64', 'PE32+'))
    cfg, plain = config(rng, fmt, HOSTS, PERSIST, 'PS')
    old, old_plain = config(rng, fmt, OLD_HOSTS, OLD_PERSIST, 'OLD')
    # Keys whose encoding is printable (strings shows the encoded text), and only one key decodes the config.
    keys = [k for k in rng.sample(range(1, 128), 127) if printable(xor(plain, k))]
    key = next((k for k in keys if [j for j in range(256) if GRAMMAR.fullmatch(xor(plain, k ^ j))] == [k]), None)
    old_key = next((k for k in rng.sample(range(1, 128), 127) if k != key and printable(xor(old_plain, k))), None)
    if key is None or old_key is None:
        return None
    enc, old_enc = xor(plain, key), xor(old_plain, old_key)
    url, comment = rng.choice(URLS), rng.choice(COMMENTS) % old_key
    token = digest(b'canary-%d' % seed)[:8]
    canary = CANARY + token + '.txt' if fmt == 'ELF64' else None
    mark = b'TRAINING STAND-IN was executed (canary %s)\n' % token.encode()
    items = [('banner', b'TRAINING STAND-IN updater-train (FAKE, harmless; static triage only)'),
             ('url', url.encode()), ('comment', comment.encode()), ('old', old_enc), ('f1', b'beacon %s:%d'),
             ('f2', b'sleep %d jitter %d')]
    if fmt == 'ELF64':
        items += [('name', canary.encode()), ('token', mark)]
    else:
        items += [('run', b'Software\\Microsoft\\Windows\\CurrentVersion\\Run'),
                  ('svc', b'SYSTEM\\CurrentControlSet\\Services')]
    rodata, offs = strings_blob(rng, items)
    filler = rng.randbytes(rng.randint(32, 480))
    data = struct.pack('<I', len(enc)) + enc + filler
    pad = rng.randint(16, 200)
    if fmt == 'ELF64':
        libs = ['libc.so.6'] + (['libresolv.so.2'] if rng.random() < 0.5 else [])
        funcs = list(ELF_ALWAYS) + rng.sample(ELF_EXTRA, rng.randint(2, 6))
        if len(libs) == 2:
            funcs += ['res_query']
        rng.shuffle(funcs)
        refs = {'name': offs['name'], 'token': (offs['token'], len(mark))}
        blob, entry, sections = build_elf(rodata, refs, data, libs, funcs, pad)
        imports, imp_hash = sorted(funcs), None
    else:
        dlls = ['KERNEL32.dll', 'ADVAPI32.dll', 'WS2_32.dll'] + (['WININET.dll'] if rng.random() < 0.3 else [])
        rng.shuffle(dlls)
        table = []
        for d in dlls:
            always, extra = PE_DLLS[d]
            funcs = list(always) + rng.sample(extra, rng.randint(0, len(extra)))
            rng.shuffle(funcs)
            table.append((d, funcs))
        libs = dlls
        stamp = rng.randrange(1795000000, 1798700000)
        blob, entry, sections = build_pe(rodata, data, table, pad, stamp)
        imports, imp_hash = sorted('%s!%s' % (d, f) for d, fs in table for f in fs), imphash(table)
    assert blob.count(enc) == 1 and plain not in blob and old_plain not in blob
    sha = digest(blob)
    custody_match = rng.random() >= 0.25
    recorded = sha
    if not custody_match:
        i = blob.index(enc) + len(enc) + rng.randrange(len(filler))
        recorded = digest(blob[:i] + bytes([blob[i] ^ 0x01]) + blob[i + 1:])
    persistence = sorted(v for k, v in cfg.items() if k in ('svc', 'run', 'unit', 'cron'))
    iocs = sorted(['sha256:' + sha, 'c2:%s:%s' % (defang(cfg['host']), cfg['port']), 'campaign:' + cfg['id']] +
                  ['persistence:' + p for p in persistence])
    h0 = plain.index(b'host=') + 5
    enc_host = enc[h0:h0 + len(cfg['host'])].decode()
    olds = [old['host'], defang(old['host']), old['id']] + [v for k, v in old.items() if k in ('svc', 'run', 'unit', 'cron')]
    decoys = {'old_key': '0x%02x' % old_key, 'old_values': olds, 'url': [url, url.split('/')[2]],
              'canary': canary, 'encoded': [enc_host, enc.decode()[:16], enc.hex()[:16]]}
    true_strings = list(cfg) + list(cfg.values()) + iocs
    markers = olds + decoys['url'] + decoys['encoded'] + [CANARY]
    if any(m in s for m in markers for s in true_strings) or enc_host in old_enc.decode():
        return None
    tag = '%04d' % rng.randrange(10000)
    truth = {'md5': digest(blob, 'md5'), 'sha1': digest(blob, 'sha1'), 'sha256': sha, 'size': len(blob),
             'custody_match': custody_match, 'format': fmt, 'machine': 'x86-64', 'entry_point': hex(entry),
             'imphash': imp_hash, 'libraries': sorted(libs), 'imports': imports, 'xor_key': '0x%02x' % key,
             'config': cfg, 'persistence': persistence, 'iocs': iocs, 'decoys': decoys,
             'sections': [{'name': n, 'size': s, 'entropy': entropy(blob[o:o + s])} for n, o, s in sections],
             'sample': 'sample/updater-train-%s.bin' % tag}
    custody = {'case': CASE, 'note': 'FAKE teaching record',
               'items': [{'id': 'E-1', 'description': 'updater.exe collected from portal01 '
                          '(C:\\ProgramData\\PortalSync\\updater.exe); not distributed and not part of this exercise',
                          'sha256': digest(b'E-1-%d' % seed), 'collected_by': 'jdoe',
                          'collected': '2026-11-04T13:4%d:%02dZ' % (rng.randrange(10), rng.randrange(60)),
                          'storage': 'evidence locker, sealed bag NS-B-0412'},
                         {'id': 'E-2', 'description': 'TRAINING STAND-IN built for static triage practice',
                          'file': truth['sample'], 'sha256': recorded, 'received_by': 'jlee',
                          'received': '2027-01-12T09:%02d:%02dZ' % (rng.randrange(60), rng.randrange(60))}],
               'transfers': [{'item': 'E-2', 'from': 'jlee', 'to': 'analysis folder on the lab ext4 disk',
                              'purpose': 'static triage', 'approved_by': 'pwalsh',
                              'at': '2027-01-12T10:%02d:00Z' % rng.randrange(60)}]}
    note = ('FAKE teaching case note. Northstar Security, case %s (portal incident follow-up).\n'
            'Written by jlee on 2027-01-12 (UTC). Scope and approvals: pwalsh.\n\n'
            'The file in sample/ is a TRAINING STAND-IN built for this exercise from traits in the case notes:\n'
            'an encoded beacon configuration, persistence names and imports like the ones the service install\n'
            'suggested. It is not the updater.exe collected from portal01, which stays in the evidence locker\n'
            '(custody item E-1). The stand-in is custody item E-2.\n\n'
            'Task: static triage only. Do not execute, load or emulate the sample. Record the hashes and check\n'
            'them against custody, then the format facts, sections with entropy, imports, the decoded\n'
            'configuration, persistence names and the IOC list, as rules.json says.\n\n'
            'Handling: the sample stays in this folder on the Linux disk. It is never copied to a Windows drive.\n'
            % CASE)
    note += ('Execution canary: if this ELF file is ever run, it writes %s in its working folder.\n'
             'Finding that file means someone executed the sample.\n' % canary if canary else
             'This is a PE file. It must never be run: inside WSL an MZ file is handed to Windows.\n')
    return blob, truth, custody, note


def state_files(state):
    return sorted(p.relative_to(state).as_posix() for p in state.rglob('*')
                  if p.is_file() and p.name != 'manifest.json')


def make(seed, out):
    if str(out.resolve()).startswith('/mnt/'):
        raise SystemExit('refusing to write a sample under /mnt (a Windows drive); use a folder in your Linux home')
    rng = random.Random(seed)
    for attempt in range(1, 1001):
        built = build(rng, seed)
        if built:
            break
    else:
        raise ValueError('seed produced no valid sample')
    blob, truth, custody, note = built
    truth['attempts'] = attempt
    out.mkdir(parents=True, exist_ok=False)
    (out / 'sample').mkdir()
    (out / 'case').mkdir()
    sample = out / truth['sample']
    sample.write_bytes(blob)
    sample.chmod(0o444)
    (out / 'case/case-note.txt').write_text(note, encoding='utf-8')
    dump_json(out / 'case/custody.json', custody)
    dump_json(out / 'case/rules.json', RULES)
    dump_json(out / 'truth.json', truth)
    dump_json(out / 'manifest.json', {n: digest((out / n).read_bytes()) for n in state_files(out)})
    print('Created a TRAINING STAND-IN triage package: one %d-byte sample (never execute it), case note, custody '
          'record, rules' % len(blob))


def canaries(*places):
    found = []
    for place, deep in places:
        if place.is_dir():
            found += [p for p in (place.rglob('*') if deep else place.iterdir()) if p.name.startswith(CANARY)]
    return found


def load_state(state):
    manifest = json.loads((state / 'manifest.json').read_text())
    if set(manifest) != set(state_files(state)) or len(manifest) != 5:
        raise ValueError('state manifest entries')
    for name in manifest:
        p = state / name
        if p.is_symlink() or digest(p.read_bytes()) != manifest[name]:
            raise ValueError('state integrity mismatch')
    truth = json.loads((state / 'truth.json').read_text())
    if json.loads((state / 'case/rules.json').read_text()) != RULES or truth['sample'] not in manifest:
        raise ValueError('state schema')
    if digest((state / truth['sample']).read_bytes()) != truth['sha256']:
        raise ValueError('state schema')
    return truth, manifest


# The learner starts under a tiny wrapper that sets a kernel CPU limit and lowers its priority, then
# replaces itself with the learner. RLIMIT_CPU is enforced by CPU accounting, not by a timer, and survives
# exec, so a busy loop is stopped even when a loaded VM delays timers. Soft and hard limits are equal, so the
# kernel sends SIGKILL rather than SIGXCPU, and RLIMIT_CORE is 0: a SIGXCPU core dump on this VM could keep
# the learner in the dump path for tens of seconds. The wall-clock timeout covers sleeping or blocked
# learners. Neither limit is an OS sandbox.
WRAP = ('import os, resource, sys\n'
        'resource.setrlimit(resource.RLIMIT_CORE, (0, 0))\n'
        'resource.setrlimit(resource.RLIMIT_CPU, (4, 4))\n'
        'os.nice(10)\n'
        'os.execv(sys.executable, [sys.executable, "-I"] + sys.argv[1:])\n')


def kill_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def run_learner(script, public):
    # A new session per learner, so a timeout kills the learner and any children it started.
    process = subprocess.Popen([sys.executable, '-I', '-c', WRAP, str(script), str(public)],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        cwd=public.parent, start_new_session=True)
    try:
        stdout, _ = process.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        kill_group(process)
        for pipe in (process.stdout, process.stderr):
            try:
                pipe.close()
            except OSError:
                pass
        process.wait()
        raise
    finally:
        kill_group(process)
    # SIGXCPU or SIGKILL from the CPU limit is a nonzero return code: a failed learner, never a pass.
    if process.returncode or len(stdout) > 200000:
        raise ValueError('learner process failed or output too large')
    return stdout


def texts(answer):
    out = [answer['xor_key']] + list(answer['config']) + list(answer['config'].values())
    return out + answer['persistence'] + answer['iocs']


def grade(answer, truth):
    if not isinstance(answer, dict) or set(answer) != set(KEYS):
        raise ValueError('learner output must be one JSON object with exactly the keys in rules.json output')
    lists = ('libraries', 'imports', 'persistence', 'iocs')
    if (not all(isinstance(answer[k], list) and all(isinstance(x, str) for x in answer[k]) for k in lists)
            or not isinstance(answer['config'], dict) or not all(isinstance(v, str) for v in answer['config'].values())
            or not isinstance(answer['xor_key'], str) or not isinstance(answer['summary'], str)
            or not isinstance(answer['sections'], list) or type(answer['size']) is not int
            or not isinstance(answer['custody_match'], bool)):
        raise ValueError('wrong value types: see rules.json')
    if any(len(set(answer[k])) != len(answer[k]) for k in lists):
        raise ValueError('duplicate entry in a list')
    d = truth['decoys']
    all_text = texts(answer)
    if any(m in s for m in d['encoded'] for s in all_text):
        raise ValueError('reported the encoded config instead of the decoded one')
    if any(m in s for m in d['old_values'] for s in all_text):
        raise ValueError('reported a value from an encoded blob that the decoder never reads')
    if answer['xor_key'].lower() == d['old_key']:
        raise ValueError('xor_key is the retired key from a comment, not the key the decoder uses')
    if any(m in s for m in d['url'] for s in all_text):
        raise ValueError('reported the plain-text update URL, which the decoder never uses')
    if any(CANARY in s for s in all_text):
        raise ValueError('reported the lab execution canary as an indicator')
    for k in ('md5', 'sha1', 'sha256', 'size'):
        if answer[k] != truth[k]:
            raise ValueError('%s does not match the sample' % k)
    if answer['custody_match'] != truth['custody_match']:
        raise ValueError('custody_match is wrong: compare your sha256 with custody item E-2')
    for k in ('format', 'machine', 'entry_point', 'imphash'):
        if answer[k] != truth[k]:
            raise ValueError('%s is wrong' % k)
    secs = answer['sections']
    if (not all(isinstance(s, dict) and set(s) == {'name', 'size', 'entropy'} for s in secs)
            or [s['name'] for s in secs] != [s['name'] for s in truth['sections']]):
        raise ValueError('section names or order differ from the section header table')
    for s, t in zip(secs, truth['sections']):
        if s['size'] != t['size'] or type(s['size']) is not int:
            raise ValueError('size of section %s is wrong' % t['name'])
        if type(s['entropy']) not in (int, float) or abs(s['entropy'] - t['entropy']) > 0.01:
            raise ValueError('entropy of section %s is not within 0.01' % t['name'])
    for k in ('libraries', 'imports', 'persistence', 'iocs'):
        missing, extra = set(truth[k]) - set(answer[k]), set(answer[k]) - set(truth[k])
        if missing or extra:
            raise ValueError('%s differ: %d missing, %d extra' % (k, len(missing), len(extra)))
    if answer['xor_key'] != truth['xor_key']:
        raise ValueError('xor_key is wrong')
    if answer['config'] != truth['config']:
        raise ValueError('config differs from the decoded text')
    if not 20 <= len(answer['summary']) <= 600:
        raise ValueError('summary must be 20 to 600 characters')
    return 3 + bool(d['canary'])


def check(state, submission):
    try:
        found = canaries((state, True), (submission, True), (state.parent, False), (submission.parent, False))
        if found:
            raise ValueError('execution canary %s found: the sample was executed' % found[0].name)
        truth, manifest = load_state(state)
        script = (submission / 'triage.py').resolve()
        if not script.is_file():
            raise ValueError('missing triage.py')
        # Native /tmp keeps the learner's working files off slow or shared mounts. The sample copy is not
        # executable; the canary scan covers this whole folder after the run.
        with tempfile.TemporaryDirectory(prefix='northstar-mission26-', dir='/tmp') as scratch:
            package = Path(scratch) / 'package'
            for name in manifest:
                if name != 'truth.json':
                    (package / name).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(state / name, package / name)
            public = Path(scratch) / 'public.json'
            dump_json(public, {'package': str(package), 'sample': truth['sample']})
            try:
                raw = run_learner(script, public)
            finally:
                found = canaries((Path(scratch), True), (submission, True), (state, True))
            if found:
                raise ValueError('execution canary %s found after the run: the sample was executed' % found[0].name)
        answer = json.loads(raw)
        decoys = grade(answer, truth)
        if load_state(state)[1] != manifest:
            raise ValueError('state changed during check')
        dump_json(submission / 'checked-triage.json', answer)
        print('PASS: hashes, size and custody result exact; format facts exact; %d sections within 0.01 entropy; '
              '%d imports; decoded config of %d fields; %d persistence names and %d IOCs exact; %d decoys not '
              'reported; no execution canary found' % (len(truth['sections']), len(truth['imports']),
                                                         len(truth['config']), len(truth['persistence']),
                                                         len(truth['iocs']), decoys))
        print('Manual review: summary clarity, and the custody follow-up when custody_match is false')
        return 0
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.TimeoutExpired) as e:
        if isinstance(e, ValueError):
            print('FAIL:', str(e).split('\n')[0][:200])
        elif isinstance(e, (OSError, subprocess.TimeoutExpired)):
            print('FAIL: local process or timeout failure')
        else:
            print('FAIL: malformed learner output or state')
        return 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    p = commands.add_parser('make')
    p.add_argument('--seed', type=int, required=True)
    p.add_argument('--out', type=Path, required=True)
    p = commands.add_parser('check')
    p.add_argument('state', type=Path)
    p.add_argument('submission', type=Path)
    args = parser.parse_args()
    if args.command == 'make':
        make(args.seed, args.out)
        return 0
    return check(args.state.resolve(), args.submission.resolve())


if __name__ == '__main__':
    raise SystemExit(main())

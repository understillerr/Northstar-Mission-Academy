#!/usr/bin/env python3
"""Minimal EVTX writer for course teaching data.

Writes a Windows XML event log file (.evtx, format version 3) holding made-up events.
Each record carries its own inline template (BinXML with typed substitutions), the way
Windows stores events, so readers see typed values (EventID as a number, SystemTime as
a FILETIME, SIDs as SIDs). Deterministic: the same events give the same bytes.

Format sources: libyal libevtx "Windows XML Event Log (EVTX) format" documentation, and the
structure of a real Security log checked with chainsaw dump.
"""
import hashlib, struct, zlib
from datetime import datetime, timezone

CHUNK = 65536
EVENT_NS = 'http://schemas.microsoft.com/win/2004/08/events/event'

# Value types
T_NULL, T_STR, T_U8, T_U16, T_U32, T_U64 = 0x00, 0x01, 0x04, 0x06, 0x08, 0x0A
T_BIN, T_GUID, T_FILETIME, T_SID, T_HEX32, T_HEX64 = 0x0E, 0x0F, 0x11, 0x13, 0x14, 0x15


def filetime(iso):
    """'2026-11-03T11:38:52.1234567Z' -> 100 ns ticks since 1601-01-01 UTC."""
    main, _, frac = iso.rstrip('Z').partition('.')
    dt = datetime.strptime(main, '%Y-%m-%dT%H:%M:%S').replace(tzinfo=timezone.utc)
    ticks = int((dt - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds()) * 10**7
    return ticks + int((frac + '0000000')[:7]) if frac else ticks


def guid_bytes(text):
    """'{54849625-5478-4994-A5BA-3E3B0328C30D}' -> 16 bytes, Windows (mixed-endian) layout."""
    h = text.strip('{}').replace('-', '')
    b = bytes.fromhex(h)
    return b[3::-1] + b[5:3:-1] + b[7:5:-1] + b[8:]


def sid_bytes(text):
    """'S-1-5-21-1-2-3-1001' -> binary SID."""
    parts = text.split('-')
    rev, auth, subs = int(parts[1]), int(parts[2]), [int(x) for x in parts[3:]]
    return struct.pack('<BB', rev, len(subs)) + auth.to_bytes(6, 'big') + b''.join(
        struct.pack('<I', s) for s in subs)


def encode_value(vtype, value):
    if vtype == T_NULL or value is None:
        return b''
    if vtype == T_STR:
        return value.encode('utf-16-le')
    if vtype == T_U8:
        return struct.pack('<B', value)
    if vtype == T_U16:
        return struct.pack('<H', value)
    if vtype in (T_U32, T_HEX32):
        return struct.pack('<I', value)
    if vtype in (T_U64, T_HEX64):
        return struct.pack('<Q', value)
    if vtype == T_GUID:
        return guid_bytes(value)
    if vtype == T_BIN:
        return bytes.fromhex(value)
    if vtype == T_FILETIME:
        return struct.pack('<Q', filetime(value))
    if vtype == T_SID:
        return sid_bytes(value)
    raise ValueError(vtype)


def name_hash(name):
    h = 0
    for ch in name:
        h = (h * 65599 + ord(ch)) & 0xFFFFFFFF
    return h & 0xFFFF


class BinXml:
    """Builds BinXML bytes; positions are chunk-relative so names can be stored inline."""

    def __init__(self, base):
        self.base = base          # chunk offset where self.buf[0] will sit
        self.buf = bytearray()

    def pos(self):
        return self.base + len(self.buf)

    def u8(self, v): self.buf += struct.pack('<B', v)
    def u16(self, v): self.buf += struct.pack('<H', v)
    def u32(self, v): self.buf += struct.pack('<I', v)

    def name(self, text):
        # Name reference pointing at the very next byte = the name is stored inline here.
        self.u32(self.pos() + 4)
        self.u32(0)                     # next name in the hash bucket (none)
        self.u16(name_hash(text))
        self.u16(len(text))
        self.buf += text.encode('utf-16-le') + b'\x00\x00'

    def fragment_header(self):
        self.buf += bytes([0x0F, 1, 1, 0])

    def text(self, s):
        self.u8(0x05)
        self.u8(T_STR)
        self.u16(len(s))
        self.buf += s.encode('utf-16-le')

    def element(self, tag, attrs=(), content=None):
        """attrs: list of (name, ('text', str) | ('sub', id, type, optional)).
        content: None (empty), ('text', str), ('sub', id, type, optional) or list of child callables."""
        start = len(self.buf)
        self.u8(0x41 if attrs else 0x01)
        self.u16(0xFFFF)                # dependency identifier: none
        size_at = len(self.buf)
        self.u32(0)                     # data size, patched below
        self.name(tag)
        if attrs:
            alist_at = len(self.buf)
            self.u32(0)                 # attribute list size, patched below
            for i, (aname, aval) in enumerate(attrs):
                self.u8(0x46 if i < len(attrs) - 1 else 0x06)
                self.name(aname)
                self.value(aval)
            struct.pack_into('<I', self.buf, alist_at, len(self.buf) - alist_at - 4)
        if content is None:
            self.u8(0x03)               # close empty element
        else:
            self.u8(0x02)               # close start element
            if isinstance(content, list):
                for child in content:
                    child(self)
            else:
                self.value(content)
            self.u8(0x04)               # end element
        struct.pack_into('<I', self.buf, size_at, len(self.buf) - size_at - 4)
        return start

    def value(self, v):
        if v[0] == 'text':
            self.text(v[1])
        else:
            _, sid, vtype, optional = v
            self.u8(0x0E if optional else 0x0D)
            self.u16(sid)
            self.u8(vtype)


def E(tag, attrs=(), content=None):
    return lambda b: b.element(tag, attrs, content)


class Subs:
    """Collects substitution values in order and hands out their ids."""

    def __init__(self):
        self.items = []

    def __call__(self, vtype, value, optional=False):
        self.items.append((vtype, value))
        return ('sub', len(self.items) - 1, vtype, optional)


def record_tree(ev, subs):
    """Event XML tree for one event dict; returns the root element callable."""
    s = ev['system']
    prov_attrs = [('Name', subs(T_STR, s['provider']))]
    if s.get('guid'):
        prov_attrs.append(('Guid', subs(T_GUID, s['guid'])))
    if s.get('source_name'):
        prov_attrs.append(('EventSourceName', subs(T_STR, s['source_name'])))
    eid_attrs = [('Qualifiers', subs(T_U16, s['qualifiers']))] if 'qualifiers' in s else []
    system = [
        E('Provider', prov_attrs),
        E('EventID', eid_attrs, subs(T_U16, s['event_id'])),
        E('Version', (), subs(T_U8, s.get('version', 0))),
        E('Level', (), subs(T_U8, s.get('level', 0))),
        E('Task', (), subs(T_U16, s.get('task', 0))),
        E('Opcode', (), subs(T_U8, s.get('opcode', 0))),
        E('Keywords', (), subs(T_HEX64, s['keywords'])),
        E('TimeCreated', [('SystemTime', subs(T_FILETIME, s['time']))]),
        E('EventRecordID', (), subs(T_U64, s['record_id'])),
        E('Correlation'),
        E('Execution', [('ProcessID', subs(T_U32, s['pid'])), ('ThreadID', subs(T_U32, s['tid']))]),
        E('Channel', (), subs(T_STR, s['channel'])),
        E('Computer', (), subs(T_STR, s['computer'])),
        E('Security', [('UserID', subs(T_SID, s['user_sid']))]) if s.get('user_sid') else E('Security'),
    ]
    data = []
    for dname, vtype, val in ev['data']:
        if val is None or val == '':
            data.append(E('Data', [('Name', ('text', dname))]))
        else:
            data.append(E('Data', [('Name', ('text', dname))], subs(vtype, val)))
    return E('Event', [('xmlns', ('text', EVENT_NS))],
             [E('System', (), system), E('EventData', (), data)])


def record_bytes(ev, chunk_pos):
    """One event record placed at chunk offset chunk_pos."""
    s = ev['system']
    b = BinXml(chunk_pos + 24)
    b.fragment_header()
    # Template instance with an inline definition
    b.u8(0x0C)
    b.u8(0x01)
    b.u32(0)                            # template identifier (unused)
    b.u32(b.pos() + 4)                  # definition offset = right here (inline)
    b.u32(0)                            # next template definition offset
    gid = hashlib.md5(('%s/%s' % (s['channel'], s['record_id'])).encode()).digest()
    b.buf += gid
    dsize_at = len(b.buf)
    b.u32(0)                            # definition data size, patched below
    def_start = len(b.buf)
    subs = Subs()
    b.fragment_header()
    record_tree(ev, subs)(b)
    b.u8(0x00)                          # end of definition fragment
    struct.pack_into('<I', b.buf, dsize_at, len(b.buf) - def_start)
    # Instance data: descriptors, then values
    vals = [encode_value(t, v) for t, v in subs.items]
    b.u32(len(vals))
    for (t, _), raw in zip(subs.items, vals):
        b.u16(len(raw))
        b.u8(t if raw else T_NULL)
        b.u8(0)
    for raw in vals:
        b.buf += raw
    b.u8(0x00)                          # end of record fragment
    body = bytes(b.buf)
    size = 24 + len(body) + 4
    size += (-size) % 8                 # keep records 8-byte aligned
    pad = size - 24 - len(body) - 4
    rec = struct.pack('<4sIQQ', b'\x2a\x2a\x00\x00', size, s['record_id'], filetime(s['time']))
    return rec + body + b'\x00' * pad + struct.pack('<I', size)


def chunk_bytes(events, first_num):
    data = bytearray()
    pos = 512
    last_off = 512
    for ev in events:
        rec = record_bytes(ev, pos)
        last_off = pos
        data += rec
        pos += len(rec)
    if pos > CHUNK:
        raise ValueError('events do not fit in one chunk')
    free = pos
    hdr = bytearray(512)
    first_id = events[0]['system']['record_id']
    last_id = events[-1]['system']['record_id']
    struct.pack_into('<8sQQQQIIII', hdr, 0, b'ElfChnk\x00', first_num, first_num + len(events) - 1,
                     first_id, last_id, 128, last_off, free, zlib.crc32(bytes(data)))
    struct.pack_into('<I', hdr, 124, zlib.crc32(bytes(hdr[:120]) + bytes(hdr[128:512])))
    chunk = bytes(hdr) + bytes(data)
    return chunk + b'\x00' * (CHUNK - len(chunk))


def write_evtx(path, events):
    """events: list of dicts, record ids 1..n in order, all in one chunk."""
    chunk = chunk_bytes(events, 1)
    hdr = bytearray(4096)
    last_id = events[-1]['system']['record_id']
    struct.pack_into('<8sQQQIHHHH', hdr, 0, b'ElfFile\x00', 0, 0, last_id + 1, 128, 2, 3, 4096, 1)
    struct.pack_into('<I', hdr, 120, 0)              # flags: clean
    struct.pack_into('<I', hdr, 124, zlib.crc32(bytes(hdr[:120])))
    with open(path, 'wb') as f:
        f.write(bytes(hdr) + chunk)

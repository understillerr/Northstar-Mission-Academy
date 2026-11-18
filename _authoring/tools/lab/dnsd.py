"""Tiny authoritative DNS server for course labs (stdlib only, UDP).
usage: python3 dnsd.py BIND_ADDR ZONE.json [--log FILE]
ZONE.json: {"ttl": 300, "records": {"portal.lab.test.": {"A": ["10.20.40.10"]},
  "lab.test.": {"MX": [[10, "mail.lab.test."]], "TXT": ["v=spf1 -all"], "NS": ["ns1.lab.test."]},
  "www.lab.test.": {"CNAME": ["portal.lab.test."]},
  "10.40.20.10.in-addr.arpa.": {"PTR": ["portal.lab.test."]}}}
Names it doesn't know get NXDOMAIN; known names without the asked type get NODATA.
"""
import ipaddress, json, socket, struct, sys, time
T = {'A': 1, 'NS': 2, 'CNAME': 5, 'PTR': 12, 'MX': 15, 'TXT': 16, 'AAAA': 28}
TN = {v: k for k, v in T.items()}
bind, zf = sys.argv[1], sys.argv[2]
log = open(sys.argv[sys.argv.index('--log') + 1], 'a') if '--log' in sys.argv else None
Z = json.load(open(zf)); TTL = Z.get('ttl', 300)
R = {k.lower(): v for k, v in Z['records'].items()}

def name(n):
    out = b''
    for p in n.rstrip('.').split('.'):
        if p: out += bytes([len(p)]) + p.encode()
    return out + b'\0'

def rdata(t, v):
    if t == 'A': return socket.inet_aton(v)
    if t == 'AAAA': return ipaddress.IPv6Address(v).packed
    if t in ('NS', 'CNAME', 'PTR'): return name(v)
    if t == 'MX': return struct.pack('>H', v[0]) + name(v[1])
    if t == 'TXT':
        b = v.encode(); return bytes([len(b)]) + b

def parse_q(d):
    i, labels = 12, []
    while d[i]:
        l = d[i]; labels.append(d[i + 1:i + 1 + l].decode()); i += 1 + l
    qt, qc = struct.unpack('>HH', d[i + 1:i + 5])
    return '.'.join(labels).lower() + '.', qt, d[12:i + 5]

def answer(d):
    tid, flags = struct.unpack('>HH', d[:4])
    q, qt, qraw = parse_q(d)
    ans, rcode, cur = [], 0, q
    for _ in range(8):
        recs = R.get(cur)
        if recs is None: break
        if TN.get(qt) in recs:
            ans += [(cur, TN[qt], v) for v in recs[TN[qt]]]; break
        if 'CNAME' in recs and qt != T['CNAME']:
            ans.append((cur, 'CNAME', recs['CNAME'][0])); cur = recs['CNAME'][0].lower(); continue
        break
    if not ans and q not in R: rcode = 3
    rd = flags & 0x0100
    hdr = struct.pack('>HHHHHH', tid, 0x8400 | rd | rcode, 1, len(ans), 0, 0)
    body = b''
    for n, t, v in ans:
        r = rdata(t, v); body += name(n) + struct.pack('>HHIH', T[t], 1, TTL, len(r)) + r
    return hdr + qraw + body, q, TN.get(qt, str(qt)), rcode

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((bind, 53))
while True:
    d, a = s.recvfrom(512)
    try:
        resp, q, qt, rc = answer(d); s.sendto(resp, a)
        if log: log.write('%s query %s %s from %s rcode=%d\n' % (time.strftime('%Y-%m-%dT%H:%M:%S%z'), q, qt, a[0], rc)); log.flush()
    except Exception as e:
        if log: log.write('error %r\n' % e); log.flush()

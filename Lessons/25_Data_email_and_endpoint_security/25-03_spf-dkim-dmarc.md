# Lesson 25.3: Email authentication: SPF, DKIM and DMARC

Module 25: Data, email and endpoint security · about 115 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

On October 3, 2023, Google announced that from February 2024 anyone sending more than 5,000 messages a day to Gmail addresses would have to authenticate their mail strongly, offer one-click unsubscribe and keep spam complaints low. Yahoo said it would do the same. Microsoft followed for Outlook.com, Hotmail and Live addresses from May 5, 2025, and rejects non-compliant bulk mail. Mail that cannot prove where it came from now gets delayed or refused by the biggest mailbox providers. The standards behind that proof also changed recently: in May 2026 the IETF published DMARC as a standards-track RFC, RFC 9989, replacing the 2015 informational RFC 7489.

Northstar has a reason of its own. In [Analyzing a phishing report](../14_Logging_SIEM_and_security_operations/14-05_phishing-analysis.md) (Lesson 14.5), a message claiming to be the lab.test service desk arrived with `dmarc=fail (p=none)`. The receiving server knew the message was not authentic and delivered it anyway, because lab.test had told receivers to do exactly that. This lesson sets up the three records behind that verdict and moves the policy from watching to enforcing.

## Before you start

- Recall TXT and MX records from [DNS](../05_Core_network_services/05-01_dns.md) (Lesson 5.1), and the Envelope, Header From and SMTP from [Email protocols](../05_Core_network_services/05-06_email-protocols.md) (Lesson 5.6).
- Digital signatures come from [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3); the Authentication-Results header from [Analyzing a phishing report](../14_Logging_SIEM_and_security_operations/14-05_phishing-analysis.md) (Lesson 14.5).
- Work in WSL2 Ubuntu 24.04 (or the lab guest running Ubuntu 24.04) as an ordinary user. Tested on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2) on November 13, 2026, with Python 3.12.3, swaks 20240103.0, dig from bind9-dnsutils 9.18.39, python3-dnspython 2.6.1, dkimpy (python3-dkim) 1.1.6, pyspf (python3-spf) 2.0.14 and python3-cryptography 41.0.7; every captured output in this lesson was confirmed there. The SMTP auditing section adds python3-aiosmtpd 1.4.4, Nmap 7.94SVN and OpenSSL 3.0.13; its blocks were run the same way on December 10, 2026.

Install the tools once if you don't have them.

This command changes your system, needs internet access and your sudo password, and is for WSL2 or the lab guest only:

**Linux**

```bash
# Install the mail, DNS and Python packages this lesson uses
sudo apt install swaks bind9-dnsutils python3-dnspython python3-dkim python3-spf python3-cryptography python3-aiosmtpd nmap
```

On the test system every package was already installed. If one is missing, the blocks stop early rather than give wrong answers: without dig, the first worked example prints a `dig: command not found` message and empty values; without swaks, the second worked example stops before it prints any `sent` line; without a Python library, a block ends with `ModuleNotFoundError: No module named 'dkim'` (or `'spf'`, `'dns'` or `'cryptography'`). Without python3-aiosmtpd or Nmap, the SMTP auditing blocks stop with an error; read their captured outputs. Install the missing package and rerun the blocks in order. If you can't install software (no sudo or no internet), read the worked examples and their captured outputs, and do Part 4 of the Try it, which needs no commands.

Everything runs on loopback: a teaching DNS server on 127.0.0.1:25300 answers for the made-up zones, and a teaching mail receiver listens on 127.0.0.1:25301. The SMTP auditing section adds two teaching mail servers on 127.0.0.1:25310 and 25311. Loopback addresses such as 127.0.0.77 stand for the lab addresses in `addrmap.json`. The keys, messages and invoice are FAKE. `mailauth.py` implements a stated subset of the standards and prints, beside each verdict, what the reference libraries pyspf and dkimpy say.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Read SPF, DKIM and DMARC records and predict what each checks.
- Explain identifier alignment and why DMARC can pass when SPF fails.
- Verify messages against those records and read the Authentication-Results they produce.
- Plan a move from p=none to reject using aggregate reports, and predict what breaks forwarded mail.
- Audit your own SMTP server for open relaying, VRFY user enumeration, STARTTLS and AUTH before TLS, and name the Postfix setting behind each finding.

## SPF, DKIM and DMARC

### The problem

SMTP lets any server claim any sender, in the envelope and in the `From:` line alike. The receiving server needs ways to ask the domain owner, in DNS, "did you send this?" Three standards answer three different parts of that question, and only together do they protect the address people actually see.

### SPF: which servers may use the envelope domain

**Sender Policy Framework (SPF)** is a DNS TXT record in which a domain lists the hosts allowed to send mail with that domain in the SMTP `MAIL FROM` (the envelope), and a check of the connecting server's IP address against that list. The record is a list of mechanisms read left to right: `ip4:` for addresses, `a` and `mx` for the domain's own hosts, `include:` to borrow another domain's list, and `all` at the end to match everything else. A qualifier in front of each sets the result: `-` fail, `~` softfail, `?` neutral, `+` (the default) pass.

RFC 7208 caps the terms that need DNS lookups (the `include`, `a`, `mx`, `ptr` and `exists` mechanisms and the `redirect` modifier) at 10 per check, counting the lookups inside included records too: a check that needs an eleventh stops with a permanent error, `permerror`. It also says no more than two lookups should come back empty (void lookups).

Besides `MAIL FROM`, RFC 7208 lets a receiver check the name the client gave in `HELO`, and when `MAIL FROM` is empty, as in a bounce message, it checks `postmaster@` plus the HELO name instead.

SPF has two gaps. It checks the envelope, not the `From:` line the reader sees. And it checks the last hop only: when a mailing list or forwarder relays a message and keeps the original envelope sender, SPF fails, as RFC 7208's section on mediators warns.

### DKIM: a signature that travels with the message

**DomainKeys Identified Mail (DKIM)** is a standard in which a sending domain signs selected header fields and the body of each message with a private key and publishes the public key in DNS, so receivers can verify that the message is unchanged since signing and was signed by that domain. The signature sits in a `DKIM-Signature:` header: `d=` names the signing domain, `h=` the signed headers, `bh=` a hash of the body, `b=` the signature itself. A **DKIM selector** is the `s=` label that tells receivers where to find the key: `<selector>._domainkey.<domain>`. Selectors let a domain run several keys at once, which is how keys are rotated without breaking mail in transit. RSA with SHA-256 is the classic algorithm; RFC 8463 added Ed25519. RFC 8301 requires RSA keys of at least 1024 bits, recommends at least 2048 (the size the lab uses) and forbids the old rsa-sha1.

The `c=` tag picks canonicalization, the rules that tidy headers and body into a standard form before hashing, written header/body (for example `relaxed/relaxed`). `simple` leaves headers exactly as they are and only ignores empty lines at the end of the body. `relaxed` lowercases header field names (not their values), unfolds headers that were split over several lines, turns runs of spaces and tabs into one space, drops whitespace at line ends and ignores empty lines at the end of the body. Neither tolerates a changed word, and relaxed does not tolerate a change of case inside a header's value. A signature may also carry `l=`, a body length: only the first that many bytes of the body are signed, so anyone can add text after them and the signature still verifies. RFC 6376 warns about this, and the lab's verifier refuses `l=` for that reason.

### DMARC: alignment with the visible sender

**Domain-based Message Authentication, Reporting and Conformance (DMARC)** is a DNS policy, published at `_dmarc.<domain>`, that tells receivers to accept a message as authentic for its `From:` domain only when SPF or DKIM passes for a domain aligned with it, what to do with messages that fail, and where to send reports. **Identifier alignment** is the requirement that a domain authenticated by SPF or DKIM matches the domain in the `From:` header: exactly in strict mode, or within the same organizational domain in the default relaxed mode. That is the piece SPF and DKIM lack: an attacker can pass SPF for a domain they own while showing yours.

The policy tag `p=` says `none` (monitor only), `quarantine` (treat as suspicious) or `reject`. RFC 9989 brings in `np=` (first defined in the experimental RFC 9091) for subdomains that do not exist, keeps `sp=` for those that do, and replaces the old `pct=` with `t=y`, a testing flag: it asks receivers not to apply the policy as written, and the domain owner expects them to apply one level less (quarantine instead of reject, none instead of quarantine). Receivers may still use local policy, so DMARC is a request, not a command.

How does a receiver find the record? It asks first for `_dmarc.` plus the From domain. If nothing is there, RFC 9989's DNS tree walk takes labels off the left of the name one at a time and asks again, up to the top-level domain and never more than eight queries, so mail from `news.lab.test`, which has no record of its own, is governed by `_dmarc.lab.test`. The same walk settles the organizational domain, the domain that owns a name for DMARC purposes: normally the name with the fewest labels that publishes a DMARC record (lab.test here), unless a record's `psd=` tag says otherwise (registries use `psd=y` to mark a public suffix). The walk replaces RFC 7489's use of the Public Suffix List, a published list of names such as `co.uk` under which anyone can register. When the record comes from a parent, `sp=` applies if the From domain exists and `np=` if DNS answers NXDOMAIN for it; without them, `p=` covers subdomains too.

### Worked example: publish the records

`dnsd25.py` is the teaching DNS server from [DNS](../05_Core_network_services/05-01_dns.md) (Lesson 5.1), extended to take a port and to split long TXT values: an RSA-2048 DKIM key does not fit in one 255-byte DNS string. `keys.py` makes the FAKE keys and the zone. `dns.sh` starts the server for the current block and stops it when the block ends.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m25lab/mail if it is not there yet and work in it
mkdir -p ~/m25lab/mail && cd ~/m25lab/mail
# Write dnsd25.py: the course's teaching DNS server, extended to take a port and split long TXT values
cat > dnsd25.py <<'PYEOF'
"""Module 25 copy of the course DNS lab server (tools/lab/dnsd.py is not changed).
Changes: a port argument, TXT values longer than 255 bytes are split into 255-byte
character-strings (RFC 1035 3.3.14; DKIM keys need this), and 'stop after N seconds' is left to the caller.
usage: python3 dnsd25.py BIND_ADDR PORT ZONE.json [--log FILE]
"""
import ipaddress, json, socket, struct, sys, time
T = {'A': 1, 'NS': 2, 'CNAME': 5, 'PTR': 12, 'MX': 15, 'TXT': 16, 'AAAA': 28}
TN = {v: k for k, v in T.items()}
bind, port, zf = sys.argv[1], int(sys.argv[2]), sys.argv[3]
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
        b = v.encode(); out = b''
        for i in range(0, max(len(b), 1), 255):
            c = b[i:i + 255]; out += bytes([len(c)]) + c
        return out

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

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((bind, port))
while True:
    d, a = s.recvfrom(4096)
    try:
        resp, q, qt, rc = answer(d); s.sendto(resp, a)
        if log: log.write('%s query %s %s from %s rcode=%d bytes=%d\n' % (time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), q, qt, a[0], rc, len(resp))); log.flush()
    except Exception as e:
        if log: log.write('error %r\n' % e); log.flush()
PYEOF
# Write keys.py: makes the FAKE DKIM keys and the lab zone with its SPF, DKIM and DMARC records
cat > keys.py <<'PYEOF'
"""Make FAKE DKIM keys for lab.test (RSA 2048, selector sel1) and kestrel-lab.example (Ed25519 from a fixed
seed, selector k1), and write the lab zone with SPF, DKIM and DMARC records."""
import base64, hashlib, json
from cryptography.hazmat.primitives.asymmetric import rsa, ed25519
from cryptography.hazmat.primitives import serialization as S
rk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
open('sel1.pem', 'wb').write(rk.private_bytes(S.Encoding.PEM, S.PrivateFormat.TraditionalOpenSSL, S.NoEncryption()))
rpub = base64.b64encode(rk.public_key().public_bytes(S.Encoding.DER, S.PublicFormat.SubjectPublicKeyInfo)).decode()
seed = hashlib.sha256(b'FAKE-kestrel-k1-seed').digest()
open('k1.key', 'w').write(base64.b64encode(seed).decode())
epub = base64.b64encode(ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw)).decode()
zone = {'ttl': 300, 'records': {
  'lab.test.': {'MX': [[10, 'mail.lab.test.']], 'TXT': ['v=spf1 mx -all']},
  'mail.lab.test.': {'A': ['10.20.40.25']},
  'news.lab.test.': {'A': ['10.20.40.60']},
  '_dmarc.lab.test.': {'TXT': ['v=DMARC1; p=none; rua=mailto:dmarc-reports@lab.test']},
  'sel1._domainkey.lab.test.': {'TXT': ['v=DKIM1; k=rsa; p=' + rpub]},
  'kestrel-lab.example.': {'TXT': ['v=spf1 ip4:192.0.2.40 include:_spf.mailhost.example -all']},
  '_spf.mailhost.example.': {'TXT': ['v=spf1 ip4:192.0.2.41 -all']},
  '_dmarc.kestrel-lab.example.': {'TXT': ['v=DMARC1; p=reject']},
  'k1._domainkey.kestrel-lab.example.': {'TXT': ['v=DKIM1; k=ed25519; p=' + epub]}}}
json.dump(zone, open('zone.json', 'w'), indent=1)
PYEOF
# Make the keys and zone.json
python3 keys.py
# Write dns.sh: starts the DNS server on 127.0.0.1:25300 for the current block and stops it when the block ends
cat > dns.sh <<'SHEOF'
# Start the lab DNS server on 127.0.0.1:25300 for this block and stop it when the block ends.
python3 dnsd25.py 127.0.0.1 25300 zone.json --log dns.log & DNSPID=$!
trap 'kill $DNSPID 2>/dev/null; wait $DNSPID 2>/dev/null || true' EXIT
for i in $(seq 1 50); do dig @127.0.0.1 -p 25300 +short +time=1 +tries=1 lab.test MX > /dev/null 2>&1 && break; sleep 0.1; done
SHEOF
# Start the lab DNS server for this block
. ./dns.sh
# Define d: ask the lab DNS server (+short answers only, wait 2 seconds, 1 try)
d() { dig @127.0.0.1 -p 25300 +short +time=2 +tries=1 "$@"; }
# Show lab.test's SPF record (its TXT record)
echo "SPF  lab.test:              $(d TXT lab.test)"
# Show lab.test's mail server and that server's address
echo "MX   lab.test:              $(d MX lab.test) -> $(d A mail.lab.test)"
# Show lab.test's DMARC record
echo "DMARC _dmarc.lab.test:      $(d TXT _dmarc.lab.test)"
# Show the start of the sel1 DKIM key and how many DNS strings it is split into (counts the " " gaps, plus one)
echo "DKIM sel1._domainkey.lab.test: $(d TXT sel1._domainkey.lab.test | cut -c1-40)... ($(d TXT sel1._domainkey.lab.test | grep -o '" "' | wc -l | awk '{print $1+1}') strings)"
# Show Kestrel's SPF record
echo "SPF  kestrel-lab.example:   $(d TXT kestrel-lab.example)"
# Show Kestrel's DMARC record
echo "DMARC kestrel-lab.example:  $(d TXT _dmarc.kestrel-lab.example)"
)
```
```text
SPF  lab.test:              "v=spf1 mx -all"
MX   lab.test:              10 mail.lab.test. -> 10.20.40.25
DMARC _dmarc.lab.test:      "v=DMARC1; p=none; rua=mailto:dmarc-reports@lab.test"
DKIM sel1._domainkey.lab.test: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BA... (2 strings)
SPF  kestrel-lab.example:   "v=spf1 ip4:192.0.2.40 include:_spf.mailhost.example -all"
DMARC kestrel-lab.example:  "v=DMARC1; p=reject"
```

lab.test's SPF says: its MX hosts may send (`mail.lab.test`, 10.20.40.25), nothing else (`-all`). DMARC is `p=none` with reports to `dmarc-reports@lab.test`. dig shows the DKIM key as 2 quoted strings (the block counts the `" "` gaps between them); a DKIM verifier joins them with nothing in between before use, as RFC 6376 requires and `mailauth.py` does. Kestrel publishes `p=reject` and borrows a mail provider's list with `include:`.

Every block starts its servers on 127.0.0.1 only and stops them when it ends: the DNS server through the EXIT trap in dns.sh, the mail receiver after its last message or after 30 seconds at most. If a block instead prints a Python traceback ending in `OSError: [Errno 98] Address already in use`, an earlier run, for example one you interrupted, still holds port 25300 or 25301. Don't carry on: an old DNS server keeps answering from the zone it loaded when it started, so later changes to zone.json would not show. A leftover receiver exits by itself within 30 seconds. To find any lab server still running, run the block below (the brackets stop pgrep from matching its own command), stop each one it lists with `kill` and the number at the start of its line (for example `kill 4242`), and rerun the block that failed.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# List any lab DNS server or mail receiver still running, with its process number (the brackets stop pgrep matching itself)
pgrep -af '[d]nsd25.py|[s]mtprecv.py' || echo "no lab servers running"
)
```
```text
no lab servers running
```

### Worked example: send three messages

`smtprecv.py` is a minimal SMTP receiver that stores each message and records the client address, HELO and envelope. `sign.py` writes three FAKE messages. swaks then sends them from three loopback addresses: Joe Doe's (`jdoe`) message from lab.test's own server, Kestrel's invoice arriving through a mailing list host, and the spoof from 203.0.113.77, the attacker address from earlier modules.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/mail
# Write smtprecv.py: a loopback SMTP receiver that saves each message and logs client address, HELO and envelope
cat > smtprecv.py <<'PYEOF'
"""smtprecv.py: a loopback SMTP receiver for the lab (stdlib sockets; smtpd was removed in Python 3.12).
usage: python3 smtprecv.py PORT OUTDIR MAXMSGS
Accepts HELO/EHLO, MAIL FROM, RCPT TO, DATA, RSET, NOOP, QUIT. Stores each message as OUTDIR/msgN.eml with a
Received line added and writes OUTDIR/envelope.log. Exits after MAXMSGS messages. Binds 127.0.0.1 only.
"""
import os, socket, sys, time
port, out, maxm = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
os.makedirs(out, exist_ok=True)
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', port)); srv.listen(5)
count = 0
while count < maxm:
    c, addr = srv.accept(); f = c.makefile('rb')
    def say(s): c.sendall(s.encode() + b'\r\n')
    say('220 mx.lab.test ESMTP northstar-lab')
    helo, mfrom, rcpts = '', '', []
    while True:
        try:
            line = f.readline()
        except OSError:                 # a port probe that connects and resets is not a client
            break
        if not line: break
        cmd = line.decode(errors='replace').rstrip('\r\n'); up = cmd.upper()
        if up.startswith(('EHLO', 'HELO')):
            helo = cmd[5:].strip(); say('250 mx.lab.test')
        elif up.startswith('MAIL FROM:'):
            mfrom = cmd[10:].strip(); rcpts = []; say('250 OK')
        elif up.startswith('RCPT TO:'):
            rcpts.append(cmd[8:].strip()); say('250 OK')
        elif up == 'DATA':
            say('354 end with .'); lines = []
            while True:
                l = f.readline()
                if l in (b'.\r\n', b'.\n', b''): break
                lines.append(l[1:] if l.startswith(b'..') else l)
            count += 1
            stamp = time.strftime('%a, %d %b %Y %H:%M:%S +0000', time.gmtime())
            rec = 'Received: from %s (%s [%s])\r\n\tby mx.lab.test with ESMTP id m%d; %s\r\n' % (helo, helo, addr[0], count, stamp)
            open(os.path.join(out, 'msg%d.eml' % count), 'wb').write(rec.encode() + b''.join(lines))
            open(os.path.join(out, 'envelope.log'), 'a').write('msg%d client=%s helo=%s mail_from=%s rcpt=%s\n' % (count, addr[0], helo, mfrom, ','.join(rcpts)))
            say('250 queued as m%d' % count)
        elif up == 'RSET':
            mfrom, rcpts = '', []; say('250 OK')
        elif up == 'NOOP':
            say('250 OK')
        elif up == 'QUIT':
            say('221 bye'); break
        else:
            say('502 not implemented')
    c.close()
srv.close()
PYEOF
# Write addrmap.json: which public address each loopback sender address stands for
cat > addrmap.json <<'JEOF'
{"127.0.0.25": "10.20.40.25", "127.0.0.31": "198.51.100.31", "127.0.0.77": "203.0.113.77"}
JEOF
# Write sign.py: makes three FAKE messages (jdoe's signed by lab.test, Kestrel's signed by kestrel-lab.example, an unsigned spoof)
cat > sign.py <<'PYEOF'
"""Write three FAKE messages: jdoe's (DKIM-signed by lab.test), Kestrel's invoice (signed by
kestrel-lab.example) and a spoof that claims to be the lab.test service desk (unsigned)."""
import dkim
def msg(frm, to, subject, date, mid, body):
    return ('From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s>\r\n\r\n%s\r\n' % (frm, to, subject, date, mid, body)).encode()
H = [b'from', b'to', b'subject', b'date', b'message-id']
legit = msg('Joe Doe <jdoe@lab.test>', 'dana@lab.test', 'Export schedule for January', 'Mon, 04 Jan 2027 15:00:00 +0000',
            'm25-1@lab.test', 'FAKE: the nightly export moves to 02:00 UTC.')
open('legit.eml', 'wb').write(dkim.sign(legit, b'sel1', b'lab.test', open('sel1.pem', 'rb').read(),
                              canonicalize=(b'relaxed', b'relaxed'), include_headers=H) + legit)
inv = msg('Kestrel Billing <billing@kestrel-lab.example>', 'pwalsh@lab.test', 'Invoice KL-2027-004 (FAKE)',
          'Mon, 04 Jan 2027 16:10:00 +0000', 'kl-2027-004@kestrel-lab.example', 'FAKE invoice, due February 3, 2027.')
open('kestrel.eml', 'wb').write(dkim.sign(inv, b'k1', b'kestrel-lab.example', open('k1.key', 'rb').read(),
                                signature_algorithm=b'ed25519-sha256', canonicalize=(b'relaxed', b'relaxed'), include_headers=H) + inv)
open('spoof.eml', 'wb').write(msg('Service Desk <service-desk@lab.test>', 'dana@lab.test', 'Your password expires today',
                              'Mon, 04 Jan 2027 17:42:00 +0000', 'x81@lab.test', 'FAKE: sign in at the link to keep your access.'))
PYEOF
# Write the three messages
python3 sign.py
# Start the receiver on port 25301 in the background for 3 messages (timeout 30 stops it after 30 seconds at most); remember its process number
rm -rf inbox && timeout 30 python3 smtprecv.py 25301 inbox 3 & RX=$!
# Wait (up to 5 seconds) until the receiver accepts a TCP connection on port 25301 (bash /dev/tcp)
for i in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/25301) 2>/dev/null && break; sleep 0.1; done
# Define send ADDR HELO FROM TO FILE: swaks sends FILE from that loopback address with that HELO and envelope sender, then prints its exit code
send() { swaks --server 127.0.0.1 --port 25301 --local-interface "$1" --helo "$2" --from "$3" --to "$4" --data "@$5" > /dev/null 2>&1; echo "sent $5 from $1 as $3: swaks exit $?"; }
# Send jdoe's message from lab.test's own server address
send 127.0.0.25 mail.lab.test jdoe@lab.test dana@lab.test legit.eml
# Send Kestrel's invoice through the mailing list host
send 127.0.0.31 lists.example.net billing@kestrel-lab.example pwalsh@lab.test kestrel.eml
# Send the spoof from the attacker address
send 127.0.0.77 mail.lab.test service-desk@lab.test dana@lab.test spoof.eml
# Wait for the receiver to exit after the third message
wait $RX
# Show what the receiver recorded for each message
cat inbox/envelope.log
)
```
```text
sent legit.eml from 127.0.0.25 as jdoe@lab.test: swaks exit 0
sent kestrel.eml from 127.0.0.31 as billing@kestrel-lab.example: swaks exit 0
sent spoof.eml from 127.0.0.77 as service-desk@lab.test: swaks exit 0
msg1 client=127.0.0.25 helo=mail.lab.test mail_from=<jdoe@lab.test> rcpt=<dana@lab.test>
msg2 client=127.0.0.31 helo=lists.example.net mail_from=<billing@kestrel-lab.example> rcpt=<pwalsh@lab.test>
msg3 client=127.0.0.77 helo=mail.lab.test mail_from=<service-desk@lab.test> rcpt=<dana@lab.test>
```

How these blocks work: `. ./dns.sh` runs dns.sh inside the current block (the dot means "in this shell"), so the EXIT trap it sets stops the DNS server when the block's subshell ends, even after an error. dig's `+short` prints only the answer, and `+time=2 +tries=1` make it give up after two seconds instead of retrying. Here, `timeout 30` stops the receiver after 30 seconds whatever happens, and `wait $RX` waits for it to exit after its third message. The loop with `(exec 3<>/dev/tcp/127.0.0.1/25301)` uses bash's built-in `/dev/tcp` path to try a TCP connection every 0.1 seconds until the receiver is listening. In swaks, `--local-interface` picks the loopback address the connection comes from, `--helo` the name sent in HELO, `--from` and `--to` the envelope, and `--data @file` the message itself.

### Worked example: evaluate them

`dkimv.py` is a hand-written DKIM verifier for one signature at a time, with RSA and Ed25519 and both canonicalizations; it refuses the risky `l=` body-length tag outright. It reproduces the published example in RFC 8463 Appendix A. `mailauth.py` adds SPF and DMARC and prints an Authentication-Results line per message.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/mail
# Write dkimv.py: a hand-written DKIM verifier for one signature at a time (RSA or Ed25519, refuses l=)
cat > dkimv.py <<'PYEOF'
"""dkimv.py: a hand-written DKIM verifier (stated subset of RFC 6376 and RFC 8463).
Covers: one DKIM-Signature at a time (the first, or the nth), a=rsa-sha256 or ed25519-sha256, c=simple or relaxed for header and
body, h= header selection bottom-up, bh= body hash, b= signature, key record v=DKIM1 with k=rsa or k=ed25519.
Rejects l= (body length) on purpose. Not covered: multiple signatures, x= expiry, t= checks, g=, i= vs d= rules.
lookup(name) must return the TXT record text for NAME (strings already joined).
"""
import base64, hashlib, re
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, ed25519

def split_message(raw):
    raw = raw.replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')
    head, _, body = raw.partition(b'\r\n\r\n')
    fields = []
    for line in head.split(b'\r\n'):
        if line[:1] in (b' ', b'\t') and fields:
            fields[-1] += b'\r\n' + line
        else:
            fields.append(line)
    return fields, body

def tags(value):
    out = {}
    for part in value.split(';'):
        if '=' in part:
            k, v = part.split('=', 1)
            out[k.strip()] = re.sub(r'\s+', '', v) if k.strip() in ('b', 'bh', 'p', 'h') else v.strip()
    return out

def canon_body(body, c):
    if c == 'relaxed':
        lines = [re.sub(rb'[ \t]+', b' ', l).rstrip(b' \t') for l in body.split(b'\r\n')]
        body = b'\r\n'.join(lines)
    body = body.rstrip(b'\r\n')
    if body or c == 'simple':
        body += b'\r\n'
    return body

def canon_header(field, c):
    if c == 'simple':
        return field
    name, _, value = field.partition(b':')
    value = re.sub(rb'\r\n', b'', value)
    value = re.sub(rb'[ \t]+', b' ', value).strip(b' \t')
    return name.strip().lower() + b':' + value

def verify(raw, lookup, nth=0):
    fields, body = split_message(raw)
    sigs = [i for i, f in enumerate(fields) if f.lower().startswith(b'dkim-signature:')]
    sig_i = sigs[nth] if nth < len(sigs) else None
    if sig_i is None:
        return 'none', 'no DKIM-Signature'
    sig = fields[sig_i]
    t = tags(sig.partition(b':')[2].decode())
    if 'l' in t:
        return 'fail', 'l= present; this verifier refuses partial-body signatures'
    hc, _, bc = t.get('c', 'simple/simple').partition('/')
    bc = bc or 'simple'
    a = t.get('a')
    if a not in ('rsa-sha256', 'ed25519-sha256'):
        return 'fail', 'unsupported a=%s' % a
    bh = base64.b64encode(hashlib.sha256(canon_body(body, bc)).digest()).decode()
    if bh != t.get('bh'):
        return 'fail', 'body hash mismatch'
    pool = [f for i, f in enumerate(fields) if i != sig_i]
    data = b''
    for h in t['h'].split(':'):
        for k in range(len(pool) - 1, -1, -1):
            if pool[k].split(b':', 1)[0].strip().lower() == h.lower().encode():
                data += canon_header(pool.pop(k), hc) + b'\r\n'
                break
    stripped = re.sub(rb'(^|;)(\s*b\s*=)[^;]*', rb'\1\2', sig.partition(b':')[2])
    data += canon_header(sig.partition(b':')[0] + b':' + stripped, hc)
    rec = tags(lookup('%s._domainkey.%s' % (t['s'], t['d'])) or '')
    if not rec.get('p'):
        return 'fail', 'no key record for s=%s' % t['s']
    key = base64.b64decode(rec['p'])
    sigbytes = base64.b64decode(t['b'])
    try:
        if a == 'rsa-sha256':
            if rec.get('k', 'rsa') != 'rsa': return 'fail', 'key type mismatch'
            serialization.load_der_public_key(key).verify(sigbytes, data, padding.PKCS1v15(), hashes.SHA256())
        else:
            if rec.get('k') != 'ed25519': return 'fail', 'key type mismatch'
            ed25519.Ed25519PublicKey.from_public_bytes(key).verify(sigbytes, hashlib.sha256(data).digest())
    except Exception as e:
        return 'fail', 'signature did not verify (%s)' % type(e).__name__
    return 'pass', 'd=%s s=%s a=%s c=%s/%s' % (t['d'], t['s'], a, hc, bc)
PYEOF
# Write mailauth.py: checks SPF, DKIM and DMARC for each saved message and prints an Authentication-Results line
cat > mailauth.py <<'PYEOF'
"""mailauth.py: evaluate SPF, DKIM and DMARC for messages saved by smtprecv.py and write an
Authentication-Results line for each. Teaching subset: SPF ip4, a, mx, include, redirect, all and the
10-lookup limit (RFC 7208); DKIM through dkimv.py, first signature only; DMARC after RFC 9989 with a
simplified tree walk, relaxed alignment on the last two labels, p, sp, np and t=y. Loopback client
addresses stand for the lab addresses in addrmap.json. Every lookup goes to the lab server."""
import email, email.utils, ipaddress, json, os, re, sys
import dns.resolver
R = dns.resolver.Resolver(configure=False); R.nameservers = ['127.0.0.1']; R.port = 25300; R.lifetime = 3
dns.resolver.default_resolver = R      # the reference libraries below ask the lab server too
import dkim, spf, dkimv

def lookup(name, rtype):
    try:
        return [b''.join(r.strings).decode() if rtype == 'TXT' else r.to_text() for r in R.resolve(name, rtype)]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []

def check_spf(ip, domain, count):
    recs = [t for t in lookup(domain, 'TXT') if t.startswith('v=spf1 ')]
    if not recs:
        return 'none'
    redirect = None
    for term in recs[0].split()[1:]:
        if term.startswith('redirect='):
            redirect = term[9:]; continue
        qual = term[0] if term[0] in '+-~?' else '+'
        mech, _, arg = term.lstrip('+-~?').partition(':')
        if mech in ('a', 'mx', 'include'):
            count[0] += 1
            if count[0] > 10:
                return 'permerror'
        if mech == 'all':
            hit = True
        elif mech == 'ip4':
            hit = ipaddress.ip_address(ip) in ipaddress.ip_network(arg)
        elif mech == 'a':
            hit = ip in lookup(arg or domain, 'A')
        elif mech == 'mx':
            hit = any(ip in lookup(mx.split()[1], 'A') for mx in lookup(arg or domain, 'MX'))
        elif mech == 'include':
            inner = check_spf(ip, arg, count)
            if inner in ('permerror', 'none'):
                return 'permerror'
            hit = inner == 'pass'
        else:
            return 'permerror'
        if hit:
            return {'+': 'pass', '-': 'fail', '~': 'softfail', '?': 'neutral'}[qual]
    if redirect:
        count[0] += 1
        return 'permerror' if count[0] > 10 else check_spf(ip, redirect, count)
    return 'neutral'

def org(d):
    return '.'.join(d.split('.')[-2:])

def aligned(a, b, mode):
    return bool(a) and (a == b if mode == 's' else org(a) == org(b))

def dmarc_policy(domain):
    labels = domain.split('.')
    for i in range(len(labels) - 1):
        found = '.'.join(labels[i:])
        recs = [t for t in lookup('_dmarc.' + found, 'TXT') if t.startswith('v=DMARC1')]
        if recs:
            tags = {k.strip(): v.strip() for k, _, v in (x.partition('=') for x in recs[0].split(';')) if v}
            if found == domain:
                pol = tags.get('p')
            elif any(lookup(domain, t) for t in ('A', 'MX', 'TXT')):
                pol = tags.get('sp', tags.get('p'))
            else:
                pol = tags.get('np', tags.get('sp', tags.get('p')))
            if tags.get('t') == 'y':
                pol = {'reject': 'quarantine', 'quarantine': 'none'}.get(pol, pol)
            return found, tags, pol
    return None, {}, None

amap, inbox, results = json.load(open('addrmap.json')), sys.argv[1], []
for line in open(os.path.join(inbox, 'envelope.log')):
    mid, rest = line.split(' ', 1)
    f = dict(x.split('=', 1) for x in rest.split())
    raw = open(os.path.join(inbox, mid + '.eml'), 'rb').read()
    ip, mfrom = amap[f['client']], f['mail_from'].strip('<>')
    mdom = mfrom.split('@')[-1].lower()
    hfrom = email.utils.parseaddr(email.message_from_bytes(raw)['From'])[1].split('@')[-1].lower()
    s = check_spf(ip, mdom, [0])
    dres, dinfo = dkimv.verify(raw, lambda n: (lookup(n, 'TXT') or [''])[0])
    ddom = re.search(r'd=(\S+)', dinfo).group(1) if dres == 'pass' else None
    found, tags, pol = dmarc_policy(hfrom)
    spf_al = s == 'pass' and aligned(mdom, hfrom, tags.get('aspf', 'r'))
    dkim_al = dres == 'pass' and aligned(ddom, hfrom, tags.get('adkim', 'r'))
    dm = 'none' if found is None else ('pass' if spf_al or dkim_al else 'fail')
    disp = 'none' if dm != 'fail' else pol
    print('%s from %s (helo %s): deliver as %s' % (mid, ip, f['helo'], {'none': 'normal', 'quarantine': 'spam', 'reject': 'REJECTED'}[disp]))
    print('  Authentication-Results: mx.lab.test; spf=%s smtp.mailfrom=%s; dkim=%s%s; dmarc=%s%s header.from=%s' % (
        s, mdom, dres, ' header.d=' + ddom if ddom else '', dm, ' (p=%s)' % pol if found else '', hfrom))
    ref_dkim = dkim.verify(raw, dnsfunc=lambda n, timeout=5: (lookup(n.decode(), 'TXT') or [''])[0].encode())
    print('  reference libraries: pyspf=%s dkimpy=%s' % (spf.check2(i=ip, s=mfrom, h=f['helo'])[0],
          'pass' if ref_dkim else ('none' if b'DKIM-Signature' not in raw else 'fail')))
    results.append({'source_ip': ip, 'header_from': hfrom, 'envelope_from': mdom, 'spf': s, 'dkim': dres,
                    'dkim_domain': ddom or '', 'spf_aligned': spf_al, 'dkim_aligned': dkim_al, 'disposition': disp})
json.dump(results, open(os.path.join(inbox, 'results.json'), 'w'), indent=1)
PYEOF
# Start the lab DNS server for this block
. ./dns.sh
# Evaluate the three received messages
python3 mailauth.py inbox
)
```
```text
msg1 from 10.20.40.25 (helo mail.lab.test): deliver as normal
  Authentication-Results: mx.lab.test; spf=pass smtp.mailfrom=lab.test; dkim=pass header.d=lab.test; dmarc=pass (p=none) header.from=lab.test
  reference libraries: pyspf=pass dkimpy=pass
msg2 from 198.51.100.31 (helo lists.example.net): deliver as normal
  Authentication-Results: mx.lab.test; spf=fail smtp.mailfrom=kestrel-lab.example; dkim=pass header.d=kestrel-lab.example; dmarc=pass (p=reject) header.from=kestrel-lab.example
  reference libraries: pyspf=fail dkimpy=pass
msg3 from 203.0.113.77 (helo mail.lab.test): deliver as normal
  Authentication-Results: mx.lab.test; spf=fail smtp.mailfrom=lab.test; dkim=none; dmarc=fail (p=none) header.from=lab.test
  reference libraries: pyspf=fail dkimpy=none
```

- msg1 passes everything: SPF because 10.20.40.25 is lab.test's MX, DKIM with `d=lab.test`, and both align with `From: jdoe@lab.test`.
- msg2 shows why DKIM matters. The list host's address is not in Kestrel's SPF, so SPF fails, but the signature survived the relay and is aligned, so DMARC passes even under Kestrel's `p=reject`.
- msg3 is the spoof from [Analyzing a phishing report](../14_Logging_SIEM_and_security_operations/14-05_phishing-analysis.md) (Lesson 14.5) again: SPF fail, no signature, DMARC fail. With `p=none`, the receiver delivers it normally. The reference libraries agree with every SPF and DKIM verdict.

`mailauth.py` simplifies what a real receiver does, and you shouldn't carry its shortcuts into real work. It takes the organizational domain to be the last two labels of a name (wrong for names like `example.co.uk`), its tree walk stops before the top-level domain, and it treats a subdomain as existing when it has an A, MX or TXT record, where RFC 9989 asks only whether DNS answers NXDOMAIN. Its SPF check skips the HELO identity and the void-lookup limit, and returns `permerror` for any term it doesn't implement (`ip6`, `ptr`, `exists`, `exp=` or a `/24` on `a` or `mx`). It checks only the first DKIM signature. Its `deliver as` line is the policy the records ask for, not what Gmail or Outlook.com would do with the message.

### Reports, then enforcement

Moving straight to `reject` risks blocking your own legitimate mail from services nobody listed. RFC 9989 describes the safe route: publish `p=none` with a `rua=` address, read the reports, fix every legitimate stream until it passes aligned, then enforce. A **DMARC aggregate report** is a periodic XML summary a receiver sends to the `rua=` address, counting messages that claimed the domain by source IP and listing their SPF, DKIM and alignment results and the disposition applied; RFC 9990 defines the format.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so sed reads the [a-z] range byte by byte and any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/mail
# Write report.py: builds a DMARC aggregate report (XML) from the results, then reads it back one line per record
cat > report.py <<'PYEOF'
"""report.py: build a DMARC aggregate report for one domain from mailauth.py results (element names from
RFC 9990, a subset), then read it back and print one line per record, as a report reader would."""
import collections, json, sys
import xml.etree.ElementTree as ET
NS = 'urn:ietf:params:xml:ns:dmarc-2.0'
results, domain, policy, begin, end = json.load(open(sys.argv[1])), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
fb = ET.Element('feedback', xmlns=NS)
meta = ET.SubElement(fb, 'report_metadata')
for k, v in [('org_name', 'mx.lab.test'), ('email', 'dmarc-noreply@lab.test'), ('report_id', 'lab-%s' % begin)]:
    ET.SubElement(meta, k).text = v
dr = ET.SubElement(meta, 'date_range'); ET.SubElement(dr, 'begin').text = begin; ET.SubElement(dr, 'end').text = end
pp = ET.SubElement(fb, 'policy_published'); ET.SubElement(pp, 'domain').text = domain; ET.SubElement(pp, 'p').text = policy
groups = collections.Counter((r['source_ip'], r['disposition'], r['dkim_aligned'], r['spf_aligned'], r['envelope_from'], r['dkim'], r['spf'], r['dkim_domain'])
                             for r in results if r['header_from'] == domain)
for (ip, disp, dal, sal, env, dk, sp, dd), n in sorted(groups.items()):
    rec = ET.SubElement(fb, 'record'); row = ET.SubElement(rec, 'row')
    ET.SubElement(row, 'source_ip').text = ip; ET.SubElement(row, 'count').text = str(n)
    pe = ET.SubElement(row, 'policy_evaluated'); ET.SubElement(pe, 'disposition').text = disp
    ET.SubElement(pe, 'dkim').text = 'pass' if dal else 'fail'; ET.SubElement(pe, 'spf').text = 'pass' if sal else 'fail'
    ids = ET.SubElement(rec, 'identifiers'); ET.SubElement(ids, 'header_from').text = domain; ET.SubElement(ids, 'envelope_from').text = env
    ar = ET.SubElement(rec, 'auth_results')
    if dd:
        d = ET.SubElement(ar, 'dkim'); ET.SubElement(d, 'domain').text = dd; ET.SubElement(d, 'result').text = dk
    s = ET.SubElement(ar, 'spf'); ET.SubElement(s, 'domain').text = env; ET.SubElement(s, 'result').text = sp
ET.ElementTree(fb).write('report-%s.xml' % domain, encoding='us-ascii', xml_declaration=True)
root = ET.parse('report-%s.xml' % domain).getroot(); q = '{%s}' % NS
print('report-%s.xml: policy p=%s, %d record(s)' % (domain, root.find(q + 'policy_published/' + q + 'p').text, len(root.findall(q + 'record'))))
for rec in root.findall(q + 'record'):
    g = lambda path: rec.find('/'.join(q + p for p in path.split('/'))).text
    print('  %-14s count=%s disposition=%-10s dkim=%s spf=%s envelope_from=%s' % (g('row/source_ip'), g('row/count'),
          g('row/policy_evaluated/disposition'), g('row/policy_evaluated/dkim'), g('row/policy_evaluated/spf'), g('identifiers/envelope_from')))
PYEOF
# Build and read lab.test's aggregate report for policy none, January 4 to 5, 2027
python3 report.py inbox/results.json lab.test none 2027-01-04 2027-01-05
# For each stricter policy in turn:
for p in quarantine reject; do
  # Change lab.test's DMARC policy in zone.json (-i edits the file in place)
  sed -i "s/v=DMARC1; p=[a-z]*;/v=DMARC1; p=$p;/" zone.json
  # In a subshell, start a fresh DNS server (it loads the changed zone) and show the record it now serves
  ( . ./dns.sh; echo "--- _dmarc.lab.test now: $(dig @127.0.0.1 -p 25300 +short TXT _dmarc.lab.test)"
    # Evaluate the messages again and keep only the "deliver as" lines
    python3 mailauth.py inbox | grep 'deliver as' )
done
)
```
```text
report-lab.test.xml: policy p=none, 2 record(s)
  10.20.40.25    count=1 disposition=none       dkim=pass spf=pass envelope_from=lab.test
  203.0.113.77   count=1 disposition=none       dkim=fail spf=fail envelope_from=lab.test
--- _dmarc.lab.test now: "v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@lab.test"
msg1 from 10.20.40.25 (helo mail.lab.test): deliver as normal
msg2 from 198.51.100.31 (helo lists.example.net): deliver as normal
msg3 from 203.0.113.77 (helo mail.lab.test): deliver as spam
--- _dmarc.lab.test now: "v=DMARC1; p=reject; rua=mailto:dmarc-reports@lab.test"
msg1 from 10.20.40.25 (helo mail.lab.test): deliver as normal
msg2 from 198.51.100.31 (helo lists.example.net): deliver as normal
msg3 from 203.0.113.77 (helo mail.lab.test): deliver as REJECTED
```

The report shows exactly what lab.test's owner needs: one source passing aligned (its own server) and one unknown source at 203.0.113.77 failing both. No legitimate stream fails, so the lab moves the policy at once to show what each step does. A real domain needs more than one day from one receiver: it collects reports from many receivers for weeks or months (RFC 9989 says the decision can take many months of reports) and can pass through `t=y` on the way. Under `quarantine` the spoof goes to spam, under `reject` it is refused, and the two legitimate messages are untouched. Kestrel's forwarded invoice still passes, thanks to DKIM. The loop leaves `_dmarc.lab.test` at `p=reject` in zone.json, so if you rerun the evaluation block now, msg3 is judged under `p=reject`, not `p=none`.

`report.py` writes a simplified sample of the format: RFC 9990 writes `begin` and `end` as seconds since January 1, 1970 UTC (Unix time), not as dates, and requires each DKIM result to name its selector. `report.py` does neither, so don't use its XML as a template.

The picture puts the three messages' verdicts side by side and shows what lab.test's policy did with the spoof.

![How SPF, DKIM and DMARC judged the three messages of the worked example. msg1 from lab.test's own server: SPF pass for lab.test, DKIM pass with d=lab.test, both aligned with From lab.test, DMARC pass. msg2, Kestrel's invoice relayed through a list host: SPF fail because the list host is not in Kestrel's SPF, DKIM pass with d=kestrel-lab.example, aligned with From, so DMARC passes even under p=reject. msg3, the spoof from 203.0.113.77: SPF fail, no DKIM signature, DMARC fail. DMARC passes when SPF or DKIM passes for a domain aligned with the From domain. With lab.test at p=none the spoof was delivered; at p=quarantine it went to spam and at p=reject it was refused, while msg1 and msg2 stayed normal](assets/25-03-verdicts.svg)

### Check your understanding

1. msg2 failed SPF but passed DMARC under `p=reject`. Which identifier passed, why was it aligned, and what would have happened if Kestrel had not signed?
2. An attacker registers `lab-test-billing.example`, publishes a valid SPF record for it, and sends mail with that domain in `MAIL FROM` and `From: payroll@lab.test`. Which of SPF, DKIM and DMARC fails, and why?
3. A manager asks why lab.test didn't publish `p=reject` from day one. Explain why it started at `p=none` and read a report first.

## SMTP auditing

### The problem

SPF, DKIM and DMARC tell a receiver what to do with a message. They say nothing about how your own mail server behaves when a stranger connects to it. A server that relays anyone's mail, confirms which mailboxes exist, or takes passwords over an unencrypted connection is found the same way an attacker would find it: by talking SMTP to it. So that is how you audit it, from outside like the stranger, only on your own servers, and stopping before any message is sent.

### What the audit checks

Each check below names the Postfix setting that controls it, from the postconf(5) manual of Postfix 3.8.6, the package Ubuntu 24.04 ships.

- **Relaying.** An **open relay** is a mail server that accepts mail from anyone for any domain and passes it on, so spammers and spoofers can send through it. Test it by asking, without logging in, for a recipient at a domain the server doesn't serve: a `250` reply to `RCPT TO` is the finding. In Postfix, `smtpd_relay_restrictions` decides this at `RCPT TO`; its default is `permit_mynetworks, permit_sasl_authenticated, defer_unauth_destination`, and `mynetworks` lists the "trusted" clients that may relay. So a relay test means something only from an address outside `mynetworks`: run from the server itself, it proves nothing.
- **VRFY.** The SMTP command `VRFY` asks whether a mailbox exists. A server that answers `250` for real users and `550` for everyone else lets anyone list its users, which is **user enumeration**. RFC 5321 (section 7.3) lets a site disable `VRFY` and `EXPN` for security reasons, but then the server must answer `252`, a code that can't be confused with success or failure; answering `550` to every address is just as non-conforming, and a `250` must mean the address was really checked (section 3.5.3). Postfix's `disable_vrfy_command` (default `no`) turns it off; its manual says this "stops some techniques used to harvest email addresses."
- **STARTTLS.** `smtpd_tls_security_level = may` announces STARTTLS but doesn't require it; `encrypt` requires it, and the manual says that must not be applied to a publicly referenced SMTP server, only to dedicated ones. A public mail exchanger offers TLS; it can't demand it from every sender.
- **AUTH before TLS.** If a server offers `AUTH` on a plain connection, a password can cross the network unencrypted. `smtpd_tls_auth_only = yes` stops Postfix from announcing or accepting authentication until TLS is up (Postfix enables authentication at all only with `smtpd_sasl_auth_enable`, default `no`).
- **Banner.** The `220` greeting. Postfix's default `smtpd_banner` is `$myhostname ESMTP $mail_name`, with no version. RFC 5321 (section 7.5) records the debate: a version helps debugging and attackers alike, and it is better to secure a server than hope a hidden version protects it. The audit below marks a version as INFO, a note, not a hole.
- **Where it listens.** Postfix's `inet_interfaces` defaults to `all`; `loopback-only` receives mail on loopback only, which is enough for a machine that only sends its own system mail. This one is read from the configuration, not tested over the network: `postconf -n` prints the settings that `main.cf` sets explicitly.

The two lab servers are built on aiosmtpd, the library behind the lab mail server in [Email protocols](../05_Core_network_services/05-06_email-protocols.md) (Lesson 5.6). Its options mirror Postfix's: `tls_context` makes it offer STARTTLS, `auth_require_tls` (on by default) keeps `AUTH` out of the `EHLO` reply until TLS is up, and the handler's `handle_VRFY` and `handle_RCPT` decide the `VRFY` and relay answers; with no `VRFY` handler, aiosmtpd answers `252` (read in aiosmtpd 1.4.4's `smtp.py`). `mx-old` on port 25310 is set up the way many old servers were: a version in its banner, no STARTTLS, `AUTH` offered in the clear, a `VRFY` that tells real users from others, and every recipient accepted. `mx-new` on 25311 is the fixed one. Both write any message they accept to `audit-inbox/` and never pass it on, and no account can log in to either.

### Worked example: audit two servers

`smtplab.py` starts both servers. `smtpaudit.py` connects to each, reads the banner and the `EHLO` reply, asks `VRFY` about a real user and an invented one, asks to relay to `outside.example` and then resets the transaction with `RSET`, so no message is ever sent; where STARTTLS is offered it upgrades the connection and reads `EHLO` again. The `.example` and `.test` top-level domains are reserved for testing and documentation (RFC 2606), so no real server is ever named.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m25lab/mail if it is not there yet and work in it
mkdir -p ~/m25lab/mail && cd ~/m25lab/mail
# Make a FAKE self-signed certificate for mx-new (EC P-256 key, valid 30 days, names mx-new.lab.test and 127.0.0.1), hiding openssl's progress messages
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout mx-new.key -out mx-new.crt -days 30 -subj /CN=mx-new.lab.test -addext 'subjectAltName=DNS:mx-new.lab.test,IP:127.0.0.1' 2>/dev/null
# Write smtplab.py: two teaching SMTP servers on loopback, mx-old on 25310 and mx-new on 25311
cat > smtplab.py <<'PY'
"""Two original teaching SMTP servers for the audit, built on aiosmtpd (the lab mail server from Email protocols).
mx-old (127.0.0.1:25310) is set up the way many old servers were; mx-new (127.0.0.1:25311) is the fixed one.
FAKE users only. Accepted messages are written to audit-inbox/, never passed on to any other server."""
import asyncio, pathlib, ssl, sys, threading
from aiosmtpd.controller import Controller
from aiosmtpd.smtp import AuthResult

USERS = {'jdoe', 'dana', 'pwalsh'}
INBOX = pathlib.Path('audit-inbox')
INBOX.mkdir(exist_ok=True)

def no_logins(server, session, envelope, mechanism, auth_data):
    return AuthResult(success=False)   # the lab has no mail accounts: every login fails

class Store:
    async def handle_DATA(self, server, session, envelope):
        n = len(list(INBOX.iterdir())) + 1
        (INBOX / ('msg%d.eml' % n)).write_bytes(envelope.original_content)
        return '250 2.0.0 Stored, not relayed'

class Old(Store):
    async def handle_VRFY(self, server, session, envelope, address):
        user = address.split('@')[0].lower()
        return '250 2.1.5 <%s@lab.test>' % user if user in USERS else '550 5.1.1 User unknown'
    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):
        envelope.rcpt_tos.append(address)          # any recipient, any domain: an open relay
        return '250 2.1.5 OK'

class New(Store):
    async def handle_VRFY(self, server, session, envelope, address):
        return '252 2.0.0 Cannot VRFY user, but will accept message'
    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):
        if not address.lower().endswith('@lab.test') and not session.authenticated:
            return '554 5.7.1 Relay access denied'
        envelope.rcpt_tos.append(address)
        return '250 2.1.5 OK'

tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
tls.load_cert_chain('mx-new.crt', 'mx-new.key')
servers = [
    Controller(Old(), hostname='127.0.0.1', port=25310, server_hostname='mx-old.lab.test',
               ident='ESMTP LabMail 1.0.3 (FAKE build)', authenticator=no_logins, auth_require_tls=False),
    Controller(New(), hostname='127.0.0.1', port=25311, server_hostname='mx-new.lab.test',
               ident='ESMTP', authenticator=no_logins, auth_require_tls=True, tls_context=tls),
]
for s in servers:
    s.start()
print('READY', flush=True)
threading.Event().wait()
PY
# Write smtpaudit.py: connects to each server and checks banner, STARTTLS, AUTH before TLS, VRFY and relaying; it never sends a message (no DATA)
cat > smtpaudit.py <<'PY'
"""Audit an SMTP server the way a defender reviews their own: six checks, no message sent. INFO marks a note, not a hole."""
import re, smtplib, ssl, sys

class Client(smtplib.SMTP):
    def connect(self, *args, **kwargs):
        code, msg = super().connect(*args, **kwargs)
        self.banner = msg.decode()          # keep the 220 greeting, which smtplib otherwise drops
        return code, msg

def line(name, check, ok, seen, setting):
    print('%-7s %-14s %-4s %-48s %s' % (name, check, {True: 'PASS', False: 'FAIL', None: 'INFO'}[ok], seen, setting))

def audit(name, port, cafile):
    s = Client('127.0.0.1', port, local_hostname='audit.lab.test', timeout=5)
    banner = s.banner
    line(name, 'banner', None if re.search(r'\d+\.\d+', banner) else True, banner, 'smtpd_banner')   # a version is a note, not a hole
    s.ehlo()
    tls_offered = s.has_extn('starttls')
    line(name, 'starttls', tls_offered, 'STARTTLS offered' if tls_offered else 'no STARTTLS in EHLO', 'smtpd_tls_security_level')
    auth = s.esmtp_features.get('auth', '').strip()
    line(name, 'auth-cleartext', not auth, 'AUTH ' + auth + ' before TLS' if auth else 'no AUTH before TLS', 'smtpd_tls_auth_only')
    known, unknown = s.verify('jdoe'), s.verify('nobody7')
    same = known[0] == unknown[0] and known[0] != 250
    line(name, 'vrfy', same, 'jdoe %d, nobody7 %d' % (known[0], unknown[0]), 'disable_vrfy_command')
    s.mail('audit@outside.example')
    rc = s.rcpt('relaytest@outside.example')[0]
    s.rset()
    line(name, 'relay', rc != 250, 'RCPT to outside.example: %d' % rc, 'smtpd_relay_restrictions')
    if tls_offered:
        ctx = ssl.create_default_context(cafile=cafile)
        s.starttls(context=ctx)
        s.ehlo()
        auth = s.esmtp_features.get('auth', '').strip()
        line(name, 'auth-tls', bool(auth), 'after TLS: AUTH ' + auth, 'smtpd_sasl_auth_enable')
    s.quit()

for name, port in (('mx-old', 25310), ('mx-new', 25311)):
    audit(name, port, 'mx-new.crt')
PY
# Start both servers in the background, sending their log to smtplab.log; stop them when the block ends (trap)
python3 -u smtplab.py > smtplab.log 2>&1 & labpid=$!
# When the block ends (EXIT), stop the background servers and wait for them to finish
trap 'kill "$labpid" 2>/dev/null || true; wait "$labpid" 2>/dev/null || true' EXIT
# Wait (up to 5 seconds per port) until READY is logged and both ports accept a TCP connection (bash /dev/tcp)
for port in 25310 25311; do for i in $(seq 1 50); do grep -qx READY smtplab.log 2>/dev/null && (exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null && break; sleep 0.1; done; done
# Audit both servers
python3 smtpaudit.py
# Count the messages the servers stored (the audit sent none)
ls audit-inbox | wc -l
)
```
```text
mx-old  banner         INFO mx-old.lab.test ESMTP LabMail 1.0.3 (FAKE build) smtpd_banner
mx-old  starttls       FAIL no STARTTLS in EHLO                              smtpd_tls_security_level
mx-old  auth-cleartext FAIL AUTH LOGIN PLAIN before TLS                      smtpd_tls_auth_only
mx-old  vrfy           FAIL jdoe 250, nobody7 550                            disable_vrfy_command
mx-old  relay          FAIL RCPT to outside.example: 250                     smtpd_relay_restrictions
mx-new  banner         PASS mx-new.lab.test ESMTP                            smtpd_banner
mx-new  starttls       PASS STARTTLS offered                                 smtpd_tls_security_level
mx-new  auth-cleartext PASS no AUTH before TLS                               smtpd_tls_auth_only
mx-new  vrfy           PASS jdoe 252, nobody7 252                            disable_vrfy_command
mx-new  relay          PASS RCPT to outside.example: 554                     smtpd_relay_restrictions
mx-new  auth-tls       PASS after TLS: AUTH LOGIN PLAIN                      smtpd_sasl_auth_enable
0
```

`mx-old` fails four checks and gets one note. `mx-new` answers `252` to both `VRFY` questions, as RFC 5321 asks of a server that won't verify, refuses the relay with `554` at `RCPT TO`, before any message could exist, and offers `AUTH` only after STARTTLS. The last line `0` is the count of stored messages: the audit never sent `DATA`.

The audit trusts `mx-new`'s certificate because `create_default_context(cafile='mx-new.crt')` pins it, and hostname checking stays on: `127.0.0.1` is in the certificate's subjectAltName. Never switch verification off to make an audit pass; a check that accepts any certificate would also accept an attacker's.

How the block works: `openssl req -x509` makes a self-signed certificate in one step, `-addext` adds the subjectAltName, and `2>/dev/null` hides its progress output. In `smtplab.py`, aiosmtpd's `Controller` runs each server in its own thread; `server_hostname` sets the name in the banner and `EHLO` reply, and `ident` the rest of the banner. In `smtpaudit.py`, `Client` extends Python's `smtplib.SMTP` only to keep the `220` greeting, which `smtplib` otherwise discards; `has_extn` and `esmtp_features` read the `EHLO` reply; `verify` sends `VRFY`; `mail`, `rcpt` and `rset` send `MAIL FROM`, `RCPT TO` and `RSET`.

### Worked example: a second opinion from Nmap

Two tools agreeing is stronger evidence than one. Nmap ships SMTP scripts: `smtp-commands` "Attempts to use EHLO and HELP to gather the Extended commands supported by an SMTP server", and `smtp-open-relay` tries 16 combinations of `MAIL FROM` and `RCPT TO` written into the script and reports how many the server accepted (both descriptions from the scripts in Ubuntu's Nmap 7.94 package). The relay script's domain defaults to `nmap.scanme.org`, a real name, which is why the block sets `smtp-open-relay.domain=outside.example`. Nmap's documentation files the relay script under its intrusive and external categories: pointed at a real open relay, its tests are real relay requests, one more reason to run it only against servers you own. Nmap runs these scripts only on ports it recognizes as SMTP, so the block adds light service detection.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/mail
# Start both servers in the background again, stopped when the block ends
python3 -u smtplab.py > smtplab.log 2>&1 & labpid=$!
# When the block ends (EXIT), stop the background servers and wait for them to finish
trap 'kill "$labpid" 2>/dev/null || true; wait "$labpid" 2>/dev/null || true' EXIT
# Wait (up to 5 seconds per port) until both ports accept a TCP connection
for port in 25310 25311; do for i in $(seq 1 50); do grep -qx READY smtplab.log 2>/dev/null && (exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null && break; sleep 0.1; done; done
# For each of two Nmap SMTP scripts: TCP connect scan (-sT) of the two lab ports only, no discovery (-Pn) or DNS (-n), light service detection so the script runs on these ports; the relay test uses outside.example; normal output to a file
for script in smtp-commands smtp-open-relay; do
  # Run Nmap with this one script against the two lab ports on 127.0.0.1
  nmap -sT -Pn -n -p 25310,25311 -sV --version-light --script $script --script-args smtp-open-relay.domain=outside.example -oN $script.txt 127.0.0.1 > /dev/null
  # Show the port lines and the script's lines, without the dated header and timing lines
  grep -E '^[0-9]+/tcp|^\|' $script.txt
done
# Count the messages the servers stored (the scripts send none)
ls audit-inbox | wc -l
)
```
```text
25310/tcp open  smtp
|_smtp-commands: mx-old.lab.test, SIZE 33554432, 8BITMIME, SMTPUTF8, AUTH LOGIN PLAIN, HELP
25311/tcp open  smtp
|_smtp-commands: mx-new.lab.test, SIZE 33554432, 8BITMIME, SMTPUTF8, STARTTLS, HELP
25310/tcp open  smtp
|_smtp-open-relay: Server is an open relay (14/16 tests)
25311/tcp open  smtp
|_smtp-open-relay: Server doesn't seem to be an open relay, all tests failed
0
```

The two tools agree: `mx-old` lists `AUTH LOGIN PLAIN` with no STARTTLS and relays, `mx-new` lists STARTTLS without `AUTH` and relays nothing. aiosmtpd refused 2 of the script's 16 address forms, which doesn't matter: one accepted combination makes a server an open relay. If the two tools had disagreed, the next step would be to read the SMTP conversation itself, one command at a time, not to pick the answer you prefer.

### Audit your real servers the same way

- **Get approval first.** A company's mail may run on a provider's servers, and the authorization rules of [Rules of engagement and safety](../22_Authorized_security_testing/22-01_rules-of-engagement.md) (Lesson 22.1) apply to your own servers too.
- **Test relaying from outside the trusted networks,** and stop at `RCPT TO`. Never send `DATA` to an outside address: a real open relay would deliver it.
- **Read the configuration as well.** `postconf -n` on a Postfix server shows `inet_interfaces`, `mynetworks` and the settings above in one list, including the ones no network test can see.
- **Keep the two layers apart.** The audit checks the door: who may connect, relay, verify and log in. SPF, DKIM and DMARC check the letter: whether a message really comes from the domain it names. A server can pass every check above and still deliver a spoof if the receiving side ignores DMARC, as the `p=none` in [Analyzing a phishing report](../14_Logging_SIEM_and_security_operations/14-05_phishing-analysis.md) (Lesson 14.5) showed.

### Check your understanding

4. `mx-old` answered `VRFY` with `250` for Joe and `550` for nobody7. Why is that a finding, and what should a server that won't verify addresses answer instead?
5. Why must a relay test run from an address outside the server's trusted networks, and why does it stop at `RCPT TO`?

## Common mistakes

**Jumping straight to p=reject.** A forgotten newsletter tool or ticketing system starts bouncing. Monitor with reports first and fix every legitimate sender.

**Stopping at p=none.** Monitoring blocks nothing, as the spoof in [Analyzing a phishing report](../14_Logging_SIEM_and_security_operations/14-05_phishing-analysis.md) (Lesson 14.5) showed. Set a date for enforcement and keep it.

**Too many includes.** Each `include:` costs at least one lookup, and the lookups inside the included record count too. Evaluation stops at the first match, so a record that needs more than 10 gives `permerror` only for mail whose check reaches the eleventh lookup, usually mail from the senders listed last, and the failures look random until you count. Keep the total at 10 or fewer.

**Relying on SPF for forwarded mail.** Forwarders and lists break SPF. Sign everything with DKIM so DMARC has an identifier that survives.

**Removing the old DKIM key at rotation time.** Messages already in transit still carry the old selector. Publish the new key, switch signing, and remove the old key days later.

## Try it

This takes about 35 minutes: about 15 for the three runs, 10 for the written decision in Part 4 and 10 for Part 5, which uses the SMTP auditing files. Work in `~/m25lab/mail`, the folder the worked examples filled. The parts need the files those blocks wrote (zone.json, sel1.pem, k1.key, dns.sh, dnsd25.py, smtprecv.py, dkimv.py, mailauth.py, addrmap.json, legit.eml, kestrel.eml and spoof.eml). If any is missing, or you want to start again, rerun the four worked-example blocks in order; they rebuild everything, including a new sel1 key. Run the parts in order: each changes zone.json for the next, and Part 2 can't run twice without that reset. Each block starts its own DNS server and receiver on loopback and stops them when it ends; if one stops with `Address already in use`, see the note after the first worked example.

**Part 1: A subdomain under sp=reject**

Purpose: see which record decides for a subdomain that has no DMARC record of its own.

Do: lab.test sets `sp=reject` for subdomains while its own policy stays `p=none`, and the attacker now spoofs `alerts@news.lab.test`. Before you run the block, predict the verdict and which record decides it. The block rewrites `_dmarc.lab.test` (replacing the `p=reject` the last worked example left), makes a copy of the spoof from `alerts@news.lab.test`, sends it from 127.0.0.77 and evaluates it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/mail
# Rewrite _dmarc.lab.test in zone.json: p=none for lab.test itself, sp=reject for its subdomains
python3 - <<'PYEOF'
import json
z = json.load(open('zone.json'))
z['records']['_dmarc.lab.test.']['TXT'] = ['v=DMARC1; p=none; sp=reject; rua=mailto:dmarc-reports@lab.test']
json.dump(z, open('zone.json', 'w'), indent=1)
PYEOF
# Make a copy of the spoof that claims to come from alerts@news.lab.test
sed 's/service-desk@lab.test/alerts@news.lab.test/; s/x81@lab.test/x82@news.lab.test/' spoof.eml > spoof-news.eml
# Start a fresh receiver for 1 message in the background (stops after 30 seconds at most)
rm -rf inbox5 && timeout 30 python3 smtprecv.py 25301 inbox5 1 & RX=$!
# Wait (up to 5 seconds) until the receiver accepts a TCP connection on port 25301 (bash /dev/tcp)
for i in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/25301) 2>/dev/null && break; sleep 0.1; done
# Send the new spoof from the attacker address
swaks --server 127.0.0.1 --port 25301 --local-interface 127.0.0.77 --helo mail.lab.test --from alerts@news.lab.test --to dana@lab.test --data @spoof-news.eml > /dev/null 2>&1
# Wait for the receiver to exit
wait $RX
# Start the lab DNS server with the changed zone
. ./dns.sh
# Evaluate the message
python3 mailauth.py inbox5
)
```
```text
msg1 from 203.0.113.77 (helo mail.lab.test): deliver as REJECTED
  Authentication-Results: mx.lab.test; spf=none smtp.mailfrom=news.lab.test; dkim=none; dmarc=fail (p=reject) header.from=news.lab.test
  reference libraries: pyspf=none dkimpy=none
```

Expected: one message, `deliver as REJECTED`, with `spf=none smtp.mailfrom=news.lab.test`, `dkim=none` and `dmarc=fail (p=reject) header.from=news.lab.test`, and both reference libraries printing `none`.

If it differs: if you see `(p=none)` and `deliver as normal`, the record change didn't take; rerun the worked examples, then this part. A `ModuleNotFoundError`, or a block that stops before printing anything, means a package is missing (see Before you start); an `Address already in use` traceback means an old lab server is still running.

**Part 2: Rotate a DKIM key too early**

Purpose: see what happens to mail signed with a key you have already removed.

Do: the block publishes a new selector `sel2`, deletes `sel1` too early, re-signs Joe's message with the new key, and sends the old-key message and the new-key message from lab.test's own server (127.0.0.25). Predict what DKIM and DMARC say for each before you run it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/mail
# Make a new RSA key, publish it as selector sel2 and delete sel1 from zone.json (too early, on purpose)
python3 - <<'PYEOF'
import base64, json
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization as S
k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
open('sel2.pem', 'wb').write(k.private_bytes(S.Encoding.PEM, S.PrivateFormat.TraditionalOpenSSL, S.NoEncryption()))
z = json.load(open('zone.json'))
z['records']['sel2._domainkey.lab.test.'] = {'TXT': ['v=DKIM1; k=rsa; p=' + base64.b64encode(k.public_key().public_bytes(S.Encoding.DER, S.PublicFormat.SubjectPublicKeyInfo)).decode()]}
del z['records']['sel1._domainkey.lab.test.']
json.dump(z, open('zone.json', 'w'), indent=1)
PYEOF
# Re-sign jdoe's message with the sel2 key into legit-sel2.eml
python3 - <<'PYEOF'
import dkim
raw = open('legit.eml', 'rb').read(); body = raw[raw.index(b'From: '):]
open('legit-sel2.eml', 'wb').write(dkim.sign(body, b'sel2', b'lab.test', open('sel2.pem', 'rb').read(), canonicalize=(b'relaxed', b'relaxed'),
                                   include_headers=[b'from', b'to', b'subject', b'date', b'message-id']) + body)
PYEOF
# Start a fresh receiver for 2 messages in the background (stops after 30 seconds at most)
rm -rf inbox6 && timeout 30 python3 smtprecv.py 25301 inbox6 2 & RX=$!
# Wait (up to 5 seconds) until the receiver accepts a TCP connection on port 25301 (bash /dev/tcp)
for i in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/25301) 2>/dev/null && break; sleep 0.1; done
# For the old-key message and the new-key message:
for f in legit.eml legit-sel2.eml; do
  # Send it from lab.test's own server address
  swaks --server 127.0.0.1 --port 25301 --local-interface 127.0.0.25 --helo mail.lab.test --from jdoe@lab.test --to dana@lab.test --data "@$f" > /dev/null 2>&1
done
# Wait for the receiver to exit
wait $RX
# Start the lab DNS server with the changed zone
. ./dns.sh
# Evaluate both messages, keeping the deliver lines and the Authentication-Results lines (they hold dkim=)
python3 mailauth.py inbox6 | grep -E 'deliver|dkim='
)
```
```text
msg1 from 10.20.40.25 (helo mail.lab.test): deliver as normal
  Authentication-Results: mx.lab.test; spf=pass smtp.mailfrom=lab.test; dkim=fail; dmarc=pass (p=none) header.from=lab.test
msg2 from 10.20.40.25 (helo mail.lab.test): deliver as normal
  Authentication-Results: mx.lab.test; spf=pass smtp.mailfrom=lab.test; dkim=pass header.d=lab.test; dmarc=pass (p=none) header.from=lab.test
```

Expected: msg1 (old key) shows `dkim=fail` and msg2 (new key) `dkim=pass header.d=lab.test`; both show `spf=pass`, `dmarc=pass (p=none)` and `deliver as normal`.

If it differs: `KeyError: 'sel1._domainkey.lab.test.'` means you already ran this part once and sel1 is gone; rerun the four worked-example blocks, then Parts 1 and 2. If msg1 shows `dkim=pass`, the sel1 record is still in zone.json because the first Python step didn't finish; read the error above the output.

**Part 3: A mailing list changes the subject**

Purpose: predict what breaks when a list relays mail and edits it.

Do: a mailing list adds `[kestrel-list]` to the subject of Kestrel's invoice before relaying it from 198.51.100.31 (127.0.0.31 in the lab). Predict SPF, DKIM and DMARC first, then run the block.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/mail
# Make the list's copy of Kestrel's invoice with [kestrel-list] added to the subject
sed 's/^Subject: Invoice/Subject: [kestrel-list] Invoice/' kestrel.eml > kestrel-list.eml
# Start a fresh receiver for 1 message in the background (stops after 30 seconds at most)
rm -rf inbox7 && timeout 30 python3 smtprecv.py 25301 inbox7 1 & RX=$!
# Wait (up to 5 seconds) until the receiver accepts a TCP connection on port 25301 (bash /dev/tcp)
for i in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/25301) 2>/dev/null && break; sleep 0.1; done
# Relay it from the list host's address
swaks --server 127.0.0.1 --port 25301 --local-interface 127.0.0.31 --helo lists.example.net --from billing@kestrel-lab.example --to pwalsh@lab.test --data @kestrel-list.eml > /dev/null 2>&1
# Wait for the receiver to exit
wait $RX
# Start the lab DNS server for this block
. ./dns.sh
# Evaluate the relayed message
python3 mailauth.py inbox7
)
```
```text
msg1 from 198.51.100.31 (helo lists.example.net): deliver as REJECTED
  Authentication-Results: mx.lab.test; spf=fail smtp.mailfrom=kestrel-lab.example; dkim=fail; dmarc=fail (p=reject) header.from=kestrel-lab.example
  reference libraries: pyspf=fail dkimpy=fail
```

Expected: `deliver as REJECTED` with `spf=fail`, `dkim=fail` and `dmarc=fail (p=reject)`, and both reference libraries printing `fail`.

If it differs: if you see `dkim=pass` and `dmarc=pass`, the subject wasn't changed, so kestrel.eml is missing or different; rerun the worked examples, then this part. This part is safe to repeat.

**Part 4: Write the enforcement decision**

Purpose: practice the decision this lesson builds to, written for the person who owns lab.test.

Do: no command. Using the aggregate report from the worked example (`report-lab.test.xml` and its printed summary) and what Parts 1 to 3 showed, write four to six sentences to the lab.test domain owner. Say which DMARC policy to publish next and from what date, the evidence from the report (sources, counts, aligned results), what you would still check before `reject` (other receivers, staff mail sent through mailing lists, tools that send as lab.test), and one sentence on what this teaching receiver's verdicts do and do not prove about how Gmail, Yahoo or Outlook.com would treat lab.test's mail.

Expected: a short note with a policy, a date, the evidence and its limits. Compare it with the sample answer under Check your answers.

If it differs: if your note moves straight to `reject` on the strength of one day's report, or treats the lab's `deliver as` lines as what a real provider would do, revise it before you compare.

**Part 5: Fix VRFY on mx-old**

Purpose: change one behavior and confirm that only its check moves.

Do: run it after the SMTP auditing worked examples. The block makes `smtplab-fixed.py`, a copy in which mx-old answers every `VRFY` with `252`, starts it and audits again, keeping mx-old's lines. Before you run it, predict which of mx-old's five lines change.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/mail
# Make smtplab-fixed.py: a copy in which mx-old answers every VRFY with 252, as mx-new does
sed "s/250 2\.1\.5 <%s@lab\.test>' % user if user in USERS else '550 5\.1\.1 User unknown/252 2.0.0 Cannot VRFY user, but will accept message/" smtplab.py > smtplab-fixed.py
# Show the one changed line (diff exits 1 when the files differ, so || true keeps the block going)
diff smtplab.py smtplab-fixed.py || true
# Start the fixed servers in the background, stopped when the block ends
python3 -u smtplab-fixed.py > smtplab.log 2>&1 & labpid=$!
# When the block ends (EXIT), stop the background servers and wait for them to finish
trap 'kill "$labpid" 2>/dev/null || true; wait "$labpid" 2>/dev/null || true' EXIT
# Wait (up to 5 seconds per port) until both ports accept a TCP connection
for port in 25310 25311; do for i in $(seq 1 50); do grep -qx READY smtplab.log 2>/dev/null && (exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null && break; sleep 0.1; done; done
# Audit again and keep only mx-old's lines
python3 smtpaudit.py | grep '^mx-old'
)
```
```text
24c24
<         return '250 2.1.5 <%s@lab.test>' % user if user in USERS else '550 5.1.1 User unknown'
---
>         return '252 2.0.0 Cannot VRFY user, but will accept message'
mx-old  banner         INFO mx-old.lab.test ESMTP LabMail 1.0.3 (FAKE build) smtpd_banner
mx-old  starttls       FAIL no STARTTLS in EHLO                              smtpd_tls_security_level
mx-old  auth-cleartext FAIL AUTH LOGIN PLAIN before TLS                      smtpd_tls_auth_only
mx-old  vrfy           PASS jdoe 252, nobody7 252                            disable_vrfy_command
mx-old  relay          FAIL RCPT to outside.example: 250                     smtpd_relay_restrictions
```

Expected: `diff` shows the one handler line, and only the `vrfy` line changes, to `PASS` with `jdoe 252, nobody7 252`; the relay, STARTTLS and AUTH findings stay. Then name the Postfix setting that makes the same change on a real server.

If it differs: if `diff` prints nothing, the `sed` pattern didn't match; rerun the first SMTP auditing block to rewrite `smtplab.py`, then this part. If the audit stops with `Connection refused`, the servers didn't start: read `smtplab.log`.

## Summary

- SPF lets a domain list the servers that may use it in `MAIL FROM`; it checks the envelope only and breaks on forwarding.
- DKIM signs headers and body with a key published under a selector; the signature survives relays that do not change the signed content.
- DMARC passes only when SPF or DKIM passes for a domain aligned with the visible `From:` domain.
- p=none monitors, quarantine sends failures to spam, reject refuses them; sp= and np= cover subdomains, and t=y tests one level lower.
- Aggregate reports show every source using your domain; read them before enforcing.
- Rotate DKIM keys by publishing the new selector first and removing the old one later.
- Audit your own mail servers over SMTP: no relaying for strangers (tested from outside the trusted networks, stopping at RCPT TO), VRFY answering 252, STARTTLS offered and AUTH only after it.

### Key terms

- **Sender Policy Framework (SPF):** a DNS record listing the hosts allowed to send mail with a domain in the SMTP MAIL FROM, and the check of the connecting server against it.
- **DomainKeys Identified Mail (DKIM):** a standard in which a sending domain signs a message's selected headers and body and publishes the public key in DNS for receivers to verify.
- **DKIM selector:** the `s=` label in a DKIM signature that names which of a domain's published keys to use, found at `<selector>._domainkey.<domain>`.
- **Domain-based Message Authentication, Reporting and Conformance (DMARC):** a DNS policy that accepts a message for its From: domain only when SPF or DKIM passes for an aligned domain, says how to treat failures and where to send reports.
- **Identifier alignment:** the requirement that a domain authenticated by SPF or DKIM match the From: header's domain, exactly (strict) or within the same organizational domain (relaxed).
- **User enumeration:** learning which accounts or mailboxes exist from a system's different answers for real and invented names, such as `250` and `550` to `VRFY`.
- **DMARC aggregate report:** a periodic XML summary sent to a domain's rua= address, counting messages that used the domain by source and listing their authentication results and disposition.

## Check your answers

1. **DKIM.** The signature had `d=kestrel-lab.example`, the same as the `From:` domain, and the list relay did not change the signed headers or body. Without the signature, only SPF would remain, and it failed at the list host, so DMARC would have failed and the message would have been rejected under `p=reject`.
2. **DMARC fails; SPF passes.** SPF passes for `lab-test-billing.example`, which the attacker controls, but that domain is not aligned with `lab.test` in `From:`. There is no lab.test signature, so DKIM gives nothing aligned either, and DMARC fails.
3. **To find legitimate senders first.** The report lists every source using the domain. Enforcing before reading it risks rejecting real mail from a sender nobody listed; lab.test's report showed only its own server passing and the spoof failing, which is a good sign, but it covers one day from one receiver. Wait for about a month of reports from several receivers before you enforce, as Part 4 of Try it asks.
4. **It lets anyone list the real mailboxes.** Different answers for real and invented users are user enumeration: a spammer or password guesser learns valid addresses. RFC 5321 says a server that won't verify must answer `252`, which reads as neither success nor failure, and `550` for every address is non-conforming too. In Postfix the switch is `disable_vrfy_command = yes`.
5. **Because trusted clients may relay by design.** Postfix lets the clients in `mynetworks` relay, so a test from inside them passes even on a safe server. It stops at `RCPT TO` because the answer to the recipient is the finding; sending `DATA` through a real open relay would deliver a message to an outside address.

**Try it answers.**

1. The run printed `dmarc=fail (p=reject) header.from=news.lab.test` and `deliver as REJECTED`. **No `_dmarc.news.lab.test` exists, so the tree walk found `_dmarc.lab.test`, and because `news.lab.test` exists, its `sp=reject` applied.** SPF was `none`, since the subdomain publishes no SPF record. lab.test's own mail stays under `p=none`.
2. The run printed `dkim=fail` for the old-key message and `dkim=pass header.d=lab.test` for the new one, and `dmarc=pass` for both. **The old selector's key was gone, so its signature could not be checked, but SPF still passed aligned and DMARC passed.** A forwarded message signed with `sel1` would have had nothing left and failed. That is why the old key stays published for a while. RFC 8601 also has a `permerror` result for an error such as a missing key, and a real receiver may write that instead of `fail`; either way, only `pass` counts for DMARC.
3. The run printed `spf=fail`, `dkim=fail`, `dmarc=fail (p=reject)` and `deliver as REJECTED`, and both reference libraries agreed. **The subject is a signed header, so the change broke the signature, and SPF had already failed at the list host.** Lists that tag subjects or add footers break DKIM (RFC 7960 describes these indirect mail flows), so their mail fails DMARC for senders whose policy is quarantine or reject. Authenticated Received Chain (ARC, RFC 8617, an Experimental RFC) lets each relay record the results it saw so a later receiver can choose to trust them; it is not covered here.
4. A sample note (yours will differ in wording): **Move lab.test to `p=quarantine` once about a month of reports from several receivers shows no legitimate source failing, for example on February 8, 2027, and to `p=reject` after another clean month.** The January 4, 2027 report from mx.lab.test lists two sources: 10.20.40.25 (mail.lab.test), 1 message passing DKIM and SPF aligned, and 203.0.113.77, 1 message failing both, which is the spoof. Before `reject`, check reports from other receivers, every tool that sends as lab.test (newsletters, ticketing), and staff mail sent through mailing lists, which Part 3 showed can fail DKIM and then DMARC. Subdomains are already covered by `sp=reject` from Part 1. These verdicts come from a teaching receiver that follows the records; they show what lab.test asks for, not what Gmail, Yahoo or Outlook.com will do, since each applies its own local policy.
5. Only `vrfy` changed, from `FAIL jdoe 250, nobody7 550` to `PASS jdoe 252, nobody7 252`. **One fix closes one finding:** mx-old still relays for outside.example, offers no STARTTLS and offers `AUTH` in the clear. On Postfix the same change is `disable_vrfy_command = yes`; the relay finding is `smtpd_relay_restrictions` and `mynetworks`, the STARTTLS one `smtpd_tls_security_level = may`, and the AUTH one `smtpd_tls_auth_only = yes`.

## Sources and further reading

Sources checked as of November 19, 2026 (Module 25 review; first checked November 13, 2026). The zones, keys, messages and addresses are made-up teaching data, and `mailauth.py` and `dkimv.py` are teaching models checked against the reference libraries, not mail server software.

- Google, [New Gmail protections for a safer, less spammy inbox](https://blog.google/products/gmail/gmail-security-authentication-spam-protection/) (Neil Kumaran, October 3, 2023): bulk senders over 5,000 messages a day, strong authentication, one-click unsubscribe and a spam rate threshold from February 2024, and Yahoo's statement.
- Microsoft, [Strengthening Email Ecosystem: Outlook's New Requirements for High-Volume Senders](https://techcommunity.microsoft.com/blog/outlook/strengthening-email-ecosystem-outlook%E2%80%99s-new-requirements-for-high%E2%80%90volume-senders/4399730) (April 2, 2025, updated April 30, 2025): SPF, DKIM and DMARC for senders over 5,000 messages a day.
- IETF, [RFC 7208, Sender Policy Framework (SPF)](https://www.rfc-editor.org/rfc/rfc7208.html) (April 2014): the MAIL FROM and HELO identities, results, qualifiers, the 10-lookup limit and mediators.
- IETF, [RFC 6376, DomainKeys Identified Mail (DKIM) Signatures](https://www.rfc-editor.org/rfc/rfc6376.html) (September 2011): signature tags, selectors and canonicalization.
- IETF, [RFC 8463, A New Cryptographic Signature Method for DKIM](https://www.rfc-editor.org/rfc/rfc8463.html) (September 2018): Ed25519-SHA256 and the Appendix A example used to check `dkimv.py`; [errata](https://www.rfc-editor.org/errata/rfc8463) (one report, rejected in 2024).
- IETF, [RFC 9989, DMARC](https://www.rfc-editor.org/rfc/rfc9989.html) (May 2026, standards track, obsoletes RFC 7489 and RFC 9091): the tree walk, p, sp, np, t and the other tags, identifier alignment, the DMARC pass rule, monitoring-first rollout and receivers' local policy.
- IETF, [RFC 9990, DMARC Aggregate Reporting](https://www.rfc-editor.org/rfc/rfc9990.html) (May 2026): the aggregate report XML elements and namespace.
- IETF, [RFC 7489, DMARC](https://www.rfc-editor.org/rfc/rfc7489.html) (March 2015, Informational, now obsolete): the original specification and the pct tag that RFC 9989 removed.
- IETF, [RFC 8301, Cryptographic Algorithm and Key Usage Update to DomainKeys Identified Mail (DKIM)](https://www.rfc-editor.org/rfc/rfc8301.html) (January 2018): rsa-sha1 forbidden, RSA keys of at least 1024 bits and at least 2048 recommended.
- IETF, [RFC 8601, Message Header Field for Indicating Message Authentication Status](https://www.rfc-editor.org/rfc/rfc8601.html) (May 2019): the Authentication-Results syntax and the DKIM results pass, fail, neutral, temperror and permerror.
- IETF, [RFC 7960, Interoperability Issues between DMARC and Indirect Email Flows](https://www.rfc-editor.org/rfc/rfc7960.html) (September 2016, Informational): forwarders that break SPF and mailing lists whose subject tags and footers break DKIM.
- IETF, [RFC 8617, The Authenticated Received Chain (ARC) Protocol](https://www.rfc-editor.org/rfc/rfc8617.html) (July 2019, Experimental): what ARC records and why it is only a pointer here.
- IETF, [RFC 5321, Simple Mail Transfer Protocol](https://www.rfc-editor.org/rfc/rfc5321.html) (October 2008): section 3.5.3 (a 250 only for a verified address, 252 when it can't be verified), section 7.1 (spoofing), section 7.3 (disabling VRFY and EXPN, the 252 reply, 550 for everything non-conforming) and section 7.5 (type and version in the greeting), read December 10, 2026.
- Postfix, postconf(5) and postconf(1) manuals from Ubuntu 24.04's postfix 3.8.6 package ([online copy](https://www.postfix.org/postconf.5.html)): `disable_vrfy_command`, `smtpd_relay_restrictions`, `mynetworks`, `smtpd_tls_security_level`, `smtpd_tls_auth_only`, `smtpd_sasl_auth_enable`, `smtpd_banner`, `inet_interfaces` and `postconf -n`, read December 10, 2026.
- aiosmtpd 1.4.4, `smtp.py` from Ubuntu 24.04's python3-aiosmtpd package ([project documentation](https://aiosmtpd.aio-libs.org/)): `auth_require_tls`, `tls_context`, the `EHLO` reply, the default `252` answer to `VRFY`, read December 10, 2026.
- Nmap, the `smtp-commands` and `smtp-open-relay` scripts from Ubuntu 24.04's nmap 7.94 package ([NSE documentation](https://nmap.org/nsedoc/scripts/smtp-open-relay.html)): their descriptions, the 16 relay tests and the default domain, read December 10, 2026.
- IETF, [RFC 2606, Reserved Top Level DNS Names](https://www.rfc-editor.org/rfc/rfc2606.html): `.test` and `.example` for testing and documentation.

---

Previous: [Database access and data loss prevention](25-02_database-and-dlp.md) (Lesson 25.2)

[Module 25 overview](00_Module_overview.md)

Next: [Mailbox and collaboration risks](25-04_mailbox-risks.md) (Lesson 25.4)

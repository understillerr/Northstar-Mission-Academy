# Lesson 10.6: Tokens and JWTs

Module 10: Identity and access · about 110 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

The OAuth and OpenID Connect flows in the last lesson all ended the same way: the service received a token and let the request through. Everything rests on what happens next, when the service decides whether to trust that token. Get the validation wrong and the whole identity system collapses, because a token the attacker can forge or replay is a login the attacker owns.

These failures are common and severe. A long line of real vulnerabilities comes from services that accepted a JSON Web Token without checking the signature, or that were tricked into verifying it with the wrong algorithm, letting an attacker craft a token claiming to be any user. The "alg:none" attack, where a forged token simply declares it needs no signature, has appeared in library after library. The token is only as good as the validation, and the validation is where mistakes hide.

This lesson is about tokens as credentials: what it means to validate one properly, and how the most common token format, the JSON Web Token, is structured, what its claims mean, and how it's attacked. You'll build and verify JWTs by hand, see a tampered one and an "alg:none" forgery get rejected, and see why pinning the algorithm and checking every claim is not optional. This is the hands-on core of token security.

## Before you start

This lesson builds on these:

- HMAC, digital signatures, and signing with a private key while verifying with a public key, from [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3). JWTs are signed with exactly these.
- Bearer tokens (a secret string that grants access to whoever presents it, sent in the `Authorization: Bearer` header), from [Talking to APIs](../08_Scripting_automation_and_version_control/08-04_apis.md) (Lesson 8.4). This lesson is about validating such tokens.
- Stateless tokens being harder to revoke than server-side sessions, from [Sessions and logout](10-03_sessions.md) (Lesson 10.3). JWTs are the stateless tokens meant there.
- Base64 encoding, from [How computers represent data](../02_How_computers_work/02-01_data-representation.md) (Lesson 2.1). JWTs use a URL-safe variant, base64url, which this lesson defines where it first needs it.
- A Linux terminal: your WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3) in November 2026.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain what validating a token means: authenticity, expiry, audience, issuer and scope.
- Describe the three parts of a JWT and read its claims.
- Build and verify a JWT, and show a tampered one being rejected.
- Explain the "alg:none" and algorithm-confusion attacks and how pinning the algorithm stops them.
- Explain why a stateless JWT is hard to revoke and what mitigations exist.

## Token validation

### The problem

Northstar's API receives a request with a token in the `Authorization: Bearer` header. Before it returns any data, it has to answer several questions about that token, and skipping any one is a hole. Is the token authentic, or forged? Has it expired? Was it issued for *this* API, or for some other service and replayed here? Did a trusted issuer make it? And does it carry the scope this action needs? "It has a token" is not "the token is valid," and the gap between those two is where attackers live.

### What validation actually checks

A bearer token (from [Talking to APIs](../08_Scripting_automation_and_version_control/08-04_apis.md) (Lesson 8.4)) grants access to whoever presents it, so a service must confirm the token is genuine and meant for this use before trusting it. **Token validation** is that set of checks, and all of them matter:

- **Authenticity:** the token is signed by a key the service trusts, and the signature verifies. This is the check attackers most often find skipped.
- **Expiry:** the current time is within the token's validity window (the `exp`, and `nbf` if present). An expired token is rejected even if its signature is perfect.
- **Audience:** the token was issued for this service. The **audience** (`aud`) names the intended recipient, so a token minted for another service can't be replayed here.
- **Issuer:** a trusted party issued it. The **token issuer** (`iss`) names who minted the token, and the service checks it's one it trusts.
- **Scope:** the token carries the permission this action needs (least privilege, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3), applied to the OAuth scopes from [Single sign-on and federation](10-05_sso.md) (Lesson 10.5)), so a read token can't perform a write.

Miss authenticity and anyone can forge a token. Miss audience and a token leaked from one service is replayed against another. Miss expiry and a stolen token works forever. Validation is the whole job; issuing tokens is the easy part.

### Worked example: validating a token's claims

Here is the whole program, `jwt_demo.py`: it builds an HS256 token and verifies it. The next concept explains the token format and the signing; for now read `verify_hs256`, which runs the checks from the list above in order (pinned algorithm, signature, `exp`, `nbf`, `iss`, `aud`), and `validate.py`, which offers the same token under three conditions. Scope isn't checked here: that is the endpoint's authorization decision once the token is valid.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m10lab/tokens && cd ~/m10lab/tokens
# Write jwt_demo.py: builds an HS256 JWT by hand and verifies it the way a JWT library does (pinned alg, signature, exp, nbf, iss, aud)
cat > jwt_demo.py <<'EOF'
"""Hand-built HS256 JWT for Lesson 10.6: standard library only, a teaching model.
Real services use a maintained JWT library; this shows what such a library checks."""
import base64, hashlib, hmac, json

SECRET = b"lab-hs256-secret-not-real"     # shared HMAC key (lab value)
NOW = 1793360000                          # lab clock in Unix seconds

def b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def b64u_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

def make_hs256(claims):
    header = {"alg": "HS256", "typ": "JWT"}
    signing_input = b64u(json.dumps(header).encode()) + "." + b64u(json.dumps(claims).encode())
    sig = hmac.new(SECRET, signing_input.encode(), hashlib.sha256).digest()
    return signing_input + "." + b64u(sig)

def verify_hs256(token, aud, iss, now, alg="HS256"):
    try:
        h64, p64, s64 = token.split(".")
        header = json.loads(b64u_decode(h64))
        claims = json.loads(b64u_decode(p64))
    except ValueError:
        return False, "malformed token"
    if header.get("alg") != alg:                  # algorithm pinning: config decides, not the token
        return False, "alg mismatch: got %r, expected %r" % (header.get("alg"), alg)
    expect = hmac.new(SECRET, (h64 + "." + p64).encode(), hashlib.sha256).digest()
    if not hmac.compare_digest(b64u(expect), s64):
        return False, "bad signature"
    if now >= claims.get("exp", 0):
        return False, "expired (exp)"
    if now < claims.get("nbf", 0):
        return False, "not yet valid (nbf)"
    if claims.get("iss") != iss:
        return False, "untrusted iss %r" % claims.get("iss")
    if claims.get("aud") != aud:
        return False, "wrong aud %r" % claims.get("aud")
    return True, claims

CLAIMS = {"sub": "jlee", "iss": "id.lab.test", "aud": "portal", "scope": "reports:read",
          "iat": NOW, "exp": NOW + 900}

if __name__ == "__main__":
    tok = make_hs256(CLAIMS)
    print(tok)
    print("valid token      :", verify_hs256(tok, "portal", "id.lab.test", NOW))
EOF
# Write validate.py: checks one token as valid, expired, and for the wrong audience
cat > validate.py <<'EOF'
from jwt_demo import CLAIMS, NOW, make_hs256, verify_hs256

tok = make_hs256(CLAIMS)
print("valid token    :", verify_hs256(tok, aud="portal", iss="id.lab.test", now=NOW))
print("expired token  :", verify_hs256(tok, aud="portal", iss="id.lab.test", now=NOW + 1000))
print("wrong audience :", verify_hs256(tok, aud="api", iss="id.lab.test", now=NOW))
EOF
# Run validate.py
python3 validate.py
```

```text
valid token    : (True, {'sub': 'jlee', 'iss': 'id.lab.test', 'aud': 'portal', 'scope': 'reports:read', 'iat': 1793360000, 'exp': 1793360900})
expired token  : (False, 'expired (exp)')
wrong audience : (False, "wrong aud 'portal'")
```

Read the three results:

- The first token is accepted: signature good, not expired, audience `portal`, issuer `id.lab.test`.
- The second is the identical token evaluated 1000 seconds later, past its `exp`, so it's rejected despite a perfect signature; expiry is checked independently of authenticity.
- The third is the valid token offered to a service expecting audience `api` instead of `portal`, so it's rejected as not intended for this service (the message shows the `aud` the token carries, `'portal'`, not the one the service expected), which is exactly what stops a token leaked from the portal being replayed against the API.

Every check is separate, and a token must pass all of them.

You'll connect token scope back to the authorization decision in real systems, building on [Authorization models](10-04_authorization.md) (Lesson 10.4).

### How verify_hs256 makes each decision

Walk through `verify_hs256` once, line by line, because every real verifier makes the same decisions.

- `token.split(".")` cuts the token at each dot and returns a list of strings. `h64, p64, s64 = ...` unpacks that list into three names, and raises `ValueError` if there aren't exactly three parts. The `try:` block catches that, and the same `ValueError` from bad base64url or bad JSON, so any malformed token gets one answer, `(False, "malformed token")`, instead of a traceback (exceptions are from [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3)).
- `json.loads` turns the decoded JSON text into a Python dictionary. `header.get("alg")` returns the value for `alg`, or `None` if the key is missing, instead of crashing.
- `alg="HS256"` in the `def` line is a default argument: if the caller doesn't pass `alg`, it's `"HS256"`. That value is the verifier's configuration. The token's own `alg` is only compared against it, never used to choose how to verify.
- `hmac.compare_digest` compares the expected signature with the one in the token in constant time (from [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1)). Here it compares the base64url text of the two signatures, which are plain ASCII strings.
- `now >= claims.get("exp", 0)` rejects the token at the exact second `exp` and after it, which is what RFC 7519 requires: a token must not be accepted on or after its expiration time. A token with no `exp` gets 0 and is rejected, so this verifier fails closed. `now < claims.get("nbf", 0)` rejects a token before its not-before time; a missing `nbf` means no such limit.
- `%r` in a message inserts the value the way Python writes it, with quotes, so `None` and `'portal'` look different.
- The function returns a tuple: `(True, claims)` when every check passes, or `(False, reason)` at the first check that fails.

`NOW = 1793360000` is a fixed lab clock: 2026-10-30 11:33:20 UTC. Passing the time in, instead of reading the real clock, makes every run print the same result.

Notice the order too: the claims are decoded early but only trusted after the signature check passes.

The teaching model takes three shortcuts a real verifier doesn't:

- **No clock-skew leeway.** Servers' clocks drift a little, so RFC 7519 lets a verifier allow a small leeway, usually no more than a few minutes, on `exp` and `nbf`. Maintained JWT libraries have a setting for it.
- **`aud` must be a single string.** RFC 7519 also allows `aud` to be a list of audiences, and a real verifier accepts the token when its own name is in that list. This one rejects any list.
- **No type check.** RFC 8725 recommends explicit typing: each kind of token carries its own `typ` value and the verifier checks it, so a token issued for one purpose, such as an ID token, can't be passed off as another. This verifier ignores `typ`.

### Check your understanding

1. A service checks a token's signature but ignores its `exp` claim. Explain to its developer what an attacker can do.
2. What does the audience (`aud`) claim protect against, and how?
3. A developer lets requests through whenever they carry a bearer token. Explain why the token's presence isn't enough.

## JWT and token claims

### The problem

For a stateless token to be validated by any service without calling back to the issuer, it has to carry its own information and its own proof of authenticity, in a standard format every library understands. That format is the JSON Web Token. Its design is clever and its failure modes are specific, so you need to see exactly how it's built to see how it's attacked.

### The structure of a JWT

A **JSON Web Token (JWT)** is three base64url-encoded parts joined by dots: `header.payload.signature`. Base64url is Base64 made safe for URLs: `+` and `/` become `-` and `_`, and the `=` padding at the end is dropped. Plain `base64 -d` rejects `-` and `_`, which is why Try it Part 2 uses `basenc --base64url -d` and puts the padding back first.

- The header is a small JSON object naming the signing algorithm, such as `{"alg":"HS256","typ":"JWT"}`.
- The payload is a JSON object of **claims**: statements about the token. A **claim** is one such statement, like `sub` (the subject, who the token is about), `iss` (issuer), `aud` (audience), `exp` (expiry), `nbf` (not before), `iat` (issued at), `jti` (JWT ID, a unique identifier for this one token) and application claims like `scope`. The first seven are the registered claims of RFC 7519; `scope` comes from OAuth. `exp`, `nbf` and `iat` are NumericDate values: a number of seconds since 1970-01-01 00:00:00 UTC, the same Unix time that `NOW` holds in `jwt_demo.py`.
- The signature covers the header and payload together, so changing either breaks it. It's an HMAC (a shared secret, like `HS256`) or a digital signature (a key pair, like `EdDSA` or `RS256`), both from [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3). The `alg` names are defined in JSON Web Algorithms (RFC 7518): `HS256` is HMAC using SHA-256, `RS256` is an RSA signature using SHA-256, `ES256` is an elliptic-curve (ECDSA) signature using the P-256 curve and SHA-256, and `none` means no signature at all. `EdDSA` is a signature on an Edwards curve such as Ed25519.

The base64url parts are encoded, not encrypted: anyone can read the claims. The signature doesn't hide the claims, it proves they weren't changed and came from the issuer. Strictly, what this lesson builds is a signed JWT, a JSON Web Signature (JWS, RFC 7515) in its compact three-part form. A JWT can instead be encrypted as a JSON Web Encryption object (JWE, RFC 7516), which has five dot-separated parts and does hide the claims. Most tokens you'll meet are signed only, so assume anyone holding a token can read it.

The picture shows the token `jwt_demo.py` prints, split at its dots, and the five checks `verify_hs256` runs on it in order.

![The token jwt_demo.py prints, split at its two dots. The header decodes to alg HS256 and typ JWT. The payload decodes to the claims sub jlee, iss id.lab.test, aud portal, scope reports:read, iat 1793360000 and exp 1793360900. Both are base64url, encoded but not encrypted, so anyone holding the token can read them. The signature is HMAC-SHA256 over header.payload with the shared secret. verify_hs256 checks in order: the alg is the one the verifier is configured for, the signature matches, now is before exp and not before nbf, iss is the trusted issuer, and aud names this service. Only then are the claims trusted; the endpoint checks scope last.](assets/10-06-jwt-parts.svg)

### Reading the encoding code in jwt_demo.py

The helpers at the top of `jwt_demo.py` do the base64url work. Read them before you build a token.

- `.encode()` turns a Python string into bytes (UTF-8), and `.decode()` turns bytes back into a string. HMAC, base64 and files work on bytes; the token itself is text.
- `json.dumps(header)` turns a dictionary into JSON text. With its defaults it puts a space after each `:` and `,`, so the header is encoded as `{"alg": "HS256", "typ": "JWT"}`, which is what Try it Part 2 decodes. Real libraries usually pass `separators=(",", ":")` to drop the spaces and make the token shorter. Either way works, because the signature covers the exact base64url text that is sent.
- `b64u(data)` calls `base64.urlsafe_b64encode`, which uses `-` and `_` instead of `+` and `/`. Then `.rstrip(b"=")` strips the `=` padding from the right-hand end, and `.decode()` makes the result text.
- `b64u_decode(text)` puts the padding back before decoding. Base64 text comes in groups of 4 characters, so its length must be a multiple of 4. `-len(text) % 4` is how many characters are missing: Python's `%` with a positive divisor never gives a negative result, so a 10-character part gives `-10 % 4`, which is 2, and two `=` are added. `"=" * 2` is the string `==`.
- `hmac.new(SECRET, signing_input.encode(), hashlib.sha256).digest()` computes HMAC-SHA256 of the signing input under the secret and returns the raw 32-byte result. Base64url of 32 bytes is 43 characters, which is why the signature part of the token below is 43 characters long.
- `dict(CLAIMS, scope="admin")` makes a copy of `CLAIMS` with one key replaced; the original stays unchanged. The attack scripts below use it.
- `if __name__ == "__main__":` is true only when you run `python3 jwt_demo.py` directly. When another script does `from jwt_demo import ...`, the lines under it don't run, which is why `validate.py` printed only its own three lines.

### Worked example: building, verifying and forging a JWT

`make_hs256` in `jwt_demo.py` builds an `HS256` token (HMAC with a shared secret): it base64url-encodes the header and the claims, joins them with a dot, and signs that string with HMAC-SHA256 under the shared secret. `SECRET` is a short, readable lab value. RFC 7518 requires an `HS256` key of at least 256 bits (32 bytes), and a real one comes from a CSPRNG, for example `secrets.token_bytes(32)`, so it can't be guessed offline. The verifier recomputes the HMAC over `header.payload` and compares, then checks the claims. Run the program on its own to print a token and verify it:

**Linux**

```bash
# Work in the lab folder (~/m10lab/tokens)
cd ~/m10lab/tokens
# Run jwt_demo.py
python3 jwt_demo.py
```

```text
eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJzdWIiOiAiamxlZSIsICJpc3MiOiAiaWQubGFiLnRlc3QiLCAiYXVkIjogInBvcnRhbCIsICJzY29wZSI6ICJyZXBvcnRzOnJlYWQiLCAiaWF0IjogMTc5MzM2MDAwMCwgImV4cCI6IDE3OTMzNjA5MDB9.9gAF0ro1D4NiSeW-d2EJSA4_uVleMx6Fn2U2-EVqtnQ
valid token      : (True, {'sub': 'jlee', 'iss': 'id.lab.test', 'aud': 'portal', 'scope': 'reports:read', 'iat': 1793360000, 'exp': 1793360900})
```

The three dot-separated parts are the header, the payload and the signature. The secret and the claims are fixed lab values, so you get the same token.

Now the attacks. First, tamper with the payload, changing `scope` to `admin` and keeping the old signature:

**Linux**

```bash
# Work in the lab folder (~/m10lab/tokens)
cd ~/m10lab/tokens
# Write tamper.py: edits the token's payload without the key and verifies it
cat > tamper.py <<'EOF'
import json
from jwt_demo import CLAIMS, NOW, b64u, make_hs256, verify_hs256

h64, p64, s64 = make_hs256(CLAIMS).split(".")
evil = dict(CLAIMS, scope="admin")                     # change the payload, keep the old signature
forged = h64 + "." + b64u(json.dumps(evil).encode()) + "." + s64
print("tampered payload :", verify_hs256(forged, "portal", "id.lab.test", NOW))
EOF
# Run tamper.py
python3 tamper.py
```

```text
tampered payload : (False, 'bad signature')
```

The signature covers the payload, so any change breaks it. Second, the **alg:none attack**: the attacker sets the header to `{"alg":"none"}` and sends an empty signature, betting the service will see "no algorithm" and skip verification:

**Linux**

```bash
# Work in the lab folder (~/m10lab/tokens)
cd ~/m10lab/tokens
# Write algnone.py: forges a token with alg none and no signature and verifies it
cat > algnone.py <<'EOF'
import json
from jwt_demo import CLAIMS, NOW, b64u, verify_hs256

header = {"alg": "none", "typ": "JWT"}                 # "no signature needed"
forged = b64u(json.dumps(header).encode()) + "." + b64u(json.dumps(dict(CLAIMS, scope="admin")).encode()) + "."
print("alg:none forgery :", verify_hs256(forged, "portal", "id.lab.test", NOW))
EOF
# Run algnone.py
python3 algnone.py
```

```text
alg:none forgery : (False, "alg mismatch: got 'none', expected 'HS256'")
```

It's rejected only because the verifier pins the algorithm: it was told to expect `HS256` and refuses anything else before even looking at the signature. **Algorithm pinning**, deciding the acceptable algorithm from your configuration and never from the token's own header, is the defense. A verifier that trusts the header's `alg` can be told `none` (skip the check) or be tricked into algorithm confusion (verifying an asymmetric token with the public key used as an HMAC secret).

Here's how that works. A service expects `RS256` tokens and holds the issuer's RSA public key, which is public, so the attacker has it too. The attacker writes any claims, sets `alg` to `HS256`, and computes an HMAC over the token using the bytes of that public key as the secret. A verifier that takes `alg` from the header runs HMAC with the only key it has, the public key, gets the same answer, and accepts the forgery.

Tim McLean's write-up for Auth0 (in Sources) found both this and `alg:none` in several JWT libraries. RFC 8725 closes the hole from both sides: the caller tells the library which algorithms it accepts, and each key is used with exactly one algorithm. The rule: never let the token choose how it's verified.

### Worked example: an asymmetric JWT

With `HS256` the issuer and every verifier share the secret, so any verifier could also forge tokens. Asymmetric signing fixes that. Here an `EdDSA` token (Ed25519; RFC 9864 of October 2025 deprecates the general name `EdDSA` in favor of the specific `Ed25519`, but you'll still meet `EdDSA` in existing systems) is signed with the issuer's private key ([Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3)) and verified with only the public key. Python's standard library has no Ed25519, so the program calls the same `openssl pkeyutl -rawin` commands you used for passkeys in [Passwords, MFA and passkeys](10-02_authentication.md) (Lesson 10.2); no extra package is needed:

**Linux**

```bash
# Work in the lab folder (~/m10lab/tokens)
cd ~/m10lab/tokens
# Write eddsa_jwt.py: an EdDSA (Ed25519) JWT signed and verified with the openssl command; anyone with the public key can verify
cat > eddsa_jwt.py <<'EOF'
"""EdDSA (Ed25519) JWT. Python's standard library has no Ed25519, so this calls
the openssl command (OpenSSL 3, as in Lesson 10.2) to sign and verify."""
import json, subprocess
from jwt_demo import CLAIMS, NOW, b64u, b64u_decode

def openssl(*args):
    return subprocess.run(["openssl", *args], capture_output=True).returncode == 0

def make_eddsa(claims):
    header = {"alg": "EdDSA", "typ": "JWT"}
    signing_input = b64u(json.dumps(header).encode()) + "." + b64u(json.dumps(claims).encode())
    open("input.bin", "w").write(signing_input)
    if not openssl("pkeyutl", "-sign", "-inkey", "issuer.key", "-rawin", "-in", "input.bin", "-out", "sig.bin"):
        raise RuntimeError("signing failed: is issuer.key in this folder?")
    return signing_input + "." + b64u(open("sig.bin", "rb").read())

def verify_eddsa(token, pubkey):
    h64, p64, s64 = token.split(".")
    if json.loads(b64u_decode(h64)).get("alg") != "EdDSA":
        return "alg mismatch"
    open("input.bin", "w").write(h64 + "." + p64)
    open("sig.bin", "wb").write(b64u_decode(s64))
    if not openssl("pkeyutl", "-verify", "-pubin", "-inkey", pubkey, "-rawin",
                   "-in", "input.bin", "-sigfile", "sig.bin"):
        return "bad signature"
    return "valid: " + json.loads(b64u_decode(p64))["sub"]

if __name__ == "__main__":
    openssl("genpkey", "-algorithm", "ed25519", "-out", "issuer.key")       # stays with the issuer
    openssl("pkey", "-in", "issuer.key", "-pubout", "-out", "issuer.pub")   # every service gets this
    tok = make_eddsa(CLAIMS)
    print("EdDSA JWT verifies with the PUBLIC key:", verify_eddsa(tok, "issuer.pub"))
    h64, p64, s64 = tok.split(".")
    forged = h64 + "." + b64u(json.dumps(dict(CLAIMS, sub="jdoe")).encode()) + "." + s64
    print("forged payload (no private key)       :", verify_eddsa(forged, "issuer.pub"))
EOF
# Run eddsa_jwt.py
python3 eddsa_jwt.py
```

```text
EdDSA JWT verifies with the PUBLIC key: valid: jlee
forged payload (no private key)       : bad signature
```

How the program works, since it drives `openssl` from Python:

- `subprocess.run([...])` runs a program with an argument list, not a shell command line, so nothing in the arguments is interpreted by a shell (argument lists are from [Injection: when data becomes code](../08_Scripting_automation_and_version_control/08-05_injection.md) (Lesson 8.5)). `["openssl", *args]` builds that list: `*args` in `def openssl(*args)` collects every argument passed to the helper, and `*args` inside the list spreads them out after `"openssl"`.
- `capture_output=True` keeps `openssl`'s own messages off your screen. `.returncode` is the exit status (from [The shell and the filesystem](../03_Linux_fundamentals/03-01_linux-shell.md) (Lesson 3.1)); the helper returns `True` only when it's 0, which is how `openssl pkeyutl -verify` reports a good signature.
- `openssl` reads and writes files, so the program passes data through two scratch files in the current folder: `input.bin` holds the signing input (`header.payload`) and `sig.bin` holds the raw 64-byte Ed25519 signature. `"w"` opens a file to write text, `"wb"` and `"rb"` to write and read bytes. Each call overwrites both files, so they only ever hold the last token handled. A real service never does this, because two requests at once would overwrite each other's files (a race condition, from [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6)); it passes bytes in memory to a maintained library instead.
- `make_eddsa` checks that signing worked and raises `RuntimeError` if it didn't, for example because `issuer.key` is missing. Without that check it would quietly read an old `sig.bin` and build a token with a stale signature.
- Every run of `python3 eddsa_jwt.py` generates a new `issuer.key` and `issuer.pub`, so the signature differs each run; the two result lines don't.

`verify_eddsa` checks only the pinned algorithm and the signature, to keep the example short, and prints `valid` on that basis alone. That is authenticity, not full validation: a real verifier then runs the same `exp`, `nbf`, `iss` and `aud` checks as `verify_hs256` before it trusts anything in the payload.

Many services can verify tokens with the public key, and none of them can mint tokens, because only the issuer holds the private key. This is why real identity providers sign tokens asymmetrically and publish their public keys: it lets every service validate without being able to forge. It's also why algorithm confusion is dangerous: an attacker who can make an `RS256` verifier treat the public key as an `HS256` secret can forge tokens, which pinning the algorithm prevents.

Real identity providers publish their public keys as a JSON Web Key Set, a JSON document listing the keys, and a token's header names the key that signed it with a `kid` (key ID).

Treat `kid` and the other key headers as untrusted input: look `kid` up only in the key set you already trust, and don't fetch a key from a `jku` or `x5u` URL the token itself supplies unless that URL is on an allowlist you control: an attacker can point it at a key they host (OWASP's JWT Cheat Sheet) or at an internal address, a server-side request forgery (RFC 8725, section 3.10).

### Revoking a JWT

A validated JWT is trusted on its claims alone, with no call back to the issuer, which is what makes it stateless and scalable. It's also what makes it hard to revoke: there's no server-side record to delete, as there was for a session ([Sessions and logout](10-03_sessions.md) (Lesson 10.3)). A JWT stays valid until its `exp`, even if the user logs out or is fired. The mitigations: keep lifetimes short (minutes, with a separate refresh token to get new ones), and for sensitive systems keep a server-side denylist of revoked token IDs or fall back to checking a store, which trades away some of the statelessness. There's a genuine tension here between scale and revocability, and it's central to Mission 10: cutting off a departed contractor means short token lifetimes and revoked refresh tokens, not just a disabled password.

### Refresh tokens, opaque tokens and stolen tokens

Three ideas from real deployments sit behind those mitigations.

**Refresh tokens.** A refresh token is a second, longer-lived credential the client gets alongside a short-lived access token. When the access token expires, the client sends the refresh token to the issuer to get a new one. Because every refresh goes back to the issuer, the issuer can refuse it, and that's where revocation really happens: disable the account or revoke its refresh tokens, and no new access tokens are issued once the current ones expire. RFC 9700, the current OAuth security best practice, requires refresh tokens for clients that can't keep a secret, like browser and mobile apps, to be sender-constrained or rotated. With rotation, each refresh returns a new refresh token and invalidates the old one. If a stolen refresh token is used, either the thief or the real client will later present an already-used token, and the issuer then revokes the active one, cutting both off.

**Opaque tokens.** Not every access token is a JWT. An opaque token is a random string with no readable claims. The service can't validate it locally, so it asks the issuer about it on each use through token introspection (RFC 7662), and the issuer answers whether the token is still `active` and what it's for. That's the "checking a store" option above: revocation takes effect at once, at the cost of a call to the issuer per request. A self-contained JWT makes the opposite trade.

**Stolen tokens.** Everything in this lesson treats tokens as bearer tokens: whoever presents one is let in, so a token copied from a log or a compromised machine works for the thief until it expires. Sender-constrained tokens fix that by binding the token to a key the real client holds and must prove it has on every request, through mutual TLS or DPoP (RFC 9449). RFC 9700 recommends them, because a stolen sender-constrained token is useless without the client's key.

### Check your understanding

4. A JWT's claims are base64url, which anyone can decode. Why is it still safe to let the client hold the token, and what does the signature actually guarantee?
5. Explain the "alg:none" attack and the single validation rule that defeats it.
6. Explain to a developer why a stateless JWT is harder to revoke than a server-side session, and two ways to reduce the problem.

## Common mistakes

**Not verifying the signature at all.** Decoding a JWT's claims and trusting them without checking the signature lets anyone forge any token. Always verify before reading claims as trusted.

**Trusting the token's own `alg` header.** Letting the token say how it's verified enables "alg:none" and algorithm-confusion attacks. Pin the algorithm from your configuration and reject anything else.

**Skipping audience or issuer checks.** A token valid for one service, or from an untrusted issuer, is accepted elsewhere. Check `aud` and `iss` against what this service expects, not just that the signature is good.

**Long-lived JWTs with no revocation plan.** A stateless token with a long `exp` can't be called back after logout or termination. Use short lifetimes with refresh tokens, and a denylist for sensitive cases.

**Putting secrets in the payload.** The payload is encoded, not encrypted, so anything in it is readable by whoever holds the token. Never put passwords or sensitive data in JWT claims.

## Try it

This takes about 40 minutes. Work in your Ubuntu 24.04 terminal (WSL2 or the lab guest) as your ordinary user; nothing here needs `sudo` or an install. Work in `~/m10lab/tokens`. Every part reuses files from the worked examples: `jwt_demo.py` (Parts 1, 2, 3, 5 and 6), and `eddsa_jwt.py` with the `issuer.key` and `issuer.pub` it creates (Part 4). If `ls ~/m10lab/tokens` doesn't show them, run the worked-example blocks again first, in order. Each part gives its purpose, what to do, what to expect, and what to do if your result differs. Try each part yourself first; one way to do it follows each part.

**Part 1: Reject a token from the wrong issuer.**

Purpose: show that a perfect signature doesn't make a token acceptable. Do: mint a token signed with the real secret but naming `evil.example` as its issuer, and verify it as the portal would, expecting issuer `id.lab.test`.

**Linux**

```bash
# Work in the lab folder (~/m10lab/tokens)
cd ~/m10lab/tokens
# Write issuer.py: a token signed with the real key but naming another issuer
cat > issuer.py <<'EOF'
from jwt_demo import CLAIMS, NOW, make_hs256, verify_hs256

tok = make_hs256(dict(CLAIMS, iss="evil.example"))     # signed with the real key, wrong issuer
print("token from another issuer:", verify_hs256(tok, "portal", "id.lab.test", NOW))
EOF
# Run issuer.py
python3 issuer.py
```

```text
token from another issuer: (False, "untrusted iss 'evil.example'")
```

Expected: `False` with the reason `untrusted iss 'evil.example'`. If it differs: a `ModuleNotFoundError` naming `jwt_demo` means you're not in `~/m10lab/tokens` or `jwt_demo.py` is missing, so `cd` there or rerun the first worked example. `True` means your `verify_hs256` has lost its `iss` check: compare it with the worked example.

**Part 2: Read a token's claims without any key.**

Purpose: prove that anyone holding a JWT can read it. Do: save the token `jwt_demo.py` prints, then decode its first two parts with the shell. JWTs drop base64url's `=` padding and `basenc --base64url -d` needs it, so add it first. What the lines do: `head -1` keeps only the first line of output, the token; `for n in 1 2` runs the loop body with `n` set to 1, then 2; `cut -d. -f$n token.txt` prints field number `n` of the line, splitting at each dot; `${#part}` is the length of the text in `part`, and `$(( ${#part} % 4 ))` is shell arithmetic giving the remainder after dividing by 4, so the `while` loop adds `=` until the length is a multiple of 4; `printf '%s'` prints the part without adding a newline, and `echo` ends the line after the decoded JSON.

**Linux**

```bash
# Work in the lab folder (~/m10lab/tokens)
cd ~/m10lab/tokens
# Save the demo's first output line, the token, in token.txt
python3 jwt_demo.py | head -1 > token.txt
# For the header (field 1) and the payload (field 2):
for n in 1 2; do
  # Cut out that dot-separated field of the token
  part=$(cut -d. -f$n token.txt)
  # Add = padding until the length is a multiple of 4, as the decoder needs
  while [ $(( ${#part} % 4 )) -ne 0 ]; do part="$part="; done
  # Decode it from Base64url (basenc --base64url -d) and end the line
  printf '%s' "$part" | basenc --base64url -d; echo
done
```

```text
{"alg": "HS256", "typ": "JWT"}
{"sub": "jlee", "iss": "id.lab.test", "aud": "portal", "scope": "reports:read", "iat": 1793360000, "exp": 1793360900}
```

Expected: two lines of JSON, the header and then every claim, with the spaces `json.dumps` puts after `:` and `,`. No key was needed. If it differs: if `basenc` reports invalid input, the padding loop didn't run, so check `% 4` and `-ne 0`. If the JSON differs from the lines above, your `jwt_demo.py` differs from the worked example.

**Part 3: Break an unpinned verifier with alg:none.**

Purpose: see the attack succeed when the token chooses its own algorithm, and fail when the verifier pins it. Do: write a verifier that trusts the header's `alg`, give it the `alg:none` forgery, and compare it with the pinned verifier. Write one sentence on what you just demonstrated. In the code, `token.split(".")[0]` takes the first part (the header) and `[1]` the second (the payload), and `alg=alg` passes the token's own `alg` in as if it were configuration, which is exactly the mistake.

**Linux**

```bash
# Work in the lab folder (~/m10lab/tokens)
cd ~/m10lab/tokens
# Write unpinned.py: a verifier that lets the token choose its algorithm, next to the pinned one
cat > unpinned.py <<'EOF'
import json
from jwt_demo import CLAIMS, NOW, b64u, b64u_decode, verify_hs256

def verify_unpinned(token, aud, iss, now):
    alg = json.loads(b64u_decode(token.split(".")[0])).get("alg")
    if alg == "none":                                  # BAD: the token chose "no check"
        claims = json.loads(b64u_decode(token.split(".")[1]))
        return True, claims
    return verify_hs256(token, aud, iss, now, alg=alg)

header = {"alg": "none", "typ": "JWT"}
forged = b64u(json.dumps(header).encode()) + "." + b64u(json.dumps(dict(CLAIMS, scope="admin")).encode()) + "."
print("unpinned verifier:", verify_unpinned(forged, "portal", "id.lab.test", NOW))
print("pinned verifier  :", verify_hs256(forged, "portal", "id.lab.test", NOW))
EOF
# Run unpinned.py
python3 unpinned.py
```

```text
unpinned verifier: (True, {'sub': 'jlee', 'iss': 'id.lab.test', 'aud': 'portal', 'scope': 'admin', 'iat': 1793360000, 'exp': 1793360900})
pinned verifier  : (False, "alg mismatch: got 'none', expected 'HS256'")
```

Expected: the unpinned verifier returns `True` with `'scope': 'admin'`; the pinned one returns `False` with `alg mismatch`. If it differs: if both lines say `False`, check that `verify_unpinned` returns `True, claims` for `none` before it ever calls `verify_hs256`. If the pinned line says `True`, your `jwt_demo.py` has lost its `alg` check.

**Part 4: Verify with the wrong public key.**

Purpose: show that only the issuer's key pair produces tokens a service accepts, and why public keys can be handed out freely. Do: make a second, unrelated Ed25519 key pair, then verify an EdDSA token with each public key. Then explain in two or three sentences why distributing the public key to many services is safe, and what would be unsafe to distribute with HS256. This part needs `issuer.key` and `issuer.pub` from running `python3 eddsa_jwt.py` in the worked example.

**Linux**

```bash
# Work in the lab folder (~/m10lab/tokens)
cd ~/m10lab/tokens
# Make an unrelated Ed25519 key
openssl genpkey -algorithm ed25519 -out other.key
# Extract its public key
openssl pkey -in other.key -pubout -out other.pub
# Write wrongkey.py: verifies the EdDSA token with the issuer's public key and with an unrelated one
cat > wrongkey.py <<'EOF'
from eddsa_jwt import CLAIMS, make_eddsa, verify_eddsa     # uses issuer.key from eddsa_jwt.py

tok = make_eddsa(CLAIMS)
print("verify with the issuer's public key :", verify_eddsa(tok, "issuer.pub"))
print("verify with an unrelated public key :", verify_eddsa(tok, "other.pub"))
EOF
# Run wrongkey.py
python3 wrongkey.py
```

```text
verify with the issuer's public key : valid: jlee
verify with an unrelated public key : bad signature
```

Expected: `valid: jlee` with the issuer's public key and `bad signature` with the unrelated one. The signature bytes differ on every run, but these two lines don't. If it differs: a `RuntimeError` saying signing failed means `issuer.key` is missing, so run `python3 eddsa_jwt.py` once and try again. `bad signature` on both lines means `issuer.pub` doesn't match `issuer.key`, which the same rerun fixes. If `openssl` is missing or rejects `-rawin`, you're not on Ubuntu 24.04's OpenSSL 3; compare with the output above instead.

**Part 5: Enforce scope and find the exact expiry second.**

Purpose: practice the two checks the worked examples didn't run: scope, which the endpoint checks after validation, and the `exp` boundary. Do: write an endpoint check that validates the token first and then requires a scope. Try it for a read and a write at `NOW`, and for a read one second before `exp` and exactly at `exp`. OAuth puts several scopes in one string separated by spaces, so `.split()` turns `scope` into a list of words and `not in` asks whether the needed one is missing.

**Linux**

```bash
# Work in the lab folder (~/m10lab/tokens)
cd ~/m10lab/tokens
# Write scope_check.py: validates the token first, then checks the endpoint's scope, around the exp boundary
cat > scope_check.py <<'EOF'
from jwt_demo import CLAIMS, NOW, make_hs256, verify_hs256

def allow(token, needed, now):
    ok, result = verify_hs256(token, "portal", "id.lab.test", now)
    if not ok:                                         # validation first
        return "deny: " + result
    if needed not in result.get("scope", "").split():  # then the endpoint's scope check
        return "deny: scope %r lacks %r" % (result.get("scope"), needed)
    return "allow " + needed + " for " + result["sub"]

tok = make_hs256(CLAIMS)
print("read  at NOW    :", allow(tok, "reports:read", NOW))
print("write at NOW    :", allow(tok, "reports:write", NOW))
print("read  at exp - 1:", allow(tok, "reports:read", CLAIMS["exp"] - 1))
print("read  at exp    :", allow(tok, "reports:read", CLAIMS["exp"]))
EOF
# Run scope_check.py
python3 scope_check.py
```

```text
read  at NOW    : allow reports:read for jlee
write at NOW    : deny: scope 'reports:read' lacks 'reports:write'
read  at exp - 1: allow reports:read for jlee
read  at exp    : deny: expired (exp)
```

Expected: the read at `NOW` is allowed; the write is denied for scope even though the token is valid; the read one second before `exp` is allowed; the read at exactly `exp` is denied as expired. If it differs: if the read at `exp` is allowed, your `verify_hs256` uses `>` where it needs `>=`. If the write is allowed, check the `not in` line.

**Part 6: Revoke one token before it expires.**

Purpose: practice the denylist mitigation for a token you can't call back. Do: mint two otherwise identical tokens with different `jti` values, put one `jti` on a denylist, and check both a minute after issue. The denylist is a Python set, written with braces, because `in` on a set is a fast lookup.

**Linux**

```bash
# Work in the lab folder (~/m10lab/tokens)
cd ~/m10lab/tokens
# Write denylist.py: rejects tokens whose jti is on a revocation list, after every other check passes
cat > denylist.py <<'EOF'
from jwt_demo import CLAIMS, NOW, make_hs256, verify_hs256

REVOKED = {"lab-jti-0002"}                            # jti values revoked before their exp

def verify_with_denylist(token, now):
    ok, result = verify_hs256(token, "portal", "id.lab.test", now)
    if ok and result.get("jti") in REVOKED:           # only after every other check passes
        return False, "revoked jti %r" % result["jti"]
    return ok, result

for jti in ("lab-jti-0001", "lab-jti-0002"):
    ok, result = verify_with_denylist(make_hs256(dict(CLAIMS, jti=jti)), NOW + 60)
    print(jti, ":", "accepted" if ok else result)
EOF
# Run denylist.py
python3 denylist.py
```

```text
lab-jti-0001 : accepted
lab-jti-0002 : revoked jti 'lab-jti-0002'
```

Then write two sentences: what the service now has to store and check on every request, and why that gives up part of what made the JWT stateless.

Expected: `lab-jti-0001` accepted and `lab-jti-0002` rejected as revoked, although both have good signatures and 840 seconds left before `exp`. If it differs: if both are accepted, check the `jti` spelling in `REVOKED`. If a token is rejected for another reason, the message names the check that failed.

## Summary

- A bearer token grants access to whoever holds it, so a service must validate it before trusting it.
- Token validation checks authenticity (signature), expiry (`exp`/`nbf`), audience (`aud`), issuer (`iss`) and scope; all are required.
- A JWT is `header.payload.signature`, each base64url-encoded; the payload is readable, and the signature proves integrity and origin, not secrecy.
- Claims are statements in the payload (`sub`, `iss`, `aud`, `exp`, `scope`); applications read them after validation.
- The "alg:none" and algorithm-confusion attacks exploit a verifier that trusts the token's own algorithm; pinning the algorithm defeats them.
- Asymmetric signing (EdDSA, RS256) lets many services verify with a public key while only the issuer can mint tokens.
- Stateless JWTs are hard to revoke; use short lifetimes with refresh tokens, and a denylist for sensitive systems.

### Key terms

- **Token validation:** The checks a service makes on a token before trusting it: authenticity, expiry, audience, issuer and scope.
- **Audience:** The token claim (`aud`) naming the service a token was issued for, so it can't be replayed elsewhere.
- **Token issuer:** The token claim (`iss`) naming who minted the token, checked against the services an endpoint trusts.
- **JSON Web Token (JWT):** A token of three base64url parts, `header.payload.signature`, carrying signed claims.
- **Claim:** A single statement in a JWT's payload, such as `sub`, `exp` or `scope`.
- **alg:none attack:** A forged JWT declaring it needs no signature, defeating a verifier that trusts the token's own algorithm.
- **Algorithm pinning:** Deciding the acceptable signing algorithm from configuration, never from the token's header, to stop algorithm attacks.

## Check your answers

1. **A stolen or old token works forever.** Without an expiry check, a token captured at any point stays valid indefinitely, so there's no time limit on a leaked or replayed token even though its signature is genuine.
2. **The audience claim protects against a token issued for one service being replayed against another.** Each service checks that `aud` names it, so a token minted for the portal is rejected by the API, limiting where a leaked token can be used.
3. **Because a token must be validated, not merely present.** It could be forged, expired, issued for another service, from an untrusted issuer, or lack the needed scope. Only after all those checks pass is the request safe to allow.
4. **Because the signature, not secrecy, is what protects the token.** Anyone can read the claims, but they can't change them or forge new ones without the signing key, so the server detects any tampering. The signature guarantees integrity and origin, not confidentiality, so no secret data belongs in the payload.
5. **In the "alg:none" attack the forged token's header says `alg:none` and carries an empty signature, hoping the verifier skips the check.** The rule that defeats it is algorithm pinning: the verifier decides the expected algorithm from its own configuration and rejects any token whose algorithm differs, never trusting the header.
6. **Because a JWT carries its own validity and isn't stored server-side, so there's no record to delete to revoke it; it stays valid until `exp`.** Two mitigations: short lifetimes with refresh tokens (so a token expires soon and refreshes can be stopped), and a server-side denylist of revoked token IDs for sensitive systems.

**Try it answers.**

- Part 1: the run printed `token from another issuer: (False, "untrusted iss 'evil.example'")`. A good signature is not enough: this token was signed with the real key, and only the issuer check rejected it. Every check is separate.
- Part 2: the run printed `{"alg": "HS256", "typ": "JWT"}` and the full claims, from `"sub": "jlee"` to `"exp": 1793360900`. Anyone holding the token can read every claim: base64url is an encoding, not encryption.
- Part 3: the run printed `unpinned verifier: (True, {'sub': 'jlee', 'iss': 'id.lab.test', 'aud': 'portal', 'scope': 'admin', 'iat': 1793360000, 'exp': 1793360900})` and `pinned verifier  : (False, "alg mismatch: got 'none', expected 'HS256'")`. Letting the token choose its algorithm let it switch verification off, and the forged `admin` scope was accepted; the pinned verifier refuses it before looking at the signature.
- Part 4: the run printed `valid: jlee` with the issuer's public key and `bad signature` with an unrelated one. The public key can only verify, not sign, so distributing it to many services lets them all validate tokens while none can forge them; with HS256 the verifying secret is also the signing secret, so distributing it would let every holder mint tokens.
- Part 5: the read at `NOW` is allowed, the write is denied because the scope `reports:read` doesn't include `reports:write`, the read at `exp - 1` is allowed, and the read at exactly `exp` is denied as `expired (exp)`. Scope is a separate decision the endpoint makes after the token is valid, and `exp` is the first second the token is dead, not the last second it lives.
- Part 6: `lab-jti-0001` is accepted and `lab-jti-0002` is rejected as revoked. The service must now keep the denylist, share it with every server that validates tokens, and look up each token's `jti` on every request until that token's `exp` passes. That shared store is exactly the state a JWT was meant to avoid, which is why short lifetimes do most of the work and the denylist is kept for sensitive cases.

## Sources and further reading

Sources and facts checked as of October 30, 2026, except where a line gives a later date. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- IETF, [RFC 7519: JSON Web Token (JWT)](https://www.rfc-editor.org/rfc/rfc7519.html): structure, registered claims (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`), NumericDate, the small clock-skew leeway on `exp` and `nbf`, and `aud` as a string or a list.
- IETF, [RFC 7515: JSON Web Signature (JWS)](https://www.rfc-editor.org/rfc/rfc7515.html) and [RFC 8725: JWT Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725.html): signing, and the "alg:none" and algorithm-confusion attacks with their mitigations, plus issuer and audience checks, untrusted `kid`, `jku` and `x5u` headers, and explicit typing. An update, [draft-ietf-oauth-rfc8725bis](https://datatracker.ietf.org/doc/draft-ietf-oauth-rfc8725bis/), is in the RFC Editor queue as of November 2026; check whether it has replaced RFC 8725.
- OWASP, [JSON Web Token Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html): unsecured (`alg:none`) tokens, key type confusion, key material named in the header, issuer and audience confusion, token type confusion, revocation and denylists, and why signed JWTs are not confidential.
- Auth0, [Critical vulnerabilities in JSON Web Token libraries](https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/): the real "alg:none" and confusion bugs.
- Python documentation, [hmac](https://docs.python.org/3/library/hmac.html), and OpenSSL documentation, [openssl-pkeyutl](https://docs.openssl.org/3.0/man1/openssl-pkeyutl/): `-rawin` is required for EdDSA signing and verification.
- IETF, [RFC 7516: JSON Web Encryption (JWE)](https://www.rfc-editor.org/rfc/rfc7516.html): the encrypted form of a JWT, five dot-separated parts, claims hidden.
- IETF, [RFC 7518: JSON Web Algorithms (JWA)](https://www.rfc-editor.org/rfc/rfc7518.html): the `alg` names `HS256`, `RS256`, `ES256` and `none`, and the minimum `HS256` key size (section 3.2).
- IETF, [RFC 9864: Fully-Specified Algorithms for JOSE and COSE](https://www.rfc-editor.org/rfc/rfc9864.html) (October 2025): deprecates the `EdDSA` algorithm name in favor of `Ed25519`.
- IETF, [RFC 9700: Best Current Practice for OAuth 2.0 Security](https://www.rfc-editor.org/rfc/rfc9700.html) (January 2025): refresh token rotation and reuse detection (section 4.14), sender-constrained tokens (section 2.2).
- IETF, [RFC 7662: OAuth 2.0 Token Introspection](https://www.rfc-editor.org/rfc/rfc7662.html): how a service asks the issuer whether an opaque token is `active`.
- IETF, [RFC 9449: OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://www.rfc-editor.org/rfc/rfc9449.html): binding tokens to a key the client holds, so a stolen token alone is not enough.

---

Previous: [Single sign-on and federation](10-05_sso.md) (Lesson 10.5)

[Module 10 overview](00_Module_overview.md)

Next: [Privileged and conditional access](10-07_privileged-access.md) (Lesson 10.7)

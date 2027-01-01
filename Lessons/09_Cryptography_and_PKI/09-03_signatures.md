# Lesson 9.3: Signatures, key exchange and randomness

Module 9: Cryptography and PKI · about 110 minutes · status: reviewed · facts checked 2026-11-14

## Why this matters

Northstar Research ships `logtriage` to partner labs. A partner downloads the release archive and checks its digest against `SHA256SUMS`. That catches accidental corruption, but it doesn't establish who supplied the reference digest. Someone who controls the download page could replace both the archive and its checksum file. The replacement would pass that check.

The missing defense is a digital signature. Northstar signs the checksum file with its private key. The partner checks that signature with Northstar's public key, which the partner got earlier through a channel it trusts. Only someone holding the private key can make a signature that passes, so a swapped file gets caught. That holds as long as Northstar keeps the private key secret and the partner's copy of the public key is the real one. TLS and SSH are built from the same pieces.

This lesson builds on the hashing lesson with three tools. Signatures show which key approved a release. Key exchange lets two sides agree on a secret even when someone can read everything they send. Secure random numbers and slow password hashing protect reset codes and stored passwords. You'll try each one with throwaway lab files and values. For each test, ask three questions: what does this result prove, where does the trust come from, and which defense closes the gap?

## Before you start

- [Encoding, hashing and encryption](09-01_hashing.md) (Lesson 9.1): a matching digest checks bytes against a reference; it doesn't identify who supplied that reference.
- [Symmetric and asymmetric encryption](09-02_encryption.md) (Lesson 9.2): public and private keys form a related pair with different roles.
- [Remote access: SSH and RDP](../05_Core_network_services/05-04_ssh-and-rdp.md) (Lesson 5.4): keep the private key, and share the public key through an appropriate trust process.
- [Wireless security](../06_Network_defenses/06-04_wireless-security.md) (Lesson 6.4): offline guessing works on captured material without sending each guess to a live service.
- A Linux terminal: your everyday WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. It needs OpenSSL 3 (`openssl version`) and Python 3 with `hashlib.scrypt`; Ubuntu 24.04 has both. Run the blocks in order in one terminal, in `~/m09lab/signatures`, which the first block creates. Random values, keys and timings differ on every run. The outputs shown here were captured in WSL2 Ubuntu 24.04 (OpenSSL 3.0.13, Python 3.12.3) in November 2026; the block in "Diffie-Hellman step by step" was run the same way on December 10, 2026.

All keys below are lab keys; all passwords, tokens, accounts and release files are artificial lab values. No real service or credential database is used.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

**If you have not read one of these, this is enough to start:**

- [Encoding, hashing and encryption](09-01_hashing.md) (Lesson 9.1): A hash function such as SHA-256 turns any data into a short, fixed-size digest. The same data always gives the same digest, and any change gives a different one. HMAC adds a shared secret key to the calculation.
- [Symmetric and asymmetric encryption](09-02_encryption.md) (Lesson 9.2): A key pair is two mathematically linked keys. The owner keeps the private key secret and can give the public key to anyone. Working out the private key from the public one isn't practical.

## What you'll be able to do

- Sign a lab release manifest, verify it, and explain two rejected replacements.
- Work Diffie-Hellman with small numbers, derive matching X25519 shared secrets, and explain public key validation, Logjam and the authentication still needed.
- Explain why clock-seeded random codes are predictable and select a secure generator.
- Demonstrate the effect of salts and choose an appropriate password-hashing configuration.
- Interpret a measured hash-cost comparison without treating it as a password-cracking forecast.

## Signatures and key exchange

### The problem

A partner has two questions. Who wrote the reference digest? And is the downloaded archive the one Northstar approved? A checksum alone answers neither. Here `SHA256SUMS` is the release manifest: a small file that lists each release file with its digest. Northstar signs the manifest. The partner first verifies that signature, which answers the first question. Then the partner checks the archive against the verified manifest, which answers the second.

A **digital signature** is a cryptographic value that binds a message to a private key and can be checked with the corresponding public key. To **sign** is to create a digital signature using a private key. To **verify** is to check a signature against the message and the corresponding public key. Ed25519 is the signature algorithm in this lab. It's defined in RFC 8032, and NIST approved it for US government use in FIPS 186-5 (February 2023). Its public keys are 32 bytes and its signatures are 64 bytes. Like RSA, Ed25519 would be broken by a large enough quantum computer, so in August 2024 NIST published replacement signature standards, FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA); the OpenSSL 3.0.13 in this lab doesn't implement them. Signing isn't encryption, and Ed25519 doesn't encrypt the message. Anyone may read the signed manifest.

The partner must get Northstar's public key through a trusted process before accepting a release. Fetching a replacement key from the same compromised page would hand the intruder the identity check too. A successful verification proves only that these bytes were signed with this key. It says nothing about a person's name or whether the software is safe: an authorized signer can still sign a buggy program.

Signatures support integrity, origin authentication (showing which key holder produced the bytes), and evidence for non-repudiation (making it hard for the signer to deny signing later). That last one is conditional: stolen keys, shared signing access and poor records all undermine attribution. An HMAC, from the hashing lesson, uses a shared secret, so either holder can generate it. A public-key verifier doesn't need the secret that creates signatures. That matters when many partners must verify Northstar's releases without gaining the power to sign them.

### Worked example: signing the release

The first block makes the lab folder, then builds a tiny genuine archive containing only a text notice, not the actual course tool. Every `.key` and `.pub` file in this lesson is a disposable lab key. The unencrypted private-key files are a teaching convenience, not a production storage design.

Here's what the new commands do. `tar -czf NAME -C DIR FILE` packs FILE from folder DIR into a compressed archive called NAME. `sha256sum -c SHA256SUMS` rechecks every file listed in the manifest. `openssl genpkey -algorithm ed25519 -out FILE` makes a new private key, and `openssl pkey -in KEY -pubout -out FILE` writes out its matching public key. `openssl pkeyutl` runs one public-key operation. With `-sign`, it uses the private key named by `-inkey` to sign the `-in` file and writes the signature to `-out`. With `-verify -pubin -inkey`, it checks the `-in` file against the signature in `-sigfile` using a public key. `-rawin` tells OpenSSL to sign the file's bytes as they are, because Ed25519 hashes the message itself; OpenSSL 3.0 requires `-rawin` for Ed25519. `wc -c` counts bytes.

**Linux**

```bash
# Make the lesson folder and move into it
mkdir -p ~/m09lab/signatures && cd ~/m09lab/signatures
# Make a folder for the release's contents
mkdir -p release-input
# Write the one file the release will contain
printf 'Northstar lab release 1.0\n' > release-input/README.txt
# Pack it into a gzip tarball (-c create, -z gzip, -f file name; -C: take README.txt from release-input)
tar -czf logtriage-1.0.tar.gz -C release-input README.txt
# Save the release's digest to SHA256SUMS
sha256sum logtriage-1.0.tar.gz > SHA256SUMS
# Generate a lab Ed25519 signing key (private)
openssl genpkey -algorithm ed25519 -out release-lab.key
# Extract its public key (-pubout) for anyone who checks releases
openssl pkey -in release-lab.key -pubout -out release-lab.pub
# Sign SHA256SUMS with the private key (-rawin: Ed25519 signs the file's bytes directly)
openssl pkeyutl -sign -inkey release-lab.key -rawin -in SHA256SUMS -out SHA256SUMS.sig
# Verify the signature on SHA256SUMS with the public key (-sigfile names the signature)
openssl pkeyutl -verify -pubin -inkey release-lab.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
# Print the verify command's exit status (0 = valid)
printf 'verify exit=%s\n' "$?"
# Count the signature's bytes (Ed25519 signatures are 64 bytes)
wc -c < SHA256SUMS.sig
# Check the tarball against the signed digest list
sha256sum -c SHA256SUMS
```

```text
Signature Verified Successfully
verify exit=0
64
logtriage-1.0.tar.gz: OK
```

Read the output from the top: OpenSSL's verdict, the verify exit status (0 means success), the signature's size in bytes (64, as Ed25519 specifies), and `sha256sum` confirming the archive matches the manifest.

The picture shows who holds which key and what each side checks. The next block tries the first two attacks in the picture's lower half.

![Signing and verifying the release manifest. Northstar signs SHA256SUMS with its private key, which never leaves Northstar, and publishes SHA256SUMS and the 64-byte Ed25519 signature next to the archive. The partner got Northstar's public key earlier through a channel it trusts, and verifies the signature with it. Unchanged manifest: Signature Verified Successfully. Changed manifest, or a signature made with an attacker's key: Signature Verification Failure. Only after the signature passes does the partner check the archive with sha256sum -c.](assets/09-03-sign-verify.svg)

Now simulate an unauthorized replacement, entirely within these lab files. Keep the trusted public lab key unchanged. Replace the archive and regenerate its checksum, leaving the original signature in place. Then sign the new manifest with a different key, as an intruder would.

**Linux**

```bash
# Attacker: change the release's contents
printf 'Changed lab release\n' > release-input/README.txt
# Repack the changed tarball
tar -czf logtriage-1.0.tar.gz -C release-input README.txt
# Regenerate SHA256SUMS to match the changed tarball
sha256sum logtriage-1.0.tar.gz > SHA256SUMS
# The hash check passes, because the digest was regenerated too
sha256sum -c SHA256SUMS
# Verify the old signature against the new SHA256SUMS
openssl pkeyutl -verify -pubin -inkey release-lab.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
# Print its exit status (not 0: the signature no longer matches)
printf 'verify exit=%s\n' "$?"
# Attacker: make their own Ed25519 key
openssl genpkey -algorithm ed25519 -out replacement-lab.key
# Sign the new SHA256SUMS with the attacker's key
openssl pkeyutl -sign -inkey replacement-lab.key -rawin -in SHA256SUMS -out replacement.sig
# Verify that signature with the REAL release public key
openssl pkeyutl -verify -pubin -inkey release-lab.pub -rawin -in SHA256SUMS -sigfile replacement.sig
# Print its exit status (fails: wrong key)
printf 'replacement-key verify exit=%s\n' "$?"
```

```text
logtriage-1.0.tar.gz: OK
Signature Verification Failure
verify exit=1
Signature Verification Failure
replacement-key verify exit=1
```

The checksum passes because it describes the changed archive. The original signature fails because the manifest bytes changed. The replacement signature fails too, because it was made with a different private key. In a real release workflow, stop when signature verification fails. Don't import a convenient replacement public key to make the warning go away. Investigate through an independently trusted channel.

### Agreeing a secret

**Key exchange** is a process that establishes shared keying material between parties. **Diffie-Hellman** is a family of key-agreement methods in which each party combines its private value with the other party's public value to derive a shared secret. X25519 is the elliptic-curve method used here. It's distinct from Ed25519: one establishes shared material, the other signs messages.

### Worked example: deriving a shared secret

Northstar and the partner each generate a separate X25519 lab key pair. Only the public keys would cross the channel. Both sides are simulated locally, so you can compare the results without sending anything over a network. This block uses the same folder as the signing blocks. `openssl pkeyutl -derive` combines your private key (`-inkey`) with the other side's public key (`-peerkey`) and writes the shared secret to `-out`. `xxd -p -c 32` prints a file as plain hex, 32 bytes per line. `cmp` compares two files byte by byte: it prints nothing and exits 0 when they're identical, and exits 1 when they differ. `cmp -s`, used in the Try it, does the same without printing anything.

**Linux**

```bash
# Northstar's side: generate an X25519 key-exchange private key
openssl genpkey -algorithm X25519 -out northstar-dh-lab.key
# Extract Northstar's public key
openssl pkey -in northstar-dh-lab.key -pubout -out northstar-dh-lab.pub
# Partner's side: generate its X25519 private key
openssl genpkey -algorithm X25519 -out partner-dh-lab.key
# Extract the partner's public key
openssl pkey -in partner-dh-lab.key -pubout -out partner-dh-lab.pub
# Northstar derives the shared secret from its private key and the partner's public key (-peerkey)
openssl pkeyutl -derive -inkey northstar-dh-lab.key -peerkey partner-dh-lab.pub -out northstar-lab.secret
# The partner derives it from its private key and Northstar's public key
openssl pkeyutl -derive -inkey partner-dh-lab.key -peerkey northstar-dh-lab.pub -out partner-lab.secret
# Print Northstar's secret as plain hex (-p), 32 bytes per line (-c 32)
xxd -p -c 32 northstar-lab.secret
# Print the partner's secret the same way
xxd -p -c 32 partner-lab.secret
# Compare the two secrets byte by byte (prints nothing when equal)
cmp northstar-lab.secret partner-lab.secret
# Print cmp's exit status (0 = identical)
printf 'comparison exit=%s\n' "$?"
```

The output contains only a disposable lab secret, and yours will be different:

```text
edbd7147e1acd84b2fe34eeb5b63593791a1161c989b2fea13eb1b385b69757e
edbd7147e1acd84b2fe34eeb5b63593791a1161c989b2fea13eb1b385b69757e
comparison exit=0
```

Each line is 64 hexadecimal characters, which is 32 bytes. The two lines being equal is the agreement. Under the algorithm's security assumptions, a passive observer with only the public values can't feasibly derive this secret. But bare X25519 doesn't authenticate either endpoint. An active intermediary could substitute its own public values. Real protocols authenticate the exchange and run the result through a key-derivation function with protocol context to produce traffic keys. A key-derivation function turns a shared secret into keys of the right length for each purpose; HKDF (RFC 5869), built on HMAC, is a common one. Don't copy this raw secret straight into an improvised encryption design. RFC 7748 also lets an implementation check for an all-zero result and abort, because a malicious public value can force that output.

TLS 1.3 uses this kind of exchange with fresh, temporary key pairs for each connection; RFC 8446 calls these (EC)DHE modes. If both sides erase the temporary private keys afterward, someone who later steals a server's long-term key still can't decrypt traffic they recorded earlier. That property is called forward secrecy. A TLS 1.3 connection that uses only a pre-shared key, with no fresh exchange, doesn't get forward secrecy for its application data. [TLS](09-05_tls.md) (Lesson 9.5) develops this distinction.

### Diffie-Hellman step by step, and how it fails

X25519 did its arithmetic out of sight. The original Diffie-Hellman works in ordinary modular arithmetic, and RFC 2631 writes it down in four lines. Both sides agree on public numbers: a large prime p, and a generator g. Each side picks a private value, xa and xb, and publishes ya = g^xa mod p and yb = g^xb mod p. Then each raises the other's public value to its own private one:

- Northstar computes yb^xa mod p.
- The partner computes ya^xb mod p.

Both results equal g^(xa × xb) mod p, so they match, yet that number never crossed the network. An eavesdropper sees p, g, ya and yb. To get the secret they need xa or xb, which means finding which power of g gives ya, a task called the **discrete logarithm problem**. With a large enough, well-chosen group, nobody knows how to do that in practical time.

ECDH, the elliptic-curve version that X25519 belongs to, is the same idea with different arithmetic. The public values are points on a curve, "multiplying" a point by a private number means adding it to itself that many times, and the hard problem is working out the number from the resulting point. Curves need far smaller numbers for the same strength: RFC 7748 puts X25519 at about the 128-bit security level with 32-byte values, while RSA needs a 3072-bit key for that level, as you saw in [Symmetric and asymmetric encryption](09-02_encryption.md) (Lesson 9.2).

`dh_toy.py` runs both with numbers small enough to check by hand. The finite-field part uses p = 23 and g = 4, chosen the way RFC 2631 describes, so that g generates a group of q = 11 values (g^q mod p = 1). The script prints the public values, both sides' secrets and an eavesdropper's brute-force search, then checks three public values the way RFC 2631's public key validation does. The elliptic-curve part uses the tiny curve y² = x³ + 2x + 2 with arithmetic mod 17, base point (5, 1) and the same private numbers. It works in this lesson's folder:

**Linux**

```bash
# Work in the lesson's folder
mkdir -p ~/m09lab/signatures && cd ~/m09lab/signatures
# Write dh_toy.py: finite-field Diffie-Hellman with RFC 2631's formulas, then ECDH on a tiny curve
cat > dh_toy.py <<'PY'
p, q, g = 23, 11, 4                # public group: p = 2q + 1, and g has order q (g^q mod p = 1)
assert pow(g, q, p) == 1
xa, xb = 6, 9                      # private values, kept by each side
ya, yb = pow(g, xa, p), pow(g, xb, p)
print("public values: ya =", ya, " yb =", yb)
print("Northstar computes yb^xa mod p =", pow(yb, xa, p))
print("partner   computes ya^xb mod p =", pow(ya, xb, p))
print("eavesdropper's search for xa:", [x for x in range(1, q) if pow(g, x, p) == ya])

def valid(y):                      # RFC 2631 section 2.1.5: 2 <= y <= p-1 and y^q mod p = 1
    return 2 <= y <= p - 1 and pow(y, q, p) == 1
for y in (ya, 1, p - 1):
    print("check y =", y, "->", "valid" if valid(y) else "invalid",
          " (secret it would give: " + str(pow(y, xa, p)) + ")")

P, a, b = 17, 2, 2                 # the curve y^2 = x^3 + 2x + 2 over the integers mod 17
G = (5, 1)                         # public base point
def add(A, B):
    if A is None: return B
    if B is None: return A
    if A[0] == B[0] and (A[1] + B[1]) % P == 0: return None   # the point at infinity
    if A == B: s = (3 * A[0] ** 2 + a) * pow(2 * A[1], -1, P) % P
    else:      s = (B[1] - A[1]) * pow(B[0] - A[0], -1, P) % P
    x = (s * s - A[0] - B[0]) % P
    return (x, (s * (A[0] - x) - A[1]) % P)
def mul(k, X):                     # k * X by repeated addition
    R = None
    for _ in range(k): R = add(R, X)
    return R
da, db = 6, 9
QA, QB = mul(da, G), mul(db, G)
print("ECDH public points: Northstar", QA, " partner", QB)
print("shared point:", mul(da, QB), "=", mul(db, QA))
PY
# Run it
python3 dh_toy.py
```

```text
public values: ya = 2  yb = 13
Northstar computes yb^xa mod p = 6
partner   computes ya^xb mod p = 6
eavesdropper's search for xa: [6]
check y = 2 -> valid  (secret it would give: 18)
check y = 1 -> invalid  (secret it would give: 1)
check y = 22 -> invalid  (secret it would give: 1)
ECDH public points: Northstar (16, 13)  partner (7, 6)
shared point: (10, 11) = (10, 11)
```

Both sides reached 6, and both curve computations reached the point (10, 11). The eavesdropper's search also succeeded at once, because with only 11 possible values the discrete logarithm is no problem at all. Real groups make that search hopeless: X25519's base point generates a group of about 2^252 elements (RFC 7748).

The output also shows the two ways Diffie-Hellman goes wrong in practice:

- **Bad public values.** A public value of 1 always gives the secret 1, and p - 1 (here 22) gives 1 or 22 whatever the private value (1 for Northstar's 6), so an attacker who sends one knows the "shared" secret in advance, or nearly. RFC 2631's **public key validation** rejects both: a valid y must lie between 2 and p - 1, and y^q mod p must equal 1, which keeps it inside the intended group. Its stated purpose is to stop a small subgroup attack. RFC 7748's all-zero check, met in the worked example above, plays the same role for X25519.
- **Weak or downgraded groups.** In 2015 the Logjam researchers showed that an attacker in the middle could push TLS servers that still supported 512-bit "export-grade" Diffie-Hellman down to it, then break the exchange. They also found that millions of servers shared the same few primes, and that the most expensive step of breaking Diffie-Hellman depends only on the prime: one big computation against a common 1024-bit prime would open many connections at once. Their advice was to disable export suites and use 2048-bit groups, or elliptic curves.

And the oldest failure needs no math at all. Bare Diffie-Hellman doesn't say who is on the other end, so an active intermediary can run one exchange with each side and relay between them. That's why TLS signs the handshake with the server's certificate key, and why [TLS](09-05_tls.md) (Lesson 9.5) spends a whole concept on checking that certificate.

### Check your understanding

1. Why can the changed archive pass its checksum check while failing signature verification? Why doesn't signing with the replacement lab key fix that failure?
2. Both X25519 results match. What does this demonstrate, and what security property does bare X25519 still lack?

## Randomness and passwords

### The problem

No algorithm can rescue a secret that someone can predict. A random-number generator in software is usually a formula: you give it a starting value, called the seed, and it produces a long sequence that looks random. The same seed always gives the same sequence. Consider a lab reset code generated by seeding a random-number generator with the current clock second. The code may look random, but anyone who knows that second can repeat the calculation. Adding digits doesn't repair a predictable seed.

A **CSPRNG** is a cryptographically secure pseudorandom number generator designed to make its output computationally unpredictable when properly seeded and used. Being deterministic isn't the problem in itself. Security depends on the generator's design, its initialization, and how well its internal state is protected. NIST SP 800-90A specifies the deterministic generators (DRBGs, deterministic random bit generators) that NIST approves for cryptography.

Python's ordinary `random.Random` is fine for simulations and repeatable exercises, not for secrets; its documentation warns that it "should not be used for security purposes". Use `secrets` for security-sensitive random values; it draws on the operating system's secure randomness. Don't write your own generator.

### Worked example: predictable versus secure randomness

This local simulation represents a reset for the lab account `jlee`. A fixed simulated clock second makes the weakness reproducible. It doesn't touch an account, send an email or contact a service. The observer gets the same second as the toy generator, which is the simplest prediction case: no searching a time window.

`python3 - <<'PY'` hands the lines up to the closing `PY` to Python as a script, so nothing is saved to disk. `random.Random(seed)` makes a generator started from `seed`, and `.randrange(1_000_000)` returns a whole number from 0 to 999,999 (the underscores only make the number easier to read). `secrets.randbelow(1_000_000)` returns a number in the same range from the secure generator. `secrets.token_urlsafe(32)` turns 32 random bytes into URL-safe text, about 43 characters. In `f'{issued:06d}'`, the `06d` pads the number with leading zeros to six digits.

**Linux**

```bash
# Run the Python program below from stdin: a code seeded from the clock is predictable, a secrets (CSPRNG) code is not
python3 - <<'PY'
import random
import secrets

lab_clock_second = 1793358000
issued = random.Random(lab_clock_second).randrange(1_000_000)
predicted = random.Random(lab_clock_second).randrange(1_000_000)
print(f'jlee lab code: {issued:06d}')
print(f'same-second prediction: {predicted:06d}')
print('prediction matches:', issued == predicted)
print(f'CSPRNG lab code: {secrets.randbelow(1_000_000):06d}')
print('CSPRNG lab token:', secrets.token_urlsafe(32))
PY
```

```text
jlee lab code: 394533
same-second prediction: 394533
prediction matches: True
CSPRNG lab code: 952506
CSPRNG lab token: euKhTSoW5mvLMY0ut_HIE5kxnAwd-kWJ-8p1yP4NtR0
```

The first two values match: that's the predictability. The last two lines are disposable lab values that change on every run. Their random look doesn't prove anything; the choice of generator and its documented design are what justify trusting them. A six-digit secure code still has only one million possible values, so the workflow around it needs short validity, single use, binding to one account, and limits on verification attempts. A longer random token has a larger search space but still needs careful delivery and handling.

### Storing passwords for verification

A **salt** is a random value, different for every password, stored next to its hash. Because each record has its own salt, an attacker can't build one table of precomputed hashes and use it on every record. **Password hashing (slow hash)** is a one-way function made slow on purpose, used to store and check passwords. A **work factor** is the setting that decides how slow it is. Salts aren't secret; they're stored beside the hash, and they're not a substitute for password strength.

At enrollment, the application generates a salt and stores the algorithm, settings, salt and derived verifier. At login, it runs the submitted password through the stored settings and salt, then compares the result through the library's verification API. It must not generate a new salt for each login attempt, and it must not store the plaintext password for later comparison.

### Worked example: why equal passwords should have different records

Two artificial users choose the same disposable lab password. Plain SHA-256 gives identical digests. Two separately salted scrypt operations give different records. The last check reuses the first salt and shows a successful verification of the same input. This is a primitive-level teaching example; for real applications, use a maintained password-storage library. In the script, `secrets.token_bytes(16)` makes a 16-byte random salt. `settings = dict(...)` stores the scrypt settings once, and `**settings` passes them into each call. `dklen=32` asks for a 32-byte result, `.hex()` prints bytes as hex, and `hmac.compare_digest` is the constant-time comparison from the hashing lesson. Each scrypt call needs about 128 MiB of memory, so the block takes a moment.

**Linux**

```bash
# Run the Python program below: unsalted SHA-256 records of one password match, salted scrypt records differ and still verify
python3 - <<'PY'
import hashlib
import hmac
import secrets

lab_password = b'Northstar-lab-only-2026!'
first = hashlib.sha256(lab_password).hexdigest()
second = hashlib.sha256(lab_password).hexdigest()
print('unsalted user A:', first)
print('unsalted user B:', second)
salt_a, salt_b = secrets.token_bytes(16), secrets.token_bytes(16)
settings = dict(n=2**17, r=8, p=1, maxmem=256*1024*1024, dklen=32)
record_a = hashlib.scrypt(lab_password, salt=salt_a, **settings)
record_b = hashlib.scrypt(lab_password, salt=salt_b, **settings)
print('salts differ:', salt_a != salt_b)
print('scrypt user A:', record_a.hex())
print('scrypt user B:', record_b.hex())
print('salted records differ:', record_a != record_b)
recomputed = hashlib.scrypt(lab_password, salt=salt_a, **settings)
print('same-salt verification:', hmac.compare_digest(record_a, recomputed))
PY
```

```text
unsalted user A: c58a663a6d06a8d2df9fa4889c1c479a1b7be39c471e3b591d575dff6d8c6997
unsalted user B: c58a663a6d06a8d2df9fa4889c1c479a1b7be39c471e3b591d575dff6d8c6997
salts differ: True
scrypt user A: e7af6a6a047350382551278a2509d06008c404717bced420431ac4183fd1f923
scrypt user B: 791a00d5c25fe65b22d8a1c97c22acc5759b3f0f219817f460df82ff9689b746
salted records differ: True
same-salt verification: True
```

The two unsalted lines are the same on every run. The two scrypt lines change every run, because the salts do. The lab uses scrypt at `N=2^17, r=8, p=1`. `N` is the main cost setting and must be a power of two, `r` sets the block size, and `p` sets how many independent runs are combined. Memory use is about 128 x `N` x `r` bytes, which here is 128 MiB (a MiB is 1,048,576 bytes). Python's `hashlib.scrypt` runs on OpenSSL, whose default memory limit is 32 MiB, so without a higher `maxmem` this call fails with an error. The lab sets `maxmem` to 256 MiB. That raises the implementation's memory ceiling; it doesn't change the work factor. Allow about 128 MiB plus overhead per active call.

For application choices, OWASP recommends these minimum configurations. First choice is Argon2id, the password hash described in RFC 9106, with `m=19456 KiB, t=2, p=1`: 19 MiB of memory, 2 passes and 1 degree of parallelism. OWASP lists other Argon2id settings that trade memory for passes at the same strength, such as `m=47104` (46 MiB) with `t=1`.

These are floors, not targets. RFC 9106 section 4 recommends 2 GiB with `t=1, p=4` as its first choice, or 64 MiB with `t=3, p=4` where memory is tight. Use the highest cost your login servers can sustain. Python's `hashlib` has no Argon2id; Python applications use a third-party package such as `argon2-cffi`.

Use scrypt with `N=2^17, r=8, p=1` when Argon2id isn't available. bcrypt, an older password hash, is for legacy systems: use cost 10 or higher. It reads at most 72 bytes of input. Older libraries silently ignore the rest and newer ones, such as Python's `bcrypt` 5.0, reject longer input, so enforce a 72-byte maximum and count bytes, not characters. Non-ASCII characters take 2 to 4 bytes in UTF-8, so that cap can fall below the 64 characters NIST says verifiers should accept, which is one more reason to prefer Argon2id. Don't pre-hash with a fast hash to get around the limit; OWASP warns against it.

When you must use FIPS 140 validated cryptography (FIPS is the US government's Federal Information Processing Standards), use PBKDF2-HMAC-SHA256, which repeats HMAC many times, with at least 600,000 iterations. FIPS compliance also needs an appropriate validated implementation.

A pepper, a secret value stored separately from the password database, can add defense in depth, but on its own it doesn't replace salts or slow hashing. NIST SP 800-63B-4 recommends this extra keyed step, and says the key should be kept and used inside protected hardware such as an HSM, TPM or trusted execution environment.

Argon2id makes memory part of the cost of evaluating each candidate. Its memory, pass-count and parallelism parameters do different jobs. Measure the chosen configuration on the real authentication system under expected load, because too much per-request cost can exhaust resources. Upgrade stored parameters as the service's policy evolves. The usual method is to rehash with the new settings at the user's next successful login, when the submitted password is available; accounts that never log in keep the old hash until you expire or reset them.

The rules for choosing passwords matter too. NIST SP 800-63B-4 (final, July 2025) requires at least 15 characters when a password is the only factor and at least 8 when it's part of MFA. Verifiers should accept passwords of at least 64 characters. They must check every new or changed password against a blocklist, impose no other composition rules such as forced character mixes, and never force periodic changes. They must force a change when there's evidence of compromise.

Operating-system login hashing is a separate question. Don't infer Ubuntu's active password-hashing scheme from `/etc/login.defs` alone: its manual says its `ENCRYPT_METHOD` setting only affects group passwords, and that PAM (Pluggable Authentication Modules, the system's login framework) generates user passwords. On Ubuntu 24.04 the `pam_unix` line in `/etc/pam.d/common-password` names the scheme, normally `yescrypt`, whose stored hashes start with `$y$`. You can read that line as an ordinary user. This lesson doesn't change either file.

**Linux**

```bash
# Show the lines (with numbers, -n) that configure pam_unix, which stores Linux password hashes
grep -n pam_unix /etc/pam.d/common-password
```

```text
6:# used to change user passwords.  The default is pam_unix.
8:# Explanation of pam_unix options:
15:#`OBSCURE_CHECKS_ENAB' option in login.defs.  See the pam_unix manpage
25:password	[success=1 default=ignore]	pam_unix.so obscure yescrypt
```

### Check your understanding

3. Why does the clock-seeded lab code repeat, and why does switching to a CSPRNG not remove the need to limit attempts against a six-digit code?
4. What must be stored alongside a password verifier, and why is a different salt needed for each password record?

## Password cracking: why fast hashes fall to offline attacks

### The problem

An **offline attack** is an attempt to recover a secret by testing guesses against stolen data, such as password hashes, without asking the live service. It's the offline guessing from [Wireless security](../06_Network_defenses/06-04_wireless-security.md) (Lesson 6.4), applied to a copied password database instead of a recorded handshake. A **guessing rate** is how many guesses an attacker can check per second on given hardware. A **dictionary attack** is guessing from a collection of likely passwords rather than all possible character combinations. These terms describe a threat to defend against, not a task to perform against anyone's account.

With online guessing, the service sees the requests and can delay, reject or investigate them. With a copied verifier database, the service never sees the candidate checks. A login lockout can't throttle a calculation running on another machine. That's why password-storage design matters before a breach. Slow hashing raises the cost of each check; memory-hard hashing adds a memory requirement on top. Strong, unique passwords raise the number of plausible candidates an attacker has to consider.

Don't turn this into "a slow hash can't be cracked." A guessed password can still match on the first attempt. Salts stop precomputed results from being shared across records; they don't stop individual guesses when the salt is known, and it usually is. Length helps most when it adds unpredictability. A long familiar phrase or a repeated pattern may still sit near the top of a likely-password list. The right response combines password choice, storage cost and account protections.

### Worked example: measuring a fast hash and a slow hash

This measurement uses one fixed, self-created lab input. There's no candidate list, recovered password or cracking loop. Repeated SHA-256 operations make the fast hash take long enough to time; scrypt is timed once. Neither measurement includes a search or a comparison against a target record. The reciprocal of the scrypt time is a serial rate estimate, not measured sustained cracking throughput. In the script, `timeit.timeit(function, number=count)` runs a function `count` times and returns the total seconds, and `lambda: ...` wraps the hash call as a small unnamed function. `time.perf_counter()` reads a high-resolution timer, so subtracting two readings gives elapsed seconds. In the f-strings, `:.6f` prints six decimal places and `:.0f` rounds to a whole number.

**Linux**

```bash
# Run the Python program below: time 200,000 SHA-256 hashes against one scrypt call and print the cost ratio
python3 - <<'PY'
import hashlib
import secrets
import time
import timeit

lab_password = b'Northstar-lab-only-2026!'
salt = secrets.token_bytes(16)
count = 200_000
fast_seconds = timeit.timeit(
    lambda: hashlib.sha256(lab_password).digest(), number=count)
start = time.perf_counter()
hashlib.scrypt(lab_password, salt=salt, n=2**17, r=8, p=1,
               maxmem=256*1024*1024, dklen=32)
slow_seconds = time.perf_counter() - start
fast_rate = count / fast_seconds
print(f'SHA-256 operations: {count}')
print(f'SHA-256 elapsed seconds: {fast_seconds:.6f}')
print(f'SHA-256 operations/second: {fast_rate:.2f}')
print(f'scrypt one-call seconds: {slow_seconds:.6f}')
print(f'scrypt reciprocal calls/second: {1 / slow_seconds:.2f}')
print(f'per-operation cost ratio: {slow_seconds * fast_rate:.0f}')
PY
```

The numbers below are from one run; every timing changes from run to run and machine to machine:

```text
SHA-256 operations: 200000
SHA-256 elapsed seconds: 0.102363
SHA-256 operations/second: 1953830.34
scrypt one-call seconds: 0.314925
scrypt reciprocal calls/second: 3.18
per-operation cost ratio: 615311
```

Look at the last line. It multiplies the scrypt time by the SHA-256 rate, so it says how many SHA-256 operations fit into the time of one scrypt call: about 615,000 in this run. That's why a fast file-integrity hash is the wrong password-storage primitive. Checking a candidate means computing the verifier, so that cost is a major part of guessing cost. But these numbers include Python overhead and describe this machine, input size, implementation and load. They don't measure GPU performance, parallel workers, a real database, or the time to recover any particular password. One slow-call sample is enough for a classroom contrast, not for capacity planning.

Northstar's defensive decision is a maintained slow password-hashing implementation, unique salts, and settings tested against its own login workload. Back that with three things: long, unique passwords; a blocklist check on every new or changed password (breached, common and service-specific choices such as the service name or username); and multi-factor authentication (MFA), which asks for a second proof such as a code from an app. Module 10 covers MFA. On the online path, cap consecutive failed attempts per account (NIST SP 800-63B-4 sets 100 as the upper limit), add increasing delays or bot checks as the count rises so an attacker can't cheaply lock real users out, and monitor failures across many accounts at once. MFA can limit account misuse after a password is recovered, but it doesn't make a copied hash any harder to evaluate. Protect the database itself and plan for resets after a compromise.

### Check your understanding

5. A manager says account lockout protects user passwords even if the password database is copied. Explain why it doesn't.
6. What does the timing comparison establish, and why can't it predict how long a real password will survive?
7. A team says salts and MFA make plain SHA-256 fine for storing passwords. Explain the weakness that remains and the storage change they need.

## Common mistakes

**Treating a passing checksum as proof of origin.** A checksum only matches bytes to a reference, and whoever replaced the archive can replace the reference too. Verify the signed manifest with a public key you got through a trusted channel before relying on its digest, and stop when verification fails.

**Treating matching shared secrets as proof of who's on the other end.** Bare X25519 agrees a secret with whoever sent the public value, including an intermediary. Use an authenticated protocol rather than building a channel around bare key agreement.

**Generating secrets with a clock-seeded or simulation generator.** Random-looking codes from `random.Random` seeded with the time are predictable. Use `secrets`, then limit the token's lifetime, uses and verification attempts.

**Reusing one salt for every account.** A shared salt loses the per-record separation, so equal passwords give equal records again. Generate and store a fresh salt whenever a password record is created or replaced.

**Salting a fast hash and calling it password storage.** A salted SHA-256 is still fast to check. Use a purpose-built password-hashing scheme with measured cost settings and a maintained verification library.

## Try it

Allow 25 to 30 minutes. Work in `~/m09lab/signatures`, where the worked examples left their lab keys and files; if you skipped them, run those blocks first. Parts 1 and 2 need those files; Parts 3 and 4 need none. Don't use real passwords, production signing keys, account-reset endpoints or downloaded hash databases.

**Part 1: Sign your own manifest.**

Purpose: practice signing and verifying, and see how OpenSSL treats the wrong kind of key.

Do: Write a short manifest file of your own, sign it with `release-lab.key`, and verify it with `release-lab.pub`. Change one character, write the result to a new file, and verify that file against the original signature. Then try verifying your original manifest with `partner-dh-lab.pub`, the X25519 public key, in place of `release-lab.pub`. Record the three exit statuses and explain how the last error differs from a plain signature failure.

Expected: exit 0 for your manifest, `Signature Verification Failure` and exit 1 for the edited file, then an error about the key type and exit 1 for the X25519 key, as in the sample run below.

If it differs: if OpenSSL says it can't open a key file, you're in the wrong folder or skipped the worked examples; `cd ~/m09lab/signatures` and run them. On a newer OpenSSL, such as 3.2 or later, the error line's code location can differ; compare the exit status. On macOS, `openssl` may be LibreSSL, which may not accept these Ed25519 commands; use WSL2 or the lab guest.

**Part 2: Put an intruder in the exchange.**

Purpose: see why a key exchange nobody authenticates can be hijacked.

Do: Generate a third X25519 key pair for an intruder. Derive a secret between Northstar's key and the intruder's public key, and between the intruder's key and Northstar's public key. Do those two match? Does either match the real partner secret? Write one sentence on what that means for a Northstar that never checks whose public key it received.

Expected: the Northstar and intruder secrets match (exit 0), and the Northstar-with-intruder secret doesn't match the real partner secret (exit 1).

If it differs: if the first `cmp` reports a difference, check that you paired `northstar-dh-lab.key` with `intruder-dh-lab.pub` and `intruder-dh-lab.key` with `northstar-dh-lab.pub`. If `partner-lab.secret` is missing, rerun the X25519 worked example.

**Part 3: Search a time window.**

Purpose: show that knowing roughly when a code was issued is enough to predict it.

Do: Seed `random.Random` with an unknown second somewhere in a 600-second window and issue a six-digit code. Then try every second in the window and count how many reproduce the code. Explain why an observer who knows roughly when a code was issued doesn't need the exact second.

Expected: 600 seconds tried, 1 second reproduces the code, and the true second is among the hits.

If it differs: very rarely a second seed gives the same six-digit code by chance, so you see 2 hits. That's still a tiny list for an observer to try.

**Part 4: Change the cost and add a user.**

Purpose: see how the work factor changes cost, and confirm that another user's password doesn't verify against a record.

Do: Give a third lab user a different password and a fresh salt. Time one scrypt call for that user at `N=2^14` and at `N=2^17` (both with `r=8, p=1`), and check whether user A's password verifies against the third user's record. Record the ratio between the two timings and what it tells you about the work factor. Then write one sentence choosing password-hashing settings for a new Northstar login service, using the OWASP minimums in this lesson.

Expected: the `N=2^17` call takes several times longer than the `N=2^14` call (the sample run shows 9.4), and the last line prints `False`.

If it differs: timings are noisy, so run the block twice before drawing a conclusion. If you get a memory error, the machine or lab guest has too little free memory for a 128 MiB scrypt call; close other programs or give the guest more memory, or use the sample output below.

**Part 5: Close the lab.**

Purpose: leave no reusable lab keys or secrets behind.

Do: Keep your written observations, not reusable credentials. When you're done, list the folder with `ls -R ~/m09lab/signatures` and check that it holds only files you made for this lesson, then delete it with `rm -r ~/m09lab/signatures`. Never reuse its lab keys or tokens. Write a short note on which checks proved byte consistency, which proved a key relationship, which proved agreement, and which only measured local computation cost.

Expected: the listing shows only lesson files (the archive, `SHA256SUMS`, `.key`, `.pub`, `.sig`, `.secret` and `.txt` files, and `release-input`); after `rm -r`, a second `ls ~/m09lab/signatures` reports that the folder doesn't exist.

If it differs: if the listing shows a file you didn't make for this lesson, don't delete the folder yet; move that file somewhere else first.

Try your own commands first. One way to do Parts 1 and 2:

**Linux**

```bash
# Work in the lesson's folder, where its keys are
cd ~/m09lab/signatures
# Write your own two-line manifest
printf 'logtriage 1.1 lab manifest\nsigned-by: analyst\n' > my-manifest.txt
# Sign it with the release lab key
openssl pkeyutl -sign -inkey release-lab.key -rawin -in my-manifest.txt -out my-manifest.sig
# Verify the signature with the public key
openssl pkeyutl -verify -pubin -inkey release-lab.pub -rawin -in my-manifest.txt -sigfile my-manifest.sig
# Print the exit status
printf 'own manifest verify exit=%s\n' "$?"
# Make an edited copy with 1.1 changed to 1.2 (the \. matches a literal dot)
sed 's/1\.1/1.2/' my-manifest.txt > edited-manifest.txt
# Verify the ORIGINAL signature against the edited copy
openssl pkeyutl -verify -pubin -inkey release-lab.pub -rawin -in edited-manifest.txt -sigfile my-manifest.sig
# Print the exit status
printf 'edited manifest verify exit=%s\n' "$?"
# Try to verify with an X25519 key, which is a key-exchange key, not a signing key
openssl pkeyutl -verify -pubin -inkey partner-dh-lab.pub -rawin -in my-manifest.txt -sigfile my-manifest.sig
# Print the exit status
printf 'X25519 key verify exit=%s\n' "$?"
# Intruder: generate an X25519 private key
openssl genpkey -algorithm X25519 -out intruder-dh-lab.key
# Extract the intruder's public key
openssl pkey -in intruder-dh-lab.key -pubout -out intruder-dh-lab.pub
# Northstar derives a secret with the intruder's public key (no signature tells it who that is)
openssl pkeyutl -derive -inkey northstar-dh-lab.key -peerkey intruder-dh-lab.pub -out northstar-with-intruder.secret
# The intruder derives the same secret from its side
openssl pkeyutl -derive -inkey intruder-dh-lab.key -peerkey northstar-dh-lab.pub -out intruder-with-northstar.secret
# Compare Northstar's and the intruder's secrets
cmp northstar-with-intruder.secret intruder-with-northstar.secret
# Print the exit status (0 = they share a secret)
printf 'northstar and intruder agree exit=%s\n' "$?"
# Compare it with the real partner's secret silently (-s: exit status only)
cmp -s northstar-with-intruder.secret partner-lab.secret
# Print the exit status
printf 'same as the real partner secret exit=%s\n' "$?"
```

```text
Signature Verified Successfully
own manifest verify exit=0
Signature Verification Failure
edited manifest verify exit=1
pkeyutl: Error initializing context
40B78FB68F780000:error:03000096:digital envelope routines:do_sigver_init:operation not supported for this keytype:../crypto/evp/m_sigver.c:305:
X25519 key verify exit=1
northstar and intruder agree exit=0
same as the real partner secret exit=1
```

One way to do Parts 3 and 4:

**Linux**

```bash
# Work in the lesson's folder
cd ~/m09lab/signatures
# Run the Python program below: search 600 seconds for the seed of a clock-seeded code, time scrypt at N=2^14 and 2^17, and test a wrong password
python3 - <<'PY'
import hashlib
import hmac
import random
import secrets
import time

window_start = 1793358000
true_second = window_start + secrets.randbelow(600)
issued = random.Random(true_second).randrange(1_000_000)
hits = [s for s in range(window_start, window_start + 600)
        if random.Random(s).randrange(1_000_000) == issued]
print('seconds tried: 600')
print('seconds that reproduce the code:', len(hits))
print('true second among them:', true_second in hits)

password_a = b'Northstar-lab-only-2026!'
password_c = b'Different-lab-only-2026?'
salt_c = secrets.token_bytes(16)
timings = {}
for exponent in (14, 17):
    start = time.perf_counter()
    record_c = hashlib.scrypt(password_c, salt=salt_c, n=2**exponent, r=8, p=1,
                              maxmem=256*1024*1024, dklen=32)
    timings[exponent] = time.perf_counter() - start
    print(f'scrypt N=2^{exponent} one-call seconds: {timings[exponent]:.6f}')
print(f'N=2^17 / N=2^14 time ratio: {timings[17] / timings[14]:.1f}')
attempt = hashlib.scrypt(password_a, salt=salt_c, n=2**17, r=8, p=1,
                         maxmem=256*1024*1024, dklen=32)
print("user A's password verifies against user C's record:",
      hmac.compare_digest(record_c, attempt))
PY
```

```text
seconds tried: 600
seconds that reproduce the code: 1
true second among them: True
scrypt N=2^14 one-call seconds: 0.036096
scrypt N=2^17 one-call seconds: 0.339048
N=2^17 / N=2^14 time ratio: 9.4
user A's password verifies against user C's record: False
```

## Summary

- A signature binds message bytes to a key; trusted public-key distribution supplies the identity relationship.
- Ed25519 signs and verifies. It doesn't encrypt the release.
- X25519 establishes shared material, but an authenticated protocol and key derivation are still needed.
- Security-sensitive random values belong to a CSPRNG, not a predictable simulation generator.
- Salts separate password records; slow password hashing raises the cost of checking candidates.
- Offline checks bypass a service's login throttling. Password strength and storage design remain essential.
- Local timing illustrates a cost difference, not a universal cracking rate or a guaranteed password lifetime.
- Diffie-Hellman rests on the discrete logarithm problem: validate received public values, use strong groups (Logjam broke 512-bit export ones) and authenticate the exchange.

### Key terms

- **Digital signature:** A cryptographic value that binds a message to a private key and can be checked with the corresponding public key.
- **Sign:** To create a digital signature using a private key.
- **Verify:** To check a signature against the message and the corresponding public key.
- **Key exchange:** A process that establishes shared keying material between parties.
- **Diffie-Hellman:** A family of key-agreement methods in which each party combines its private value with the other party's public value to derive a shared secret.
- **CSPRNG:** A cryptographically secure pseudorandom number generator designed to make its output computationally unpredictable when properly seeded and used.
- **Salt:** A unique per-password random value stored with a password hash to prevent reuse of precomputed results across records.
- **Password hashing (slow hash):** Deliberately costly one-way processing used to store and verify passwords.
- **Work factor:** A configurable cost setting that controls the resources required for password hashing.
- **Offline attack:** An attempt to recover a secret by testing candidates against captured verification material without querying the live service; offline guessing ([Wireless security](../06_Network_defenses/06-04_wireless-security.md) (Lesson 6.4)) applied to a copied password database.
- **Guessing rate:** The number of candidate checks performed per unit of time under stated conditions.
- **Dictionary attack:** Guessing from a collection of likely passwords rather than all possible character combinations.
- **Discrete logarithm problem:** Finding the private exponent x from g, p and g^x mod p (or the private number behind an elliptic-curve point); Diffie-Hellman relies on it being infeasible.
- **Public key validation:** Checking that a received Diffie-Hellman public value lies inside the intended group before using it, which stops small subgroup attacks.

## Check your answers

1. **The checksum describes the changed archive; the signature covers the old manifest.** The regenerated `SHA256SUMS` matches the changed archive, so `sha256sum -c` passes. The original signature was made over different manifest bytes, so it fails. A signature made with a different private key doesn't verify against the Northstar public key the partner kept.
2. **Agreement, not identity.** Both sides derived the same shared secret. Bare X25519 doesn't authenticate either endpoint, so an active intermediary could swap in its own public value; it needs an authenticated surrounding protocol.
3. **The same seed gives the same first output.** A CSPRNG removes the clock-based prediction, but six digits still allow only one million values, so expiry, single use and attempt limits stay necessary.
4. **The algorithm identifier, cost parameters, salt and derived verifier.** Different salts make equal passwords produce different records, so one precomputed result can't serve every record.
5. **Offline checks never reach the service.** They run on the attacker's machine against the copy, so they never pass through the login endpoint or its lockout logic.
6. **Only that one scrypt call costs far more than one SHA-256 operation on that machine.** Survival time also depends on how predictable the password is, the order candidates are tried, implementation, hardware, parallelism and parameters; one local measurement captures none of that.
7. **SHA-256 is still fast.** A salt doesn't make it expensive, and MFA doesn't change how fast a copied hash can be checked. Replace the fast digest with a slow, salted password-hashing scheme, normally Argon2id, or scrypt under the stated guidance.

**Try it answers.**

- Part 1: your own manifest verifies (exit 0) and the one-character edit fails (exit 1), because the signature covers every byte. Verifying with `partner-dh-lab.pub` also fails, but not as a bad signature: OpenSSL refuses to set up the check at all, because an X25519 key can only derive shared secrets, not verify signatures. Read the error text your run prints; it isn't the plain `Signature Verification Failure` line.
- Part 2: Northstar's secret with the intruder matches the intruder's secret with Northstar (exit 0), and neither matches the real partner secret (exit 1). An intruder who swaps public keys in both directions agrees a separate secret with each side and can relay between them. Only authentication of the public keys stops that.
- Part 3: the search almost always finds exactly one second that reproduces the code, and it's the true one. Six hundred tries cost nothing, so knowing the issue time to within minutes is as good as knowing the exact second.
- Part 4: the `N=2^14` call is much faster than the `N=2^17` call. scrypt's cost grows roughly in proportion to `N`, so expect a ratio of about 8, though small timings are noisy and your ratio will vary. User A's password doesn't verify against user C's record (`False`). Your timings are local evidence, not an attack-performance claim. A sound choice: Argon2id at `m=19456 KiB, t=2, p=1` or an equivalent OWASP setting, or scrypt at `N=2^17, r=8, p=1` if Argon2id isn't available, measured under the service's real login load.
- Part 5: the checksum proved consistency with a reference; the signature proved a relationship to the trusted lab key; the X25519 comparison proved agreement; the timing blocks measured local hashing cost. No lab credential should ever become a real one.

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.

- OpenSSL, [openssl-pkeyutl](https://docs.openssl.org/3.0/man1/openssl-pkeyutl/): signing, verification, raw-input mode, and shared-secret derivation.
- IRTF, [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.txt): Ed25519 signature construction and size.
- NIST, [FIPS 186-5, Digital Signature Standard (DSS)](https://csrc.nist.gov/pubs/fips/186-5/final): approval of EdDSA, including Ed25519 (February 3, 2023).
- NIST, [FIPS 204, Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final) and [FIPS 205, Stateless Hash-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/205/final): post-quantum signature standards (August 13, 2024).
- IRTF, [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748): X25519, shared-secret use, and security considerations (sections 6 and 7).
- IETF, [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869): HKDF, the HMAC-based key-derivation function.
- IETF, [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.txt): TLS 1.3 key establishment and forward-secrecy distinctions (section 2).
- NIST, [Digital signature glossary](https://csrc.nist.gov/glossary/term/digital_signature): integrity, origin authentication, and non-repudiation support.
- NIST, [SP 800-56A Rev. 3 publication overview](https://csrc.nist.gov/pubs/sp/800/56/a/r3/final): background on discrete-logarithm key establishment. The overview was checked; this is not a claim that the lab implements a NIST-approved scheme.
- NIST, [SP 800-90A Rev. 1 publication overview](https://csrc.nist.gov/pubs/sp/800/90/a/r1/final): cryptographic deterministic random-bit generation. Overview checked, not a platform RNG certification.
- Python, [secrets](https://docs.python.org/3/library/secrets.html), [random](https://docs.python.org/3/library/random.html), and [hashlib](https://docs.python.org/3/library/hashlib.html): API behavior, appropriate uses, and the scrypt parameters.
- OWASP, [Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html): algorithm choices, minimum costs, salts, and pepper guidance. Recheck guidance before deployment.
- OWASP, [Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html): reset-token generation and lifecycle protections.
- IRTF, [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.txt): Argon2 parameters, memory hardness, and implementation considerations (sections 3.1, 4 and 7).
- NIST, [SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) (final, July 31, 2025): password rules and verifiers (section 3.1.1), rate limiting (section 3.2.2), and password strength and offline attacks (Appendix A, Strength of Passwords). Status checked on the [CSRC publication page](https://csrc.nist.gov/pubs/sp/800/63/b/4/final) (accessed November 14, 2026).
- Python Packaging Index, [bcrypt](https://pypi.org/project/bcrypt/): the 5.0.0 changelog, which makes over-long input raise `ValueError` (accessed November 14, 2026).
- Ubuntu, [login.defs manual for Noble](https://manpages.ubuntu.com/manpages/noble/en/man5/login.defs.5.html): the boundary between login.defs settings and PAM-controlled user-password generation.
- IETF, [RFC 2631: Diffie-Hellman Key Agreement Method](https://www.rfc-editor.org/rfc/rfc2631.html) (June 1999, read December 10, 2026): section 2.1.1 (ZZ = g^(xb*xa) mod p, p = qj + 1, g of order q) and section 2.1.5 (public key validation against small subgroup attacks).
- IRTF, RFC 7748 sections 4.1 and 6.1 (read December 10, 2026): curve25519's base point order 2^252 + ..., the ~128-bit security level, 32-byte values and the all-zero check.
- David Adrian et al., [Weak Diffie-Hellman and the Logjam Attack](https://weakdh.org/) (CCS 2015, read December 10, 2026): the downgrade to 512-bit export-grade Diffie-Hellman, shared primes, the number field sieve's prime-only first step, and the advice to disable export suites and use 2048-bit groups.

---

Previous: [Symmetric and asymmetric encryption](09-02_encryption.md) (Lesson 9.2)

[Module 9 overview](00_Module_overview.md)

Next: [Certificates and PKI](09-04_pki.md) (Lesson 9.4)
